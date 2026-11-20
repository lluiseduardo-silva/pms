#!/usr/bin/env node
// Teste ponta a ponta da pilha do compose.yaml: gestão, duas instâncias e dois destinos.
//
// Uso, com a pilha no ar (`docker compose up -d --build --wait`): `node e2e/smoke.mjs`.
// Requer Node 22 ou mais novo; não tem dependências. Sai com 0 quando todos os passos
// passam e com 1 no primeiro que falhar, imprimindo o passo.
//
// Variáveis de ambiente opcionais, com os valores do compose.yaml como padrão:
// PMS_SMOKE_MANAGER_URL, PMS_SMOKE_EMAIL, PMS_SMOKE_PASSWORD.

import http from 'node:http'
import net from 'node:net'

const MANAGER_URL = (process.env.PMS_SMOKE_MANAGER_URL ?? 'http://localhost:8080').replace(/\/+$/, '')
const EMAIL = process.env.PMS_SMOKE_EMAIL ?? 'admin@pms.test'
const PASSWORD = process.env.PMS_SMOKE_PASSWORD ?? 'pms-dev-admin-nao-usar'

/** Portas publicadas no host por cada instância do compose.yaml. */
const EDGES = [
  { name: 'edge-1', httpPort: 8081, streamPort: 9101 },
  { name: 'edge-2', httpPort: 8082, streamPort: 9102 },
]

const POOL_NAME = 'smoke'
const STREAM_NAME = 'smoke'
const STREAM_PORT = 9000
const PROXY_DOMAIN = 'demo.test'
const RULE_PATH = '/regra'
const RULE_TARGET = '/destino'
const REDIRECT_DOMAIN = 'velho.test'
const TARGET_A = 'app-a:80'
const TARGET_B = 'app-b:80'

/** Limite, em ms, para as duas instâncias aplicarem a versão de configuração atual. */
const CONVERGENCE_LIMIT_MS = 30_000
/** Limite, em ms, de cada requisição ou conexão feita pelo teste. */
const REQUEST_TIMEOUT_MS = 5_000
/** Limite, em ms, para a porta de um stream recém-aplicado aceitar conexões. */
const STREAM_OPEN_LIMIT_MS = 15_000
const REQUESTS_PER_EDGE = 6
/** Limite, em ms, para o painel de tráfego da gestão refletir as requisições feitas. */
const TRAFFIC_LIMIT_MS = 40_000
/** Intervalo, em ms, entre as consultas a `GET traffic`. */
const TRAFFIC_POLL_MS = 2_000

/** Cookie de sessão (`nome=valor`) guardado pelo login; vazio antes dele. */
let sessionCookie = ''

/** Quantidade de requisições a `PROXY_DOMAIN` encaminhadas a um destino e respondidas por ele. */
let proxyRequestsMade = 0

/**
 * Falha o passo corrente quando a condição não vale.
 *
 * Não modifica nada.
 *
 * @param {unknown} condition Condição que precisa ser verdadeira.
 * @param {string} message Descrição do que era esperado e do que foi visto.
 * @throws {Error} Com `message`, quando `condition` é falsa.
 */
function check(condition, message) {
  if (!condition) throw new Error(message)
}

/**
 * Espera um intervalo. Não modifica nada.
 *
 * @param {number} ms Duração em milissegundos.
 * @returns {Promise<void>}
 */
function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms))
}

/**
 * Chama a API da interface (`/api/v1`) com o cookie de sessão guardado.
 *
 * O efeito no servidor é o da rota chamada. Não modifica o estado do script.
 *
 * @param {string} method Método HTTP.
 * @param {string} path Caminho depois de `/api/v1/`, com a query quando houver.
 * @param {unknown} [body] Corpo enviado como JSON; ausente não envia corpo.
 * @param {number[]} [expected] Status aceitos; o padrão é qualquer 2xx.
 * @returns {Promise<{ status: number, headers: Headers, json: any }>} Status, cabeçalhos
 *   e corpo; `json` é `null` quando a resposta não tem corpo.
 * @throws {Error} Quando o status não é aceito (a mensagem traz o corpo da resposta), a
 *   rede falha ou a resposta demora mais que `REQUEST_TIMEOUT_MS`.
 */
async function api(method, path, body, expected) {
  const headers = {}
  if (sessionCookie) headers.Cookie = sessionCookie
  if (method !== 'GET') headers['Content-Type'] = 'application/json'
  const response = await fetch(`${MANAGER_URL}/api/v1/${path}`, {
    method,
    headers,
    body: body === undefined ? undefined : JSON.stringify(body),
    signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS),
  })
  const text = await response.text()
  const accepted = expected ? expected.includes(response.status) : response.ok
  check(accepted, `${method} ${path} respondeu ${response.status}: ${text}`)
  return { status: response.status, headers: response.headers, json: text ? JSON.parse(text) : null }
}

/**
 * Lê a primeira página (até 200 itens) de uma listagem da API. Não modifica nada.
 *
 * @param {string} resource Recurso, como `pools` ou `http-hosts`.
 * @returns {Promise<any[]>} Os itens da página.
 * @throws {Error} Os mesmos erros de `api`.
 */
async function listAll(resource) {
  return (await api('GET', `${resource}?limit=200`)).json.items
}

/**
 * Remove o que uma execução anterior deste teste deixou cadastrado.
 *
 * Exclui, na gestão, o stream da porta `STREAM_PORT`, os hosts que usam `PROXY_DOMAIN`
 * ou `REDIRECT_DOMAIN` e o pool `POOL_NAME`, nessa ordem. Se falhar no meio, as
 * exclusões já feitas permanecem.
 *
 * @returns {Promise<void>}
 * @throws {Error} Os mesmos erros de `api`.
 */
async function removeLeftovers() {
  for (const stream of await listAll('streams')) {
    if (stream.listen_port === STREAM_PORT) await api('DELETE', `streams/${stream.id}`)
  }
  for (const host of await listAll('http-hosts')) {
    if (host.domains.some((d) => d === PROXY_DOMAIN || d === REDIRECT_DOMAIN)) {
      await api('DELETE', `http-hosts/${host.id}`)
    }
  }
  for (const pool of await listAll('pools')) {
    if (pool.name === POOL_NAME) await api('DELETE', `pools/${pool.id}`)
  }
}

/**
 * Espera as duas instâncias ficarem `online` com a versão de configuração atual aplicada.
 *
 * Não modifica nada; consulta `GET overview` a cada 500 ms.
 *
 * @returns {Promise<number>} A versão de configuração em que as instâncias convergiram.
 * @throws {Error} Quando o limite `CONVERGENCE_LIMIT_MS` passa (a mensagem traz o último
 *   estado visto de cada instância), ou os mesmos erros de `api`.
 */
async function waitConverged() {
  const deadline = Date.now() + CONVERGENCE_LIMIT_MS
  let seen = ''
  for (;;) {
    const overview = (await api('GET', 'overview')).json
    const edges = EDGES.map((e) => overview.edges.find((o) => o.name === e.name))
    if (edges.every((e) => e && e.online && e.applied_version === overview.config_version)) {
      return overview.config_version
    }
    seen = `config_version=${overview.config_version}; ` + EDGES.map((e, i) =>
      edges[i]
        ? `${e.name}: online=${edges[i].online} applied_version=${edges[i].applied_version}`
        : `${e.name}: não cadastrada`).join('; ')
    check(Date.now() < deadline, `instâncias não convergiram em ${CONVERGENCE_LIMIT_MS / 1000} s (${seen})`)
    await sleep(500)
  }
}

/**
 * Faz um `GET` numa instância, em conexão nova, com o cabeçalho `Host` dado.
 *
 * Não modifica nada.
 *
 * @param {number} port Porta HTTP da instância publicada em `127.0.0.1`.
 * @param {string} host Valor do cabeçalho `Host`.
 * @param {string} [path] Caminho com query; o padrão é `/`.
 * @returns {Promise<{ status: number, headers: http.IncomingHttpHeaders, body: string }>}
 * @throws {Error} Em erro de conexão ou quando a resposta demora mais que
 *   `REQUEST_TIMEOUT_MS`.
 */
function edgeGet(port, host, path = '/') {
  return new Promise((resolve, reject) => {
    const request = http.request(
      { host: '127.0.0.1', port, path, method: 'GET', headers: { Host: host }, agent: false },
      (response) => {
        const chunks = []
        response.on('data', (chunk) => chunks.push(chunk))
        response.on('error', reject)
        response.on('end', () => resolve({
          status: response.statusCode,
          headers: response.headers,
          body: Buffer.concat(chunks).toString('utf8'),
        }))
      },
    )
    request.setTimeout(REQUEST_TIMEOUT_MS, () => {
      request.destroy(new Error(`sem resposta de 127.0.0.1:${port} em ${REQUEST_TIMEOUT_MS} ms`))
    })
    request.on('error', reject)
    request.end()
  })
}

/**
 * Abre uma conexão TCP, envia uma requisição HTTP/1.0 e lê até o outro lado fechar.
 *
 * Não modifica nada.
 *
 * @param {number} port Porta publicada em `127.0.0.1`.
 * @returns {Promise<string>} Tudo o que foi recebido; vazio se a conexão fechou sem dados.
 * @throws {Error} Em erro de conexão ou quando ela não fecha em `REQUEST_TIMEOUT_MS`.
 */
function tcpExchange(port) {
  return new Promise((resolve, reject) => {
    const chunks = []
    const socket = net.connect({ host: '127.0.0.1', port })
    socket.setTimeout(REQUEST_TIMEOUT_MS, () => {
      socket.destroy(new Error(`conexão com 127.0.0.1:${port} não fechou em ${REQUEST_TIMEOUT_MS} ms`))
    })
    socket.on('connect', () => socket.write('GET / HTTP/1.0\r\nHost: stream.test\r\n\r\n'))
    socket.on('data', (chunk) => chunks.push(chunk))
    socket.on('error', reject)
    socket.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')))
  })
}

/**
 * Extrai de uma resposta do whoami o nome do contêiner que respondeu. Não modifica nada.
 *
 * @param {string} body Corpo (ou resposta inteira) devolvido pelo whoami.
 * @returns {string | null} O valor da linha `Hostname:`, ou `null` se ela não existe.
 */
function whoamiHostname(body) {
  return /^Hostname: (\S+)/m.exec(body)?.[1] ?? null
}

/**
 * Faz `REQUESTS_PER_EDGE` requisições a `PROXY_DOMAIN` numa instância e reúne quem
 * respondeu.
 *
 * Soma em `proxyRequestsMade` cada requisição que recebeu resposta. Não modifica mais nada.
 *
 * @param {{ name: string, httpPort: number }} edge Instância consultada.
 * @returns {Promise<string[]>} Nomes distintos dos destinos que responderam, ordenados.
 * @throws {Error} Quando alguma resposta não é 200 ou não vem do whoami, ou os mesmos
 *   erros de `edgeGet`.
 */
async function respondingTargets(edge) {
  const names = new Set()
  for (let i = 0; i < REQUESTS_PER_EDGE; i++) {
    const response = await edgeGet(edge.httpPort, PROXY_DOMAIN)
    proxyRequestsMade++
    check(response.status === 200, `${edge.name}: requisição ${i + 1} respondeu ${response.status}: ${response.body}`)
    const name = whoamiHostname(response.body)
    check(name, `${edge.name}: resposta sem a linha Hostname do whoami: ${response.body}`)
    names.add(name)
  }
  return [...names].sort()
}

/**
 * Conecta na porta de stream de uma instância até receber uma resposta HTTP.
 *
 * Não modifica nada; tenta de novo a cada 500 ms enquanto a porta recusa a conexão ou
 * fecha sem dados.
 *
 * @param {{ name: string, streamPort: number }} edge Instância consultada.
 * @returns {Promise<string>} A resposta recebida, que começa com `HTTP/`.
 * @throws {Error} Quando `STREAM_OPEN_LIMIT_MS` passa sem resposta HTTP; a mensagem traz
 *   o último erro ou conteúdo visto.
 */
async function streamResponse(edge) {
  const deadline = Date.now() + STREAM_OPEN_LIMIT_MS
  for (;;) {
    let seen
    try {
      const data = await tcpExchange(edge.streamPort)
      if (data.startsWith('HTTP/')) return data
      seen = `recebido: ${JSON.stringify(data.slice(0, 200))}`
    } catch (error) {
      seen = `erro: ${error.message}`
    }
    check(Date.now() < deadline, `${edge.name}: porta ${edge.streamPort} sem resposta HTTP em ${STREAM_OPEN_LIMIT_MS / 1000} s (${seen})`)
    await sleep(500)
  }
}

/**
 * Espera o painel de tráfego da gestão contar ao menos `proxyRequestsMade` requisições.
 *
 * Não modifica nada; consulta `GET traffic?range=1h` a cada `TRAFFIC_POLL_MS`.
 *
 * @returns {Promise<number>} O valor de `totals.requests` quando atingiu o esperado.
 * @throws {Error} Quando `TRAFFIC_LIMIT_MS` passa sem `totals.requests` chegar ao esperado
 *   (a mensagem traz o último valor visto), ou os mesmos erros de `api`.
 */
async function waitTraffic() {
  const deadline = Date.now() + TRAFFIC_LIMIT_MS
  for (;;) {
    const requests = (await api('GET', 'traffic?range=1h')).json.totals.requests
    if (requests >= proxyRequestsMade) return requests
    check(
      Date.now() < deadline,
      `traffic?range=1h contou ${requests} requisições em ${TRAFFIC_LIMIT_MS / 1000} s, esperado ao menos ${proxyRequestsMade} (as feitas a ${PROXY_DOMAIN})`,
    )
    await sleep(TRAFFIC_POLL_MS)
  }
}

/**
 * Faz uma requisição a `PROXY_DOMAIN` em cada instância e confere o status.
 *
 * Soma em `proxyRequestsMade` cada resposta 200, que veio de um destino; as respostas 404
 * não são contadas. Não modifica mais nada.
 *
 * @param {number} expectedStatus Status esperado em todas as instâncias (200 ou 404).
 * @returns {Promise<void>}
 * @throws {Error} Quando alguma instância responde outro status, ou os mesmos erros de
 *   `edgeGet`.
 */
async function expectProxyStatus(expectedStatus) {
  for (const edge of EDGES) {
    const response = await edgeGet(edge.httpPort, PROXY_DOMAIN)
    if (response.status === 200) proxyRequestsMade++
    check(response.status === expectedStatus, `${edge.name}: GET / respondeu ${response.status}, esperado ${expectedStatus}: ${response.body}`)
  }
}

/**
 * Troca o `tunnel_id` do host de `PROXY_DOMAIN`, mantendo os demais campos e as regras.
 *
 * Altera o host na gestão, o que gera uma nova versão de configuração.
 *
 * @param {string | null} tunnelId Túnel que passa a publicar o host; `null` volta à porta aberta.
 * @returns {Promise<void>}
 * @throws {Error} Os mesmos erros de `api`.
 */
async function setProxyHostTunnel(tunnelId) {
  const current = (await api('GET', `http-hosts/${created.proxyHostId}`)).json
  const updated = (await api('PUT', `http-hosts/${created.proxyHostId}`, {
    domains: current.domains,
    action: current.action,
    rules: current.rules ?? [],
    certificate_id: current.certificate_id,
    force_https: current.force_https,
    hsts: current.hsts,
    access_list_id: current.access_list_id,
    enabled: current.enabled,
    tunnel_id: tunnelId,
    row_version: current.row_version,
  })).json
  check(updated.tunnel_id === tunnelId, `o host devolvido pelo PUT tem tunnel_id ${updated.tunnel_id}, esperado ${tunnelId}`)
}

/** Limite, em ms, para um túnel ficar ativo com o nome em `exclusive` (ou ser removido). */
const TUNNEL_LIMIT_MS = 30_000

/**
 * Espera o túnel ficar `active` e todos os seus nomes `applied` e `exclusive`.
 *
 * Não modifica nada; consulta `GET tunnels/{id}` a cada 500 ms.
 *
 * @param {string} tunnelId Túnel da gestão.
 * @returns {Promise<void>}
 * @throws {Error} Quando `TUNNEL_LIMIT_MS` passa (a mensagem traz o último estado visto),
 *   ou os mesmos erros de `api`.
 */
async function waitTunnelExclusive(tunnelId) {
  const deadline = Date.now() + TUNNEL_LIMIT_MS
  for (;;) {
    const tunnel = (await api('GET', `tunnels/${tunnelId}`)).json
    const names = tunnel.hostnames
    if (tunnel.state === 'active' && names.length > 0 && names.every((n) => n.state === 'applied' && n.exclusive)) return
    check(Date.now() < deadline, `túnel não ficou active com nomes applied e exclusive em ${TUNNEL_LIMIT_MS / 1000} s (state=${tunnel.state}; last_error=${tunnel.last_error}; nomes=${JSON.stringify(names)})`)
    await sleep(500)
  }
}

/**
 * Espera o túnel sumir da listagem da gestão (a remoção espera o escoamento dos nomes).
 *
 * Não modifica nada; consulta `GET tunnels` a cada 500 ms.
 *
 * @param {string} tunnelId Túnel da gestão, já com a remoção pedida.
 * @returns {Promise<void>}
 * @throws {Error} Quando `TUNNEL_LIMIT_MS` passa, ou os mesmos erros de `api`.
 */
async function waitTunnelGone(tunnelId) {
  const deadline = Date.now() + TUNNEL_LIMIT_MS
  for (;;) {
    const tunnels = await listAll('tunnels')
    const found = tunnels.find((t) => t.id === tunnelId)
    if (!found) return
    check(Date.now() < deadline, `túnel ${tunnelId} continuou listado por ${TUNNEL_LIMIT_MS / 1000} s (state=${found.state}; last_error=${found.last_error})`)
    await sleep(500)
  }
}

/** Identificadores criados ao longo dos passos. */
const created = { poolId: '', proxyHostId: '', streamId: '', redirectHostId: '' }

/** Passos do teste, na ordem de execução. Cada função rejeita quando o passo falha. */
const STEPS = [
  ['login em POST /api/v1/auth/login', async () => {
    const response = await api('POST', 'auth/login', { email: EMAIL, password: PASSWORD }, [204])
    const cookie = response.headers.getSetCookie().find((c) => c.startsWith('pms_session='))
    check(cookie, 'a resposta do login não trouxe o cookie pms_session')
    sessionCookie = cookie.split(';')[0]
    const me = (await api('GET', 'auth/me')).json
    check(me.email === EMAIL, `auth/me devolveu ${me.email}, esperado ${EMAIL}`)
  }],

  [`cria o pool com ${TARGET_A} e ${TARGET_B} e o host ${PROXY_DOMAIN}`, async () => {
    await removeLeftovers()
    const pool = (await api('POST', 'pools', {
      name: POOL_NAME,
      algorithm: 'round_robin',
      targets: [
        { address: TARGET_A, weight: 1, enabled: true },
        { address: TARGET_B, weight: 1, enabled: true },
      ],
      upstream_tls: null,
      health_check: { kind: 'none' },
      timeouts: { connect_ms: 2000, read_ms: 10000, write_ms: 10000, idle_ms: 60000 },
    }, [201])).json
    created.poolId = pool.id
    const host = (await api('POST', 'http-hosts', {
      domains: [PROXY_DOMAIN],
      action: { kind: 'proxy', pool_id: pool.id, preserve_host: true },
      certificate_id: null,
      force_https: false,
      hsts: false,
      access_list_id: null,
      enabled: true,
    }, [201])).json
    created.proxyHostId = host.id
  }],

  ['overview mostra as duas instâncias online com applied_version == config_version', async () => {
    const version = await waitConverged()
    check(version > 0, `config_version é ${version} depois de criar pool e host`)
  }],

  [`${REQUESTS_PER_EDGE} requisições a ${PROXY_DOMAIN} por instância chegam aos dois destinos`, async () => {
    for (const edge of EDGES) {
      const names = await respondingTargets(edge)
      check(names.join(',') === 'app-a,app-b', `${edge.name}: responderam [${names}], esperado [app-a,app-b]`)
    }
  }],

  [`drena ${TARGET_B}; ${REQUESTS_PER_EDGE} requisições por instância chegam só a app-a`, async () => {
    const pool = (await api('PATCH', `pools/${created.poolId}/targets`, { address: TARGET_B, enabled: false })).json
    const drained = pool.targets.find((t) => t.address === TARGET_B)
    check(drained && drained.enabled === false, `o pool devolvido não mostra ${TARGET_B} drenado`)
    await waitConverged()
    for (const edge of EDGES) {
      const names = await respondingTargets(edge)
      check(names.join(',') === 'app-a', `${edge.name}: responderam [${names}], esperado [app-a]`)
    }
  }],

  [`cria stream na porta ${STREAM_PORT}; conexão TCP em cada instância recebe HTTP do whoami`, async () => {
    const stream = (await api('POST', 'streams', {
      name: STREAM_NAME,
      listen_port: STREAM_PORT,
      pool_id: created.poolId,
      enabled: true,
    }, [201])).json
    created.streamId = stream.id
    await waitConverged()
    for (const edge of EDGES) {
      const data = await streamResponse(edge)
      check(/^HTTP\/1\.[01] 200 /.test(data), `${edge.name}: stream respondeu ${JSON.stringify(data.slice(0, 80))}`)
      check(whoamiHostname(data) === 'app-a', `${edge.name}: stream respondido por ${whoamiHostname(data)}, esperado app-a`)
    }
  }],

  [`cria o redirecionamento ${REDIRECT_DOMAIN} -> https://${PROXY_DOMAIN}; resposta 301 com Location`, async () => {
    const host = (await api('POST', 'http-hosts', {
      domains: [REDIRECT_DOMAIN],
      action: { kind: 'redirect', target: `https://${PROXY_DOMAIN}`, status: 301, preserve_path: true },
      certificate_id: null,
      force_https: false,
      hsts: false,
      access_list_id: null,
      enabled: true,
    }, [201])).json
    created.redirectHostId = host.id
    await waitConverged()
    const expected = `https://${PROXY_DOMAIN}/caminho?x=1`
    for (const edge of EDGES) {
      const response = await edgeGet(edge.httpPort, REDIRECT_DOMAIN, '/caminho?x=1')
      check(response.status === 301, `${edge.name}: respondeu ${response.status}, esperado 301`)
      check(response.headers.location === expected, `${edge.name}: Location ${response.headers.location}, esperado ${expected}`)
    }
  }],

  ['GET /api/v1/audit lista as mutações feitas', async () => {
    const entries = (await api('GET', 'audit?limit=200')).json.items
    const expected = [
      ['create', 'pool', created.poolId],
      ['create', 'http_host', created.proxyHostId],
      ['update', 'pool', created.poolId],
      ['create', 'stream', created.streamId],
      ['create', 'http_host', created.redirectHostId],
    ]
    for (const [action, entityType, entityId] of expected) {
      const entry = entries.find((e) => e.action === action && e.entity_type === entityType && e.entity_id === entityId)
      check(entry, `auditoria sem ${action} de ${entityType} ${entityId}`)
      check(Number.isInteger(entry.config_version), `auditoria de ${action} de ${entityType} sem config_version`)
    }
  }],

  [`regra exact ${RULE_PATH} em ${PROXY_DOMAIN}: 302 para ${RULE_TARGET}, e / continua chegando a um destino`, async () => {
    const current = (await api('GET', `http-hosts/${created.proxyHostId}`)).json
    const updated = (await api('PUT', `http-hosts/${created.proxyHostId}`, {
      domains: current.domains,
      action: current.action,
      rules: [
        ...(current.rules ?? []),
        { match_kind: 'exact', path: RULE_PATH, action: { kind: 'redirect', target: RULE_TARGET, status: 302, preserve_path: false } },
      ],
      certificate_id: current.certificate_id,
      force_https: current.force_https,
      hsts: current.hsts,
      access_list_id: current.access_list_id,
      enabled: current.enabled,
      row_version: current.row_version,
    })).json
    check(updated.rules?.length === 1, `o host devolvido pelo PUT tem ${updated.rules?.length} regras, esperado 1`)
    await waitConverged()
    for (const edge of EDGES) {
      const redirect = await edgeGet(edge.httpPort, PROXY_DOMAIN, RULE_PATH)
      check(redirect.status === 302, `${edge.name}: GET ${RULE_PATH} respondeu ${redirect.status}, esperado 302`)
      check(redirect.headers.location === RULE_TARGET, `${edge.name}: Location ${redirect.headers.location}, esperado ${RULE_TARGET}`)
      const root = await edgeGet(edge.httpPort, PROXY_DOMAIN)
      proxyRequestsMade++
      check(root.status === 200, `${edge.name}: GET / respondeu ${root.status}: ${root.body}`)
      const name = whoamiHostname(root.body)
      check(name, `${edge.name}: GET / sem a linha Hostname do whoami: ${root.body}`)
    }
  }],

  [`host ${PROXY_DOMAIN} em túnel: 200 até a carência, depois 404 fora das redes de acesso, 200 com 0.0.0.0/0, 404 com a lista vazia, 200 fora do túnel`, async () => {
    const suffix = Date.now().toString(36)
    const credential = (await api('POST', 'dns-credentials', {
      name: `smoke-cf-${suffix}`,
      provider: 'cloudflare',
      secret: { api_token: 'token-ficticio-do-smoke' },
    }, [201])).json
    const tunnel = (await api('POST', 'tunnels', {
      name: `smoke-${suffix}`,
      dns_credential_id: credential.id,
    }, [201])).json

    await setProxyHostTunnel(tunnel.id)
    await waitConverged()
    await expectProxyStatus(200)

    await waitTunnelExclusive(tunnel.id)
    await waitConverged()
    await expectProxyStatus(404)

    await api('PUT', 'settings/tunnel-access', { cidrs: ['0.0.0.0/0'] })
    await waitConverged()
    await expectProxyStatus(200)

    await api('PUT', 'settings/tunnel-access', { cidrs: [] })
    await waitConverged()
    await expectProxyStatus(404)

    await setProxyHostTunnel(null)
    await waitConverged()
    await expectProxyStatus(200)

    await api('DELETE', `tunnels/${tunnel.id}`)
    await waitTunnelGone(tunnel.id)
    await api('DELETE', `dns-credentials/${credential.id}`)
  }],

  [`GET /api/v1/traffic conta as requisições feitas a ${PROXY_DOMAIN}`, async () => {
    check(proxyRequestsMade > 0, 'o teste não fez requisições a ' + PROXY_DOMAIN)
    await waitTraffic()
  }],
]

for (const [index, [title, run]] of STEPS.entries()) {
  const label = `passo ${index + 1}/${STEPS.length}: ${title}`
  try {
    await run()
    console.log(`ok     ${label}`)
  } catch (error) {
    console.error(`FALHOU ${label}`)
    console.error(`       ${error.message}`)
    if (error.cause) console.error(`       causa: ${error.cause.message ?? error.cause}`)
    process.exit(1)
  }
}
console.log('smoke: todos os passos passaram')

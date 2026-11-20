#!/usr/bin/env node
// Cloudflare falsa do teste ponta a ponta: implementa, com estado em memória, só as rotas que
// o cliente do manager usa (zonas, registros de endereço e túneis). Sem dependências.
//
// Variáveis de ambiente opcionais: PORT (padrão 8787).
// O cabeçalho Authorization nunca é lido nem registrado.

import http from 'node:http'
import { randomUUID } from 'node:crypto'

const PORT = Number(process.env.PORT ?? 8787)
const ACCOUNT_ID = 'acc-e2e'

/** Registros DNS por id, na ordem de criação. */
const records = new Map()
/** Túneis por id, inclusive os apagados (`deleted_at` preenchido). */
const tunnels = new Map()

/**
 * Registra uma linha de log no stdout. Não registra cabeçalhos nem corpos.
 *
 * @param {string} line Texto da linha.
 */
function log(line) {
  console.log(`${new Date().toISOString()} ${line}`)
}

/**
 * Responde com o envelope de sucesso da API. Grava a resposta em `res`.
 *
 * @param {http.ServerResponse} res Resposta HTTP.
 * @param {unknown} result Conteúdo de `result`.
 */
function ok(res, result) {
  send(res, 200, { success: true, errors: [], messages: [], result })
}

/**
 * Responde com o envelope de erro da API. Grava a resposta em `res`.
 *
 * @param {http.ServerResponse} res Resposta HTTP.
 * @param {number} status Status HTTP.
 * @param {string} message Mensagem do erro.
 */
function fail(res, status, message) {
  send(res, status, { success: false, errors: [{ code: status, message }], messages: [], result: null })
}

/**
 * Serializa `body` como JSON e o envia com o status dado. Grava a resposta em `res`.
 *
 * @param {http.ServerResponse} res Resposta HTTP.
 * @param {number} status Status HTTP.
 * @param {unknown} body Corpo.
 */
function send(res, status, body) {
  const text = JSON.stringify(body)
  res.writeHead(status, { 'Content-Type': 'application/json', 'Content-Length': Buffer.byteLength(text) })
  res.end(text)
}

/**
 * Lê o corpo da requisição como JSON. Consome o fluxo de `req`.
 *
 * @param {http.IncomingMessage} req Requisição.
 * @returns {Promise<any>} O JSON lido; `{}` quando o corpo está vazio ou não é JSON.
 */
async function readJson(req) {
  const chunks = []
  for await (const chunk of req) chunks.push(chunk)
  try {
    return JSON.parse(Buffer.concat(chunks).toString('utf8'))
  } catch {
    return {}
  }
}

/**
 * Visão de um túnel como a API o devolve.
 *
 * @param {{ id: string, name: string, connected: boolean }} tunnel Túnel guardado.
 * @returns {object} Túnel com `id`, `name`, `status` e `account_tag`.
 */
function tunnelView(tunnel) {
  return {
    id: tunnel.id,
    name: tunnel.name,
    status: 'inactive',
    account_tag: ACCOUNT_ID,
    config_src: 'cloudflare',
    created_at: tunnel.created_at,
    deleted_at: null,
    connections: [],
  }
}

/**
 * Trata uma requisição. Altera `records` e `tunnels` conforme a rota.
 *
 * @param {http.IncomingMessage} req Requisição.
 * @param {http.ServerResponse} res Resposta.
 */
async function handle(req, res) {
  const url = new URL(req.url, 'http://fake')
  const parts = url.pathname.split('/').filter(Boolean)
  const method = req.method
  const body = method === 'POST' || method === 'PUT' ? await readJson(req) : {}

  if (method === 'GET' && url.pathname === '/healthz') return send(res, 200, { ok: true })

  // GET /zones?name=
  if (method === 'GET' && parts.length === 1 && parts[0] === 'zones') {
    const name = url.searchParams.get('name') ?? ''
    return ok(res, [{ id: `zone-${name}`, name, account: { id: ACCOUNT_ID, name: 'e2e' } }])
  }

  if (parts[0] === 'zones' && parts[2] === 'dns_records') {
    const zone = parts[1]
    // GET /zones/{zone}/dns_records?name=
    if (method === 'GET' && parts.length === 3) {
      const name = (url.searchParams.get('name') ?? '').toLowerCase()
      const type = url.searchParams.get('type')
      return ok(res, [...records.values()].filter((r) =>
        r.zone_id === zone && (!name || r.name === name) && (!type || r.type === type)))
    }
    // POST /zones/{zone}/dns_records
    if (method === 'POST' && parts.length === 3) {
      const record = {
        ttl: 1, proxied: false, comment: null, tags: [], settings: {}, meta: {},
        ...body,
        id: randomUUID().replaceAll('-', ''),
        name: String(body.name ?? '').toLowerCase(),
        zone_id: zone,
        created_on: new Date().toISOString(),
        modified_on: new Date().toISOString(),
      }
      records.set(record.id, record)
      return ok(res, record)
    }
    // DELETE /zones/{zone}/dns_records/{id}
    if (method === 'DELETE' && parts.length === 4) {
      const record = records.get(parts[3])
      if (!record || record.zone_id !== zone) return fail(res, 404, 'Record does not exist')
      records.delete(parts[3])
      return ok(res, { id: parts[3] })
    }
  }

  if (parts[0] === 'accounts' && parts[1] === ACCOUNT_ID && parts[2] === 'cfd_tunnel') {
    // GET /accounts/{a}/cfd_tunnel?name=&is_deleted=
    if (method === 'GET' && parts.length === 3) {
      const name = url.searchParams.get('name')
      return ok(res, [...tunnels.values()].filter((t) => !name || t.name === name).map(tunnelView))
    }
    // POST /accounts/{a}/cfd_tunnel
    if (method === 'POST' && parts.length === 3) {
      const name = String(body.name ?? '')
      if ([...tunnels.values()].some((t) => t.name === name)) {
        return fail(res, 409, 'A tunnel with this name already exists')
      }
      const tunnel = { id: randomUUID(), name, created_at: new Date().toISOString() }
      tunnels.set(tunnel.id, tunnel)
      return ok(res, tunnelView(tunnel))
    }
    const tunnel = tunnels.get(parts[3])
    if (parts.length >= 4) {
      if (!tunnel) return fail(res, 404, 'Tunnel not found')
      // GET .../{id}
      if (method === 'GET' && parts.length === 4) return ok(res, tunnelView(tunnel))
      // DELETE .../{id}
      if (method === 'DELETE' && parts.length === 4) {
        tunnels.delete(tunnel.id)
        return ok(res, tunnelView(tunnel))
      }
      // GET .../{id}/token
      if (method === 'GET' && parts[4] === 'token' && parts.length === 5) {
        return ok(res, Buffer.from(JSON.stringify({ a: ACCOUNT_ID, t: tunnel.id, s: 'segredo-ficticio-e2e' })).toString('base64'))
      }
      // PUT .../{id}/configurations
      if (method === 'PUT' && parts[4] === 'configurations' && parts.length === 5) {
        tunnel.ingress = body?.config?.ingress ?? []
        return ok(res, { tunnel_id: tunnel.id, version: 1, config: body.config ?? {} })
      }
      // DELETE .../{id}/connections
      if (method === 'DELETE' && parts[4] === 'connections' && parts.length === 5) {
        return ok(res, null)
      }
    }
  }

  log(`rota não implementada: ${method} ${url.pathname}`)
  fail(res, 404, `rota não implementada: ${method} ${url.pathname}`)
}

http.createServer((req, res) => {
  handle(req, res).catch((error) => {
    log(`erro: ${error.message}`)
    if (!res.headersSent) fail(res, 500, 'erro interno')
  })
}).listen(PORT, '0.0.0.0', () => log(`Cloudflare falsa na porta ${PORT}`))

import { QueryClient } from '@tanstack/react-query'
import { cleanup, render, screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { http, HttpResponse } from 'msw'
import { BrowserRouter } from 'react-router-dom'
import { beforeEach, describe, expect, it } from 'vitest'
import { App, AppProviders } from '../App'
import {
  admin,
  API,
  apiError,
  cloudflareCredential,
  edge1,
  emptyTraffic,
  host,
  hostWithRules,
  page,
  pool,
  route53Credential,
  server,
  traffic,
  tunnel,
  viewer,
} from './handlers'

/**
 * Renderiza a aplicação inteira numa rota, com um cache de consultas novo.
 *
 * Altera a URL do jsdom para `path` e monta a árvore no documento.
 *
 * @param path Caminho inicial da SPA.
 */
function renderApp(path: string) {
  window.history.pushState({}, '', path)
  render(
    <BrowserRouter>
      <AppProviders client={new QueryClient()} env="test">
        <App />
      </AppProviders>
    </BrowserRouter>,
  )
}

/**
 * Registra um handler de escrita que guarda os corpos recebidos.
 *
 * Acrescenta um handler ao servidor MSW até o fim do teste.
 *
 * @param method Método HTTP da rota.
 * @param path Caminho relativo a `/api/v1`.
 * @param respond Resposta para a n-ésima chamada (a partir de 0).
 * @returns Lista, preenchida a cada chamada, dos corpos JSON recebidos.
 */
function capture(
  method: 'post' | 'put' | 'patch',
  path: string,
  respond: (call: number) => Response,
): unknown[] {
  const bodies: unknown[] = []
  server.use(
    http[method](`${API}${path}`, async ({ request }) => {
      bodies.push(await request.json())
      return respond(bodies.length - 1)
    }),
  )
  return bodies
}

/**
 * Abre o formulário de novo host e preenche o domínio.
 *
 * Interage com a tela `/hosts` já renderizada.
 *
 * @param domain Domínio digitado.
 * @returns A sessão de `userEvent` usada, para continuar a interação.
 */
async function openNewHost(domain: string) {
  const user = userEvent.setup()
  await user.click(await screen.findByRole('button', { name: 'Novo' }))
  await user.type(screen.getByPlaceholderText('exemplo.com'), `${domain}{Enter}`)
  return user
}

describe('login', () => {
  it('entra com credencial válida e mostra a visão geral', async () => {
    let logged = false
    server.use(
      http.get(`${API}/auth/me`, () =>
        logged ? HttpResponse.json(admin) : apiError(401, 'unauthorized', 'sem sessão'),
      ),
    )
    const bodies = capture('post', '/auth/login', () => {
      logged = true
      return new HttpResponse(null, { status: 204 })
    })
    renderApp('/login')
    const user = userEvent.setup()

    await user.type(await screen.findByLabelText(/E-mail/), admin.email)
    await user.type(screen.getByLabelText(/Senha/), 'senha-bem-comprida')
    await user.click(screen.getByRole('button', { name: 'Entrar' }))

    expect(await screen.findByRole('heading', { name: 'Visão geral' })).toBeTruthy()
    expect(bodies).toEqual([{ email: admin.email, password: 'senha-bem-comprida' }])
  })

  it('mostra o aviso com credencial errada', async () => {
    server.use(
      http.get(`${API}/auth/me`, () => apiError(401, 'unauthorized', 'sem sessão')),
      http.post(`${API}/auth/login`, () => apiError(401, 'unauthorized', 'credencial inválida')),
    )
    renderApp('/login')
    const user = userEvent.setup()

    await user.type(await screen.findByLabelText(/E-mail/), admin.email)
    await user.type(screen.getByLabelText(/Senha/), 'senha-errada-000')
    await user.click(screen.getByRole('button', { name: 'Entrar' }))

    expect(await screen.findByText('E-mail ou senha inválidos')).toBeTruthy()
    expect(screen.queryByRole('heading', { name: 'Visão geral' })).toBeNull()
  })
})

describe('perfil', () => {
  it('viewer não vê botões de escrita', async () => {
    server.use(http.get(`${API}/auth/me`, () => HttpResponse.json(viewer)))
    renderApp('/hosts')

    expect(await screen.findByText('app.exemplo.test')).toBeTruthy()
    for (const name of ['Novo', 'Editar', 'Excluir']) {
      expect(screen.queryByRole('button', { name })).toBeNull()
    }
  })

  it('admin vê botões de escrita', async () => {
    renderApp('/hosts')

    expect(await screen.findByText('app.exemplo.test')).toBeTruthy()
    for (const name of ['Novo', 'Editar', 'Excluir']) {
      expect(screen.getByRole('button', { name })).toBeTruthy()
    }
  })
})

describe('esquema de cores', () => {
  const STORAGE_KEY = 'mantine-color-scheme-value'

  beforeEach(() => {
    window.localStorage.removeItem(STORAGE_KEY)
    document.documentElement.removeAttribute('data-mantine-color-scheme')
  })

  it('o botão alterna o atributo do documento e a escolha persiste numa nova montagem', async () => {
    const user = userEvent.setup()
    renderApp('/hosts')

    await user.click(await screen.findByRole('button', { name: 'Usar tema escuro' }))
    expect(document.documentElement.getAttribute('data-mantine-color-scheme')).toBe('dark')
    expect(window.localStorage.getItem(STORAGE_KEY)).toBe('dark')

    cleanup()
    document.documentElement.removeAttribute('data-mantine-color-scheme')
    renderApp('/hosts')

    expect(await screen.findByRole('button', { name: 'Usar tema claro' })).toBeTruthy()
    expect(document.documentElement.getAttribute('data-mantine-color-scheme')).toBe('dark')

    await user.click(screen.getByRole('button', { name: 'Usar tema claro' }))
    expect(document.documentElement.getAttribute('data-mantine-color-scheme')).toBe('light')
    expect(window.localStorage.getItem(STORAGE_KEY)).toBe('light')
  })

  it('a tela de login segue a escolha salva', async () => {
    window.localStorage.setItem(STORAGE_KEY, 'dark')
    server.use(http.get(`${API}/auth/me`, () => apiError(401, 'unauthorized', 'sem sessão')))
    renderApp('/login')

    expect(await screen.findByRole('button', { name: /entrar/i })).toBeTruthy()
    expect(document.documentElement.getAttribute('data-mantine-color-scheme')).toBe('dark')
    expect(screen.queryByRole('button', { name: /tema/i })).toBeNull()
  })
})

describe('hosts', () => {
  it('cria host proxy com o corpo esperado', async () => {
    const bodies = capture('post', '/http-hosts', () => HttpResponse.json(host, { status: 201 }))
    renderApp('/hosts')
    const user = await openNewHost('novo.exemplo.test')

    await screen.findByRole('option', { name: pool.name })
    await user.selectOptions(screen.getByLabelText('Pool'), pool.id)
    await user.click(screen.getByRole('button', { name: 'Salvar' }))

    await waitFor(() => expect(bodies).toHaveLength(1))
    expect(bodies[0]).toEqual({
      domains: ['novo.exemplo.test'],
      action: { kind: 'proxy', pool_id: pool.id, preserve_host: true },
      rules: [],
      certificate_id: null,
      force_https: false,
      hsts: false,
      access_list_id: null,
      tunnel_id: null,
      enabled: true,
    })
  })

  it('cria host de redirecionamento com o corpo esperado', async () => {
    const bodies = capture('post', '/http-hosts', () => HttpResponse.json(host, { status: 201 }))
    renderApp('/hosts')
    const user = await openNewHost('velho.exemplo.test')

    await user.selectOptions(screen.getByLabelText('Tipo'), 'redirect')
    await user.type(screen.getByLabelText('Destino'), 'https://novo.exemplo.test')
    await user.selectOptions(screen.getByLabelText('Status'), '308')
    await user.click(screen.getByRole('button', { name: 'Salvar' }))

    await waitFor(() => expect(bodies).toHaveLength(1))
    expect(bodies[0]).toEqual({
      domains: ['velho.exemplo.test'],
      action: {
        kind: 'redirect',
        target: 'https://novo.exemplo.test',
        status: 308,
        preserve_path: true,
      },
      rules: [],
      certificate_id: null,
      force_https: false,
      hsts: false,
      access_list_id: null,
      tunnel_id: null,
      enabled: true,
    })
  })

  it('erro 422 marca o campo e mantém o formulário aberto', async () => {
    capture('post', '/http-hosts', () =>
      apiError(422, 'validation', 'dados inválidos', { domains: 'domínio recusado pelo servidor' }),
    )
    renderApp('/hosts')
    const user = await openNewHost('novo.exemplo.test')

    await screen.findByRole('option', { name: pool.name })
    await user.selectOptions(screen.getByLabelText('Pool'), pool.id)
    await user.click(screen.getByRole('button', { name: 'Salvar' }))

    expect(await screen.findByText('domínio recusado pelo servidor')).toBeTruthy()
    expect(screen.getByText('dados inválidos')).toBeTruthy()
    expect(screen.getByRole('button', { name: 'Salvar' })).toBeTruthy()
  })

  it('409 em edição avisa, recarrega o formulário e reenvia com a nova versão', async () => {
    const fresh = { ...host, domains: ['outro.exemplo.test'], row_version: 2 }
    const bodies = capture('put', `/http-hosts/${host.id}`, (call) =>
      call === 0 ? apiError(409, 'conflict', 'versão desatualizada') : HttpResponse.json(fresh),
    )
    renderApp('/hosts')
    const user = userEvent.setup()

    await user.click(await screen.findByRole('button', { name: 'Editar' }))
    server.use(http.get(`${API}/http-hosts/:id`, () => HttpResponse.json(fresh)))
    await user.click(screen.getByRole('button', { name: 'Salvar' }))

    expect(await screen.findByText(/registro alterado por outra pessoa/i)).toBeTruthy()
    expect(screen.getByText('outro.exemplo.test')).toBeTruthy()

    await user.click(screen.getByRole('button', { name: 'Salvar' }))
    await waitFor(() => expect(bodies).toHaveLength(2))
    expect(bodies[0]).toMatchObject({ domains: host.domains, row_version: 1 })
    expect(bodies[1]).toMatchObject({ domains: fresh.domains, row_version: 2 })
  })
})

describe('regras por caminho', () => {
  it('cria host com duas regras no corpo, na ordem da tela', async () => {
    const bodies = capture('post', '/http-hosts', () => HttpResponse.json(host, { status: 201 }))
    renderApp('/hosts')
    const user = await openNewHost('idp.exemplo.test')

    await screen.findByRole('option', { name: pool.name })
    await user.selectOptions(screen.getByLabelText('Pool'), pool.id)
    expect(
      screen.getByText('A primeira regra que casar vale; as demais requisições seguem a ação do host.'),
    ).toBeTruthy()
    await user.click(screen.getByRole('button', { name: 'Adicionar regra' }))
    await user.click(screen.getByRole('button', { name: 'Adicionar regra' }))

    const first = within(screen.getByRole('group', { name: 'Regra 1' }))
    await user.selectOptions(first.getByLabelText('Comparação'), 'exact')
    await user.type(first.getByLabelText('Caminho'), '/')
    await user.selectOptions(first.getByLabelText('Tipo'), 'redirect')
    await user.type(first.getByLabelText('Destino'), '/ui/v2/login/')
    await user.selectOptions(first.getByLabelText('Status'), '302')
    await user.click(first.getByLabelText('Preservar caminho e query'))

    const second = within(screen.getByRole('group', { name: 'Regra 2' }))
    await user.type(second.getByLabelText('Caminho'), '/ui/v2/login')
    await user.selectOptions(second.getByLabelText('Pool'), pool.id)
    await user.click(screen.getByRole('button', { name: 'Salvar' }))

    await waitFor(() => expect(bodies).toHaveLength(1))
    expect(bodies[0]).toEqual({
      domains: ['idp.exemplo.test'],
      action: { kind: 'proxy', pool_id: pool.id, preserve_host: true },
      rules: [
        {
          match_kind: 'exact',
          path: '/',
          action: { kind: 'redirect', target: '/ui/v2/login/', status: 302, preserve_path: false },
        },
        {
          match_kind: 'prefix',
          path: '/ui/v2/login',
          action: { kind: 'proxy', pool_id: pool.id, preserve_host: true },
        },
      ],
      certificate_id: null,
      force_https: false,
      hsts: false,
      access_list_id: null,
      tunnel_id: null,
      enabled: true,
    })
  })

  it('mostra a contagem na tabela e envia as regras reordenadas', async () => {
    server.use(http.get(`${API}/http-hosts`, () => page([hostWithRules])))
    const bodies = capture('put', `/http-hosts/${hostWithRules.id}`, () => HttpResponse.json(hostWithRules))
    renderApp('/hosts')
    const user = userEvent.setup()

    expect(await screen.findByText(`proxy → ${pool.name} + 2 regras`)).toBeTruthy()
    await user.click(screen.getByRole('button', { name: 'Editar' }))
    expect(screen.getByRole('button', { name: 'Subir regra 1' })).toHaveProperty('disabled', true)
    await user.click(screen.getByRole('button', { name: 'Descer regra 1' }))
    expect(
      (within(screen.getByRole('group', { name: 'Regra 1' })).getByLabelText('Caminho') as HTMLInputElement)
        .value,
    ).toBe('/antigo')
    await user.click(screen.getByRole('button', { name: 'Salvar' }))

    await waitFor(() => expect(bodies).toHaveLength(1))
    expect(bodies[0]).toMatchObject({
      rules: [hostWithRules.rules[1], hostWithRules.rules[0]],
      row_version: hostWithRules.row_version,
    })
  })

  it('remove uma regra do corpo enviado', async () => {
    server.use(http.get(`${API}/http-hosts`, () => page([hostWithRules])))
    const bodies = capture('put', `/http-hosts/${hostWithRules.id}`, () => HttpResponse.json(hostWithRules))
    renderApp('/hosts')
    const user = userEvent.setup()

    await user.click(await screen.findByRole('button', { name: 'Editar' }))
    await user.click(screen.getByRole('button', { name: 'Remover regra 1' }))
    await user.click(screen.getByRole('button', { name: 'Salvar' }))

    await waitFor(() => expect(bodies).toHaveLength(1))
    expect(bodies[0]).toMatchObject({ rules: [hostWithRules.rules[1]] })
  })

  it('erro 422 em rules.1.action.target aparece no destino da segunda regra', async () => {
    server.use(http.get(`${API}/http-hosts`, () => page([hostWithRules])))
    capture('put', `/http-hosts/${hostWithRules.id}`, () =>
      apiError(422, 'validation', 'dados inválidos', { 'rules.1.action.target': 'destino recusado' }),
    )
    renderApp('/hosts')
    const user = userEvent.setup()

    await user.click(await screen.findByRole('button', { name: 'Editar' }))
    await user.click(screen.getByRole('button', { name: 'Salvar' }))

    const second = within(screen.getByRole('group', { name: 'Regra 2' }))
    expect(await second.findByText('destino recusado')).toBeTruthy()
    expect(second.getByLabelText('Destino').getAttribute('aria-invalid')).toBe('true')
    expect(within(screen.getByRole('group', { name: 'Regra 1' })).queryByText('destino recusado')).toBeNull()
  })

  it('recusa localmente preservar o caminho com destino que tem caminho, e caminho repetido', async () => {
    const bodies = capture('post', '/http-hosts', () => HttpResponse.json(host, { status: 201 }))
    renderApp('/hosts')
    const user = await openNewHost('novo.exemplo.test')

    await user.selectOptions(screen.getByLabelText('Tipo'), 'redirect')
    await user.type(screen.getByLabelText('Destino'), 'https://novo.exemplo.test/base')
    await user.click(screen.getByRole('button', { name: 'Adicionar regra' }))
    await user.click(screen.getByRole('button', { name: 'Adicionar regra' }))
    for (const name of ['Regra 1', 'Regra 2']) {
      const rule = within(screen.getByRole('group', { name }))
      await user.type(rule.getByLabelText('Caminho'), '/api')
      await user.selectOptions(rule.getByLabelText('Tipo'), 'redirect')
      await user.type(rule.getByLabelText('Destino'), '//sem-esquema')
    }
    await user.click(screen.getByRole('button', { name: 'Salvar' }))

    expect(await screen.findByText('Preservar o caminho exige destino sem caminho')).toBeTruthy()
    const second = within(screen.getByRole('group', { name: 'Regra 2' }))
    expect(second.getByText('Já existe uma regra com esta comparação e caminho')).toBeTruthy()
    expect(
      second.getByText('Use http(s)://autoridade, com caminho opcional, ou um caminho iniciado por /'),
    ).toBeTruthy()
    expect(bodies).toHaveLength(0)
  })
})

describe('instâncias', () => {
  it('criar instância exibe o token', async () => {
    const created = { ...edge1, id: '00000000-0000-4000-8000-0000000000c3', name: 'edge-3' }
    const bodies = capture('post', '/edges', () =>
      HttpResponse.json({ ...created, token: 'token-secreto-de-teste' }, { status: 201 }),
    )
    renderApp('/edges')
    const user = userEvent.setup()

    await user.click(await screen.findByRole('button', { name: 'Novo' }))
    await user.type(screen.getByLabelText('Nome'), 'edge-3')
    await user.click(screen.getByRole('button', { name: 'Salvar' }))

    expect((await screen.findByTestId('edge-token')).textContent).toBe('token-secreto-de-teste')
    expect(bodies).toEqual([{ name: 'edge-3' }])
  })
})

describe('pools', () => {
  it('cria pool HTTP/2 com o corpo esperado', async () => {
    const bodies = capture('post', '/pools', () =>
      HttpResponse.json({ ...pool, protocol: 'http2' }, { status: 201 }),
    )
    renderApp('/pools')
    const user = userEvent.setup()

    await user.click(await screen.findByRole('button', { name: 'Novo' }))
    await user.type(screen.getByLabelText('Nome'), 'grpc')
    await user.type(screen.getByLabelText('Endereço'), '10.0.0.9:50051')
    expect(
      screen.getByText('HTTP/2 é necessário para gRPC. Sem TLS, o destino precisa aceitar HTTP/2 direto.'),
    ).toBeTruthy()
    await user.selectOptions(screen.getByLabelText(/Protocolo com o destino/), 'http2')
    await user.click(screen.getByRole('button', { name: 'Salvar' }))

    await waitFor(() => expect(bodies).toHaveLength(1))
    expect(bodies[0]).toEqual({
      name: 'grpc',
      algorithm: 'round_robin',
      targets: [{ address: '10.0.0.9:50051', weight: 1, enabled: true }],
      protocol: 'http2',
      upstream_tls: null,
      health_check: {
        kind: 'tcp',
        params: { interval_secs: 5, timeout_ms: 2000, fail_threshold: 2, success_threshold: 1 },
      },
      timeouts: { connect_ms: 5000, read_ms: 60000, write_ms: 60000, idle_ms: 60000 },
    })
  })

  it('edição mostra o protocolo do pool e o reenvia', async () => {
    server.use(http.get(`${API}/pools`, () => page([{ ...pool, protocol: 'http2' }])))
    const bodies = capture('put', `/pools/${pool.id}`, () => HttpResponse.json(pool))
    renderApp('/pools')
    const user = userEvent.setup()

    await user.click(await screen.findByRole('button', { name: 'Editar' }))
    const select = screen.getByLabelText(/Protocolo com o destino/) as HTMLSelectElement
    expect(select.value).toBe('http2')
    await user.click(screen.getByRole('button', { name: 'Salvar' }))

    await waitFor(() => expect(bodies).toHaveLength(1))
    expect(bodies[0]).toMatchObject({ protocol: 'http2', row_version: 1 })
  })
})

describe('saúde do pool', () => {
  it('renderiza a matriz destino × instância', async () => {
    renderApp(`/pools/${pool.id}`)

    const table = await screen.findByRole('table')
    await within(table).findByRole('columnheader', { name: 'edge-1' })
    const headers = within(table)
      .getAllByRole('columnheader')
      .map((cell) => cell.textContent)
    expect(headers).toEqual(['Destino', 'Configuração', 'edge-1', 'edge-2', 'Ações'])

    const byIp = within(table).getByRole('row', { name: /^10\.0\.0\.1:80/ })
    const ipCells = within(byIp).getAllByRole('cell')
    expect(ipCells[1].textContent).toBe('habilitado')
    expect(ipCells[2].textContent).toBe('pronto · 10.0.0.1:80')
    expect(ipCells[3].textContent).toBe('offline')
    expect(within(byIp).getByRole('button', { name: 'Drenar' })).toBeTruthy()

    const byName = within(table).getByRole('row', { name: /^app\.interno:80/ })
    const nameCells = within(byName).getAllByRole('cell')
    expect(nameCells[1].textContent).toBe('drenado')
    expect(nameCells[2].textContent).toBe('fora · 10.0.1.5:80fora · 10.0.1.6:80')
    expect(nameCells[3].textContent).toBe('offline')
    expect(within(byName).getByRole('button', { name: 'Reativar' })).toBeTruthy()
  })
})

describe('desempenho', () => {
  it('mostra os quatro números e a tabela de hosts', async () => {
    const queries: string[] = []
    server.use(
      http.get(`${API}/traffic`, ({ request }) => {
        queries.push(new URL(request.url).search)
        return HttpResponse.json(traffic)
      }),
    )
    renderApp('/performance')

    const cards = await screen.findAllByTestId('traffic-total')
    expect(cards.map((card) => card.textContent)).toEqual([
      'Requisições por segundo2',
      'Taxa de erro 5xx1%',
      'Latência p95100 ms',
      'Bytes enviados2,0 MiB',
    ])
    expect(queries[0]).toBe('?range=1h')

    const rows = within(screen.getByRole('table')).getAllByRole('row')
    expect(rows.map((row) => within(row).queryAllByRole('cell').map((cell) => cell.textContent)))
      .toEqual([
        [],
        ['app.exemplo.test', '7.000', '2', '100 ms'],
        ['lento.exemplo.test', '200', '70', 'acima de 30 s'],
      ])
  })

  it('filtra por host e por instância', async () => {
    const queries: string[] = []
    server.use(
      http.get(`${API}/traffic`, ({ request }) => {
        queries.push(new URL(request.url).search)
        return HttpResponse.json(traffic)
      }),
    )
    renderApp('/performance')
    const user = userEvent.setup()

    await screen.findByRole('option', { name: 'lento.exemplo.test' })
    await user.selectOptions(screen.getByLabelText('Host'), 'lento.exemplo.test')
    await screen.findByRole('option', { name: edge1.name })
    await user.selectOptions(screen.getByLabelText('Instância'), edge1.id)
    await user.selectOptions(screen.getByLabelText('Intervalo'), '24h')

    await waitFor(() =>
      expect(queries).toContain(`?range=24h&host=lento.exemplo.test&edge_id=${edge1.id}`),
    )
  })

  it('avisa quando não há tráfego no intervalo', async () => {
    server.use(http.get(`${API}/traffic`, () => HttpResponse.json(emptyTraffic)))
    renderApp('/performance')

    expect(await screen.findByText('Sem tráfego no intervalo')).toBeTruthy()
    expect(screen.queryByTestId('traffic-total')).toBeNull()
  })
})

describe('proxies confiáveis', () => {
  it('envia as redes digitadas e o cabeçalho', async () => {
    const bodies = capture('put', '/settings/trusted-proxies', () =>
      HttpResponse.json({ cidrs: ['10.0.0.0/8', '192.168.0.0/16'], header: 'cf_connecting_ip' }),
    )
    renderApp('/settings')
    const user = userEvent.setup()

    const area = await screen.findByLabelText(/Redes dos proxies confiáveis/)
    await user.type(area, ' 10.0.0.0/8 {Enter}{Enter}192.168.0.0/16')
    await user.selectOptions(screen.getByLabelText(/Cabeçalho/), 'cf_connecting_ip')
    const form = area.closest('form') as HTMLFormElement
    await user.click(within(form).getByRole('button', { name: 'Salvar' }))

    await waitFor(() => expect(bodies).toHaveLength(1))
    expect(bodies[0]).toEqual({
      cidrs: ['10.0.0.0/8', '192.168.0.0/16'],
      header: 'cf_connecting_ip',
    })
  })

  it('mostra a rede recusada em cidrs.1', async () => {
    capture('put', '/settings/trusted-proxies', () =>
      apiError(422, 'validation', 'dados inválidos', { 'cidrs.1': 'rede inválida' }),
    )
    renderApp('/settings')
    const user = userEvent.setup()

    const area = await screen.findByLabelText(/Redes dos proxies confiáveis/)
    await user.type(area, '10.0.0.0/8{Enter}10.0.0.300/8')
    const form = area.closest('form') as HTMLFormElement
    await user.click(within(form).getByRole('button', { name: 'Salvar' }))

    expect(await screen.findByText('10.0.0.300/8: rede inválida')).toBeTruthy()
  })

  it('preenche a área de texto com as faixas da Cloudflare sem gravar', async () => {
    const bodies = capture('put', '/settings/trusted-proxies', () => HttpResponse.json({}))
    server.use(
      http.get(`${API}/settings/trusted-proxies/cloudflare`, () =>
        HttpResponse.json({ cidrs: ['173.245.48.0/20', '2400:cb00::/32'] }),
      ),
    )
    renderApp('/settings')
    const user = userEvent.setup()

    await screen.findByLabelText(/Redes dos proxies confiáveis/)
    await user.click(screen.getByRole('button', { name: 'Preencher com as faixas da Cloudflare' }))

    await waitFor(() =>
      expect(
        (screen.getByLabelText(/Redes dos proxies confiáveis/) as HTMLTextAreaElement).value,
      ).toBe('173.245.48.0/20\n2400:cb00::/32'),
    )
    expect(bodies).toHaveLength(0)
  })

  it('viewer vê os campos bloqueados e sem botões', async () => {
    server.use(http.get(`${API}/auth/me`, () => HttpResponse.json(viewer)))
    renderApp('/settings')

    const area = await screen.findByLabelText(/Redes dos proxies confiáveis/)
    expect((area as HTMLTextAreaElement).disabled).toBe(true)
    expect(screen.queryByRole('button', { name: 'Salvar' })).toBeNull()
    expect(screen.queryByRole('button', { name: 'Preencher com as faixas da Cloudflare' })).toBeNull()
  })
})

describe('túneis', () => {
  it('avisa a transição, o atendimento pela porta aberta e lista o escoamento', async () => {
    const until = '2026-11-19T18:02:00Z'
    server.use(
      http.get(`${API}/tunnels`, () =>
        page([
          {
            ...tunnel,
            hostnames: tunnel.hostnames.map((item) => ({ ...item, exclusive: false })),
            draining: [{ hostname: 'saiu.exemplo.test', until }],
          },
        ]),
      ),
      http.get(`${API}/dns-credentials`, () => page([cloudflareCredential])),
    )
    renderApp('/tunnels')

    expect(await screen.findByText('Em transição: ainda atende pela porta aberta')).toBeTruthy()
    expect(
      screen.getByText('Enquanto não for confirmado, o host continua atendendo pela porta aberta.'),
    ).toBeTruthy()
    expect(screen.getByText('Em escoamento')).toBeTruthy()
    expect(
      screen.getByText(`saiu.exemplo.test até ${new Date(until).toLocaleString('pt-BR')}`),
    ).toBeTruthy()
  })

  it('nome exclusivo não mostra transição e escoamento vazio não aparece', async () => {
    server.use(
      http.get(`${API}/tunnels`, () =>
        page([
          {
            ...tunnel,
            hostnames: tunnel.hostnames.map((item) => ({ ...item, exclusive: true })),
            draining: [],
          },
        ]),
      ),
      http.get(`${API}/dns-credentials`, () => page([cloudflareCredential])),
    )
    renderApp('/tunnels')

    expect(await screen.findByText('pronto.exemplo.test')).toBeTruthy()
    expect(screen.queryByText('Em transição: ainda atende pela porta aberta')).toBeNull()
    expect(screen.queryByText('Em escoamento')).toBeNull()
  })

  it('sem exclusive e sem draining na resposta, não mostra transição nem escoamento', async () => {
    server.use(
      http.get(`${API}/tunnels`, () => page([tunnel])),
      http.get(`${API}/dns-credentials`, () => page([cloudflareCredential])),
    )
    renderApp('/tunnels')

    expect(await screen.findByText('pronto.exemplo.test')).toBeTruthy()
    expect(screen.queryByText('Em transição: ainda atende pela porta aberta')).toBeNull()
    expect(screen.queryByText('Em escoamento')).toBeNull()
  })

  it('lista estado, nomes públicos, registros encontrados e conectores', async () => {
    server.use(
      http.get(`${API}/tunnels`, () => page([tunnel])),
      http.get(`${API}/dns-credentials`, () => page([cloudflareCredential])),
    )
    renderApp('/tunnels')

    expect(await screen.findByText('casa')).toBeTruthy()
    expect(screen.getByText('cf-principal')).toBeTruthy()
    expect(screen.getByText('ativo')).toBeTruthy()
    expect(screen.getByText('Cloudflare: saudável')).toBeTruthy()
    expect(screen.getByText('pronto.exemplo.test')).toBeTruthy()
    expect(screen.getByText('aplicado')).toBeTruthy()
    expect(screen.getByText('aguarda confirmação')).toBeTruthy()
    expect(screen.getByText('A 203.0.113.7 (pelo proxy da Cloudflare)')).toBeTruthy()
    expect(screen.getByText('A 203.0.113.8 (sem o proxy da Cloudflare)')).toBeTruthy()
    expect(screen.getByText('em execução')).toBeTruthy()
    expect(screen.getByText('parado')).toBeTruthy()
    expect(screen.getByText('saiu com código 1')).toBeTruthy()
    expect(screen.getAllByRole('button', { name: 'Substituir pelo túnel' })).toHaveLength(1)
  })

  it('confirma a substituição citando os registros e envia o hostname', async () => {
    server.use(http.get(`${API}/tunnels`, () => page([tunnel])))
    const bodies = capture('post', `/tunnels/${tunnel.id}/dns/confirm`, () => HttpResponse.json(tunnel))
    renderApp('/tunnels')
    const user = userEvent.setup()

    await user.click(await screen.findByRole('button', { name: 'Substituir pelo túnel' }))
    const dialog = await screen.findByRole('dialog', { name: 'Substituir registros DNS' })
    expect(within(dialog).getByText(/app\.exemplo\.test serão apagados e trocados pelo do túnel casa/)).toBeTruthy()
    expect(within(dialog).getByText('A 203.0.113.7 (pelo proxy da Cloudflare)')).toBeTruthy()
    expect(within(dialog).getByText('A 203.0.113.8 (sem o proxy da Cloudflare)')).toBeTruthy()
    expect(bodies).toHaveLength(0)

    await user.click(within(dialog).getByRole('button', { name: 'Substituir pelo túnel' }))

    await waitFor(() => expect(bodies).toEqual([{ hostname: 'app.exemplo.test' }]))
  })

  it('mostra no modal a recusa da confirmação', async () => {
    server.use(http.get(`${API}/tunnels`, () => page([tunnel])))
    capture('post', `/tunnels/${tunnel.id}/dns/confirm`, () =>
      apiError(422, 'validation', 'nome não aguarda confirmação', { hostname: 'estado mudou' }),
    )
    renderApp('/tunnels')
    const user = userEvent.setup()

    await user.click(await screen.findByRole('button', { name: 'Substituir pelo túnel' }))
    const dialog = await screen.findByRole('dialog', { name: 'Substituir registros DNS' })
    await user.click(within(dialog).getByRole('button', { name: 'Substituir pelo túnel' }))

    expect(await within(dialog).findByText('nome não aguarda confirmação')).toBeTruthy()
  })

  it('sincronizar agora chama a ação sync', async () => {
    let calls = 0
    server.use(
      http.get(`${API}/tunnels`, () => page([tunnel])),
      http.post(`${API}/tunnels/${tunnel.id}/sync`, () => {
        calls += 1
        return HttpResponse.json(tunnel)
      }),
    )
    renderApp('/tunnels')
    const user = userEvent.setup()

    await user.click(await screen.findByRole('button', { name: 'Sincronizar agora' }))

    await waitFor(() => expect(calls).toBe(1))
  })

  it('cria túnel com o corpo esperado, oferecendo só credenciais da Cloudflare', async () => {
    server.use(
      http.get(`${API}/dns-credentials`, () => page([cloudflareCredential, route53Credential])),
    )
    const bodies = capture('post', '/tunnels', () => HttpResponse.json(tunnel, { status: 201 }))
    renderApp('/tunnels')
    const user = userEvent.setup()

    await user.click(await screen.findByRole('button', { name: 'Novo' }))
    await user.type(screen.getByLabelText('Nome'), ' casa ')
    await screen.findByRole('option', { name: cloudflareCredential.name })
    expect(screen.queryByRole('option', { name: route53Credential.name })).toBeNull()
    await user.selectOptions(screen.getByLabelText('Credencial da Cloudflare'), cloudflareCredential.id)
    await user.click(screen.getByRole('button', { name: 'Salvar' }))

    await waitFor(() => expect(bodies).toHaveLength(1))
    expect(bodies[0]).toEqual({ name: 'casa', dns_credential_id: cloudflareCredential.id })
  })

  it('erro 422 em dns_credential_id aparece no seletor de credencial', async () => {
    server.use(http.get(`${API}/dns-credentials`, () => page([cloudflareCredential])))
    capture('post', '/tunnels', () =>
      apiError(422, 'validation', 'dados inválidos', { dns_credential_id: 'credencial não é da Cloudflare' }),
    )
    renderApp('/tunnels')
    const user = userEvent.setup()

    await user.click(await screen.findByRole('button', { name: 'Novo' }))
    await user.type(screen.getByLabelText('Nome'), 'casa')
    await screen.findByRole('option', { name: cloudflareCredential.name })
    const select = screen.getByLabelText('Credencial da Cloudflare')
    await user.selectOptions(select, cloudflareCredential.id)
    await user.click(screen.getByRole('button', { name: 'Salvar' }))

    await screen.findByText('credencial não é da Cloudflare')
    expect(select.getAttribute('aria-invalid')).toBe('true')
    expect(screen.getByLabelText('Nome').getAttribute('aria-invalid')).not.toBe('true')
  })

  it('viewer vê a lista sem botões de escrita', async () => {
    server.use(
      http.get(`${API}/auth/me`, () => HttpResponse.json(viewer)),
      http.get(`${API}/tunnels`, () => page([tunnel])),
    )
    renderApp('/tunnels')

    expect(await screen.findByText('casa')).toBeTruthy()
    expect(screen.getByText('A 203.0.113.7 (pelo proxy da Cloudflare)')).toBeTruthy()
    for (const name of ['Novo', 'Excluir', 'Sincronizar agora', 'Substituir pelo túnel']) {
      expect(screen.queryByRole('button', { name })).toBeNull()
    }
  })

  it('remover túnel em uso mostra a recusa na confirmação', async () => {
    server.use(
      http.get(`${API}/tunnels`, () => page([tunnel])),
      http.delete(`${API}/tunnels/${tunnel.id}`, () =>
        apiError(409, 'in_use', 'túnel em uso por um host'),
      ),
    )
    renderApp('/tunnels')
    const user = userEvent.setup()

    await user.click(await screen.findByRole('button', { name: 'Excluir' }))
    const dialog = await screen.findByRole('dialog', { name: 'Confirmar exclusão' })
    expect(within(dialog).getByText('Excluir casa?')).toBeTruthy()
    await user.click(within(dialog).getByRole('button', { name: 'Excluir' }))

    expect(await within(dialog).findByText('túnel em uso por um host')).toBeTruthy()
  })
})

describe('credenciais DNS', () => {
  it('descreve as permissões do token da Cloudflare', async () => {
    renderApp('/dns-credentials')
    const user = userEvent.setup()

    await user.click(await screen.findByRole('button', { name: 'Novo' }))

    expect(
      screen.getByText(
        'Permissões: Zona → DNS → Editar. Para túneis, também Conta → Cloudflare Tunnel → Editar.',
      ),
    ).toBeTruthy()
  })
})

describe('acesso direto a hosts de túnel', () => {
  it('envia as redes digitadas e mostra a lista normalizada', async () => {
    const bodies = capture('put', '/settings/tunnel-access', () =>
      HttpResponse.json({ cidrs: ['10.0.1.0/24'] }),
    )
    renderApp('/settings')
    const user = userEvent.setup()

    const area = await screen.findByLabelText(/Redes com acesso direto/)
    expect(
      screen.getByText(
        'Redes que alcançam os hosts publicados por túnel sem passar pela Cloudflare, como a rede interna. Vazio: só o túnel.',
      ),
    ).toBeTruthy()
    await user.type(area, ' 10.0.1.7/24 {Enter}{Enter}')
    const form = area.closest('form') as HTMLFormElement
    await user.click(within(form).getByRole('button', { name: 'Salvar' }))

    await waitFor(() => expect(bodies).toEqual([{ cidrs: ['10.0.1.7/24'] }]))
    await waitFor(() =>
      expect((screen.getByLabelText(/Redes com acesso direto/) as HTMLTextAreaElement).value).toBe(
        '10.0.1.0/24',
      ),
    )
  })

  it('mostra a rede recusada em cidrs.1', async () => {
    capture('put', '/settings/tunnel-access', () =>
      apiError(422, 'validation', 'dados inválidos', { 'cidrs.1': 'rede inválida' }),
    )
    renderApp('/settings')
    const user = userEvent.setup()

    const area = await screen.findByLabelText(/Redes com acesso direto/)
    await user.type(area, '10.0.1.0/24{Enter}10.0.1.300/24')
    const form = area.closest('form') as HTMLFormElement
    await user.click(within(form).getByRole('button', { name: 'Salvar' }))

    expect(await within(form).findByText('10.0.1.300/24: rede inválida')).toBeTruthy()
  })

  it('viewer vê a área de texto bloqueada', async () => {
    server.use(http.get(`${API}/auth/me`, () => HttpResponse.json(viewer)))
    renderApp('/settings')

    const area = await screen.findByLabelText(/Redes com acesso direto/)
    expect((area as HTMLTextAreaElement).disabled).toBe(true)
  })
})

describe('publicação por túnel', () => {
  it('cria host publicado por túnel com o tunnel_id no corpo', async () => {
    const deleting = { ...tunnel, id: '00000000-0000-4000-8000-0000000000e2', name: 'velho' }
    server.use(
      http.get(`${API}/tunnels`, () => page([tunnel, { ...deleting, state: 'deleting' as const }])),
    )
    const bodies = capture('post', '/http-hosts', () => HttpResponse.json(host, { status: 201 }))
    renderApp('/hosts')
    const user = await openNewHost('novo.exemplo.test')

    await screen.findByRole('option', { name: pool.name })
    await user.selectOptions(screen.getByLabelText('Pool'), pool.id)
    await screen.findByRole('option', { name: tunnel.name })
    expect(screen.getByRole('option', { name: '— porta aberta —' })).toBeTruthy()
    expect(screen.queryByRole('option', { name: 'velho' })).toBeNull()
    await user.selectOptions(screen.getByLabelText(/Publicação/), tunnel.id)
    await user.click(screen.getByRole('button', { name: 'Salvar' }))

    await waitFor(() => expect(bodies).toHaveLength(1))
    expect(bodies[0]).toMatchObject({ domains: ['novo.exemplo.test'], tunnel_id: tunnel.id })
  })

  it('erro 422 em tunnel_id aparece na publicação', async () => {
    server.use(http.get(`${API}/tunnels`, () => page([tunnel])))
    capture('post', '/http-hosts', () =>
      apiError(422, 'validation', 'dados inválidos', { tunnel_id: 'túnel em remoção' }),
    )
    renderApp('/hosts')
    const user = await openNewHost('novo.exemplo.test')

    await screen.findByRole('option', { name: pool.name })
    await user.selectOptions(screen.getByLabelText('Pool'), pool.id)
    await screen.findByRole('option', { name: tunnel.name })
    const select = screen.getByLabelText(/Publicação/)
    await user.selectOptions(select, tunnel.id)
    await user.click(screen.getByRole('button', { name: 'Salvar' }))

    expect(await screen.findByText('túnel em remoção')).toBeTruthy()
    expect(select.getAttribute('aria-invalid')).toBe('true')
    expect(screen.getByLabelText('Pool').getAttribute('aria-invalid')).not.toBe('true')
  })

  it('recusa localmente domínio curinga com túnel', async () => {
    server.use(http.get(`${API}/tunnels`, () => page([tunnel])))
    const bodies = capture('post', '/http-hosts', () => HttpResponse.json(host, { status: 201 }))
    renderApp('/hosts')
    const user = await openNewHost('*.exemplo.test')

    await screen.findByRole('option', { name: pool.name })
    await user.selectOptions(screen.getByLabelText('Pool'), pool.id)
    await screen.findByRole('option', { name: tunnel.name })
    await user.selectOptions(screen.getByLabelText(/Publicação/), tunnel.id)
    await user.click(screen.getByRole('button', { name: 'Salvar' }))

    expect(await screen.findByText('Domínio curinga não pode ser publicado por túnel')).toBeTruthy()
    expect(bodies).toHaveLength(0)
  })

  it('marca o host de túnel na tabela e reenvia o túnel na edição', async () => {
    const tunneled = { ...host, tunnel_id: tunnel.id }
    server.use(
      http.get(`${API}/tunnels`, () => page([tunnel])),
      http.get(`${API}/http-hosts`, () => page([tunneled])),
      http.get(`${API}/http-hosts/:id`, () => HttpResponse.json(tunneled)),
    )
    const bodies = capture('put', `/http-hosts/${host.id}`, () => HttpResponse.json(tunneled))
    renderApp('/hosts')
    const user = userEvent.setup()

    expect(await screen.findByText('túnel')).toBeTruthy()
    await user.click(screen.getByRole('button', { name: 'Editar' }))
    await screen.findByRole('option', { name: tunnel.name })
    expect((screen.getByLabelText(/Publicação/) as HTMLSelectElement).value).toBe(tunnel.id)
    await user.selectOptions(screen.getByLabelText(/Publicação/), '')
    await user.click(screen.getByRole('button', { name: 'Salvar' }))

    await waitFor(() => expect(bodies).toHaveLength(1))
    expect(bodies[0]).toMatchObject({ tunnel_id: null, row_version: 1 })
  })
})

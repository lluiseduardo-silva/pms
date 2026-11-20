import { http, HttpResponse } from 'msw'
import { setupServer } from 'msw/node'
import type {
  AcmeSettings,
  DnsCredential,
  Edge,
  ErrorCode,
  HttpHost,
  Overview,
  Page,
  Pool,
  PoolHealth,
  Traffic,
  TrustedProxies,
  Tunnel,
  User,
} from '../api/types'

/** Prefixo das rotas da API nos handlers. */
export const API = '/api/v1'

/** Usuário com perfil `admin`, devolvido por `auth/me` por padrão. */
export const admin: User = {
  id: '00000000-0000-4000-8000-000000000001',
  email: 'admin@exemplo.test',
  role: 'admin',
  disabled: false,
  created_at: '2026-11-01T12:00:00Z',
}

/** Usuário com perfil `viewer`. */
export const viewer: User = { ...admin, id: '00000000-0000-4000-8000-000000000002', email: 'leitor@exemplo.test', role: 'viewer' }

/** Pool com um destino por IP e um por nome DNS. */
export const pool: Pool = {
  id: '00000000-0000-4000-8000-0000000000a1',
  name: 'web',
  algorithm: 'round_robin',
  targets: [
    { address: '10.0.0.1:80', weight: 1, enabled: true },
    { address: 'app.interno:80', weight: 2, enabled: false },
  ],
  protocol: 'http1',
  upstream_tls: null,
  health_check: {
    kind: 'tcp',
    params: { interval_secs: 5, timeout_ms: 2000, fail_threshold: 2, success_threshold: 1 },
  },
  timeouts: { connect_ms: 5000, read_ms: 60000, write_ms: 60000, idle_ms: 60000 },
  row_version: 1,
}

/** Host do tipo proxy apontando para {@link pool}. */
export const host: HttpHost = {
  id: '00000000-0000-4000-8000-0000000000b1',
  domains: ['app.exemplo.test'],
  action: { kind: 'proxy', pool_id: pool.id, preserve_host: true },
  rules: [],
  certificate_id: null,
  force_https: false,
  hsts: false,
  access_list_id: null,
  tunnel_id: null,
  enabled: true,
  row_version: 1,
  created_at: '2026-11-02T12:00:00Z',
  updated_at: '2026-11-02T12:00:00Z',
}

/**
 * Host de {@link pool} com duas regras de redirecionamento: `/` para `/entrada/` e o
 * prefixo `/antigo` para outro domínio.
 */
export const hostWithRules: HttpHost = {
  ...host,
  id: '00000000-0000-4000-8000-0000000000b2',
  domains: ['regras.exemplo.test'],
  rules: [
    {
      match_kind: 'exact',
      path: '/',
      action: { kind: 'redirect', target: '/entrada/', status: 302, preserve_path: false },
    },
    {
      match_kind: 'prefix',
      path: '/antigo',
      action: { kind: 'redirect', target: 'https://novo.exemplo.test', status: 301, preserve_path: true },
    },
  ],
}

/** Instância online e em dia com a configuração. */
export const edge1: Edge = {
  id: '00000000-0000-4000-8000-0000000000c1',
  name: 'edge-1',
  disabled: false,
  created_at: '2026-11-01T12:00:00Z',
  online: true,
  applied_version: 7,
  last_seen_at: '2026-11-18T12:00:00Z',
}

/** Instância offline e sem relatório. */
export const edge2: Edge = {
  ...edge1,
  id: '00000000-0000-4000-8000-0000000000c2',
  name: 'edge-2',
  online: false,
  applied_version: null,
  last_seen_at: null,
}

/** Saúde de {@link pool}: `edge-1` reporta os dois destinos; `edge-2` está offline. */
export const poolHealth: PoolHealth = {
  edges: [
    {
      edge_id: edge1.id,
      edge_name: edge1.name,
      online: true,
      backends: [
        { target: '10.0.0.1:80', resolved: '10.0.0.1:80', ready: true },
        { target: 'app.interno:80', resolved: '10.0.1.5:80', ready: false },
        { target: 'app.interno:80', resolved: '10.0.1.6:80', ready: false },
      ],
    },
    { edge_id: edge2.id, edge_name: edge2.name, online: false, backends: [] },
  ],
}

/** Credencial DNS da Cloudflare. */
export const cloudflareCredential: DnsCredential = {
  id: '00000000-0000-4000-8000-0000000000d1',
  name: 'cf-principal',
  provider: 'cloudflare',
  created_at: '2026-11-01T12:00:00Z',
  row_version: 1,
}

/** Credencial DNS do Route 53, que não serve para túneis. */
export const route53Credential: DnsCredential = {
  ...cloudflareCredential,
  id: '00000000-0000-4000-8000-0000000000d2',
  name: 'aws-dns',
  provider: 'route53',
}

/**
 * Túnel ativo e saudável na Cloudflare, de {@link cloudflareCredential}, com um nome já
 * aplicado e outro à espera da confirmação para trocar dois registros `A`; `edge-1` tem
 * o conector em execução e `edge-2` parado com erro.
 */
export const tunnel: Tunnel = {
  id: '00000000-0000-4000-8000-0000000000e1',
  name: 'casa',
  dns_credential_id: cloudflareCredential.id,
  state: 'active',
  cf_tunnel_id: '6ff42ae2-765d-4adf-8112-31c55c1551ef',
  cf_status: 'healthy',
  attempts: 0,
  next_attempt_at: '2026-11-19T18:00:00Z',
  last_error: null,
  hostnames: [
    { hostname: 'pronto.exemplo.test', state: 'applied', last_error: null, found: [] },
    {
      hostname: 'app.exemplo.test',
      state: 'needs_confirmation',
      last_error: null,
      found: [
        { type: 'A', content: '203.0.113.7', proxied: true },
        { type: 'A', content: '203.0.113.8', proxied: false },
      ],
    },
  ],
  connectors: [
    { edge_id: edge1.id, edge_name: edge1.name, running: true, last_error: null },
    { edge_id: edge2.id, edge_name: edge2.name, running: false, last_error: 'saiu com código 1' },
  ],
  row_version: 1,
  created_at: '2026-11-19T17:00:00Z',
}

/** Resumo coerente com os demais dados de teste. */
export const overview: Overview = {
  config_version: 7,
  edges: [edge1, edge2],
  counts: { http_hosts: 1, pools: 1, streams: 0, certificates: 0 },
  certificates_expiring: [],
}

/** Configuração ACME devolvida por padrão. */
export const acmeSettings: AcmeSettings = { directory: 'staging', contact_email: 'ops@exemplo.test' }

/** Proxies confiáveis devolvidos por padrão: nenhuma rede, `X-Forwarded-For`. */
export const trustedProxies: TrustedProxies = { cidrs: [], header: 'x_forwarded_for' }

/**
 * Tráfego da última hora em dois passos de 60 s: 7200 requisições, 72 com 5xx, dois
 * hosts, o segundo com p95 acima de 30 s.
 */
export const traffic: Traffic = {
  step_secs: 60,
  points: [
    {
      at: '2026-11-19T14:00:00Z',
      requests: 3600,
      s2xx: 3500,
      s3xx: 20,
      s4xx: 44,
      s5xx: 36,
      no_response: 0,
      bytes_sent: 1_048_576,
      p50_ms: 10,
      p95_ms: 100,
      p99_ms: 250,
      upstream_p95_ms: 50,
    },
    {
      at: '2026-11-19T14:01:00Z',
      requests: 3600,
      s2xx: 3500,
      s3xx: 20,
      s4xx: 44,
      s5xx: 36,
      no_response: 0,
      bytes_sent: 1_048_576,
      p50_ms: 10,
      p95_ms: 100,
      p99_ms: null,
      upstream_p95_ms: 50,
    },
  ],
  hosts: [
    { host: 'app.exemplo.test', requests: 7000, s5xx: 2, p95_ms: 100 },
    { host: 'lento.exemplo.test', requests: 200, s5xx: 70, p95_ms: null },
  ],
  totals: {
    requests: 7200,
    s5xx: 72,
    bytes_sent: 2_097_152,
    p50_ms: 10,
    p95_ms: 100,
    p99_ms: 250,
  },
}

/** Tráfego da última hora sem nenhuma requisição. */
export const emptyTraffic: Traffic = {
  step_secs: 60,
  points: [],
  hosts: [],
  totals: { requests: 0, s5xx: 0, bytes_sent: 0, p50_ms: null, p95_ms: null, p99_ms: null },
}

/**
 * Monta a resposta de uma listagem de página única.
 *
 * Não modifica o argumento.
 *
 * @param items Registros da página.
 * @returns Resposta 200 com `items` e `next_cursor` nulo.
 */
export function page<T>(items: T[]) {
  return HttpResponse.json<Page<T>>({ items, next_cursor: null })
}

/**
 * Monta uma resposta de erro no formato da API.
 *
 * Não modifica os argumentos.
 *
 * @param status Status HTTP.
 * @param code Classe do erro.
 * @param message Descrição legível.
 * @param fields Mensagens por campo, em erros de validação.
 * @returns Resposta com o corpo `{ error: { code, message, fields } }`.
 */
export function apiError(
  status: number,
  code: ErrorCode,
  message: string,
  fields?: Record<string, string>,
) {
  return HttpResponse.json({ error: { code, message, fields } }, { status })
}

/**
 * Respostas padrão: sessão de {@link admin} e leituras com os dados de teste deste
 * arquivo. Não há handler padrão de escrita: cada teste registra as que exercita.
 */
export const handlers = [
  http.get(`${API}/auth/me`, () => HttpResponse.json(admin)),
  http.get(`${API}/overview`, () => HttpResponse.json(overview)),
  http.get(`${API}/pools`, () => page([pool])),
  http.get(`${API}/pools/:id`, () => HttpResponse.json(pool)),
  http.get(`${API}/pools/:id/health`, () => HttpResponse.json(poolHealth)),
  http.get(`${API}/http-hosts`, () => page([host])),
  http.get(`${API}/http-hosts/:id`, () => HttpResponse.json(host)),
  http.get(`${API}/edges`, () => page([edge1, edge2])),
  http.get(`${API}/edges/:id/status`, () => apiError(404, 'not_found', 'sem relatório')),
  http.get(`${API}/users`, () => page([admin, viewer])),
  http.get(`${API}/streams`, () => page([])),
  http.get(`${API}/access-lists`, () => page([])),
  http.get(`${API}/certificates`, () => page([])),
  http.get(`${API}/dns-credentials`, () => page([])),
  http.get(`${API}/audit`, () => page([])),
  http.get(`${API}/tunnels`, () => page([])),
  http.get(`${API}/settings/tunnel-access`, () => HttpResponse.json({ cidrs: [] })),
  http.get(`${API}/settings/acme`, () => HttpResponse.json(acmeSettings)),
  http.get(`${API}/settings/trusted-proxies`, () => HttpResponse.json(trustedProxies)),
  http.get(`${API}/traffic`, () => HttpResponse.json(traffic)),
]

/** Servidor MSW usado por todos os testes; iniciado e encerrado em `setup.ts`. */
export const server = setupServer(...handlers)

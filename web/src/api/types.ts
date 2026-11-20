/** Identificador de entidade: UUID em texto. */
export type Id = string

/** Usuário da interface de gestão. */
export type User = {
  /** Identificador do usuário. */
  id: Id
  /** E-mail em minúsculas, usado no login. */
  email: string
  /** `admin` lê e escreve; `viewer` só lê. */
  role: 'admin' | 'viewer'
  /** `true` impede o login e invalida as sessões. */
  disabled: boolean
  /** Instante da criação, ISO 8601. */
  created_at: string
}

/** Corpo de `POST users` (os três campos) e de `PATCH users/{id}` (sem `email`). */
export type UserInput = {
  /** E-mail do novo usuário; só na criação. */
  email?: string
  /** Senha com 12 ou mais caracteres; ausente na edição mantém a atual. */
  password?: string
  /** Perfil. */
  role?: User['role']
  /** Bloqueio do usuário; só na edição. */
  disabled?: boolean
}

/** Instância Pingora cadastrada na gestão. */
export type Edge = {
  /** Identificador da instância. */
  id: Id
  /** Nome único. */
  name: string
  /** `true` recusa o token da instância. */
  disabled: boolean
  /** Instante do cadastro, ISO 8601. */
  created_at: string
  /** `true` quando o último relatório chegou há menos de 30 segundos. */
  online: boolean
  /** Versão de configuração em uso; `null` sem relatório. */
  applied_version: number | null
  /** Instante do último relatório, ISO 8601; `null` sem relatório. */
  last_seen_at: string | null
}

/** Resposta de `POST edges` e de `POST edges/{id}/rotate-token`: a instância e seu token em claro. */
export type EdgeWithToken = Edge & {
  /** Token de acesso; só aparece nestas duas respostas. */
  token: string
}

/** Corpo de `POST edges` (`name`) e de `PATCH edges/{id}` (`disabled`). */
export type EdgeInput = {
  /** Nome da nova instância. */
  name?: string
  /** Bloqueio da instância. */
  disabled?: boolean
}

/** Saúde de um endereço resolvido de um destino, vista por uma instância. */
export type BackendStatus = {
  /** Endereço como configurado no destino. */
  target: string
  /** Endereço `ip:porta` resolvido. */
  resolved: string
  /** `true` quando habilitado e saudável. */
  ready: boolean
}

/** Relatório de estado enviado por uma instância. */
export type StatusReport = {
  /** Formato do documento. */
  schema: number
  /** Versão de snapshot em uso; 0 antes do primeiro snapshot. */
  applied_version: number
  /** Saúde dos destinos de cada pool em uso. */
  pools: { pool_id: Id; backends: BackendStatus[] }[]
  /** Streams cuja porta não pôde ser aberta. */
  stream_errors: { stream_id: Id; listen_port: number; error: string }[]
  /** Problemas ao aplicar o snapshot atual. */
  apply_errors: string[]
}

/** Resposta de `GET edges/{id}/status`. */
export type EdgeStatus = {
  /** Instante em que a gestão recebeu o relatório, ISO 8601. */
  received_at: string
  /** Último relatório da instância. */
  report: StatusReport
}

/** Um destino de um pool. */
export type Target = {
  /** `host:porta`; `host` é um IP ou um nome DNS. */
  address: string
  /** Peso relativo, de 1 a 1000. */
  weight: number
  /** `false` mantém o destino no pool sem receber tráfego (drenado). */
  enabled: boolean
}

/** Cadência e limiares de um health check. */
export type HcParams = {
  /** Segundos entre duas passadas. */
  interval_secs: number
  /** Tempo máximo de uma verificação, em milissegundos. */
  timeout_ms: number
  /** Falhas seguidas para marcar o destino como doente. */
  fail_threshold: number
  /** Sucessos seguidos para marcar o destino como saudável. */
  success_threshold: number
}

/**
 * Verificação ativa de saúde dos destinos de um pool: `none` não verifica, `tcp` abre
 * uma conexão, `http` espera `expect_status` em `GET path` com o cabeçalho `Host` igual
 * a `host`.
 */
export type HealthCheck =
  | { kind: 'none' }
  | { kind: 'tcp'; params: HcParams }
  | { kind: 'http'; params: HcParams; path: string; host: string; expect_status: number }

/** Limites de tempo da conexão com o destino, em milissegundos. */
export type Timeouts = {
  /** Abertura da conexão. */
  connect_ms: number
  /** Espera por dados do destino. */
  read_ms: number
  /** Envio de dados ao destino. */
  write_ms: number
  /** Conexão ociosa mantida para reuso. */
  idle_ms: number
}

/** Conjunto de servidores de destino com balanceamento e health check. */
export type Pool = {
  /** Identificador do pool. */
  id: Id
  /** Nome único. */
  name: string
  /** Algoritmo de escolha do destino. */
  algorithm: 'round_robin' | 'random' | 'ip_hash'
  /** Destinos; nunca vazio. */
  targets: Target[]
  /** TLS na conexão com o destino; `null` conecta em texto puro. */
  upstream_tls: { sni: string; verify: boolean } | null
  /** Verificação ativa de saúde. */
  health_check: HealthCheck
  /** Limites de tempo da conexão com o destino. */
  timeouts: Timeouts
  /**
   * Protocolo com os destinos: `http1` é HTTP/1.1; `http2` é HTTP/2, sem TLS por
   * conhecimento prévio. Ausente no corpo enviado vale `http1`.
   */
  protocol: UpstreamProtocol
  /** Versão da linha, devolvida no `PUT` para detectar edição concorrente. */
  row_version: number
}

/** Protocolo que as instâncias falam com os destinos de um pool. */
export type UpstreamProtocol = 'http1' | 'http2'

/** Corpo de `POST pools` e de `PUT pools/{id}`; `row_version` é obrigatório no `PUT`. */
export type PoolInput = Omit<Pool, 'id' | 'row_version'> & { row_version?: number }

/** Resposta de `GET pools/{id}/health`: a saúde dos destinos do pool em cada instância. */
export type PoolHealth = {
  /** Uma entrada por instância cadastrada; `backends` é vazio quando ela não reportou o pool. */
  edges: { edge_id: Id; edge_name: string; online: boolean; backends: BackendStatus[] }[]
}

/** Restrição de acesso por IP e por autenticação básica. */
export type AccessList = {
  /** Identificador da lista. */
  id: Id
  /** Nome único. */
  name: string
  /** `all` exige todas as verificações configuradas; `any` exige uma. */
  satisfy: 'all' | 'any'
  /** Regras de IP avaliadas em ordem; vale a primeira que casar. */
  ip_rules: { action: 'allow' | 'deny'; cidr: string }[]
  /** Usuários aceitos; a senha nunca é devolvida. */
  basic_users: { username: string }[]
  /** Versão da linha, devolvida no `PUT` para detectar edição concorrente. */
  row_version: number
}

/**
 * Corpo de `POST access-lists` e de `PUT access-lists/{id}`. Um usuário sem `password`
 * mantém a senha atual; `row_version` é obrigatório no `PUT`.
 */
export type AccessListInput = Omit<AccessList, 'id' | 'basic_users' | 'row_version'> & {
  basic_users: { username: string; password?: string }[]
  row_version?: number
}

/** Certificado TLS enviado pelo usuário (`custom`) ou emitido por Let's Encrypt (`acme`). */
export type Certificate = {
  /** Identificador do certificado. */
  id: Id
  /** Nome único. */
  name: string
  /** Origem do certificado. */
  source: 'acme' | 'custom'
  /** Domínios cobertos. */
  domains: string[]
  /** Desafio ACME; `null` em certificado `custom`. */
  challenge: 'http-01' | 'dns-01' | null
  /** Credencial DNS usada no desafio `dns-01`. */
  dns_credential_id: Id | null
  /** `pending` até a primeira emissão; `active` quando há cadeia e chave. */
  status: 'pending' | 'active'
  /** Início da validade, ISO 8601. */
  not_before: string | null
  /** Fim da validade, ISO 8601. */
  not_after: string | null
  /** Instante a partir do qual a renovação é tentada, ISO 8601. */
  renew_after: string | null
  /** Tentativas de emissão desde o último sucesso. */
  attempts: number
  /** Instante da próxima tentativa, ISO 8601. */
  next_attempt_at: string
  /** Erro da última tentativa. */
  last_error: string | null
  /** Versão da linha. */
  row_version: number
}

/** Corpo de `POST certificates`: upload de PEM ou pedido de emissão por Let's Encrypt. */
export type CertificateCreate =
  | { name: string; source: 'custom'; cert_chain_pem: string; private_key_pem: string }
  | {
      name: string
      source: 'acme'
      domains: string[]
      challenge: 'http-01' | 'dns-01'
      dns_credential_id?: Id
    }

/** Credencial de um provedor DNS usada no desafio `dns-01`; o segredo nunca é devolvido. */
export type DnsCredential = {
  /** Identificador da credencial. */
  id: Id
  /** Nome único. */
  name: string
  /** Provedor DNS. */
  provider: 'cloudflare' | 'route53'
  /** Instante da criação, ISO 8601. */
  created_at: string
  /** Versão da linha, devolvida no `PUT` para detectar edição concorrente. */
  row_version: number
}

/**
 * Corpo de `POST dns-credentials` e de `PUT dns-credentials/{id}`; o formato de `secret`
 * depende do provedor e `row_version` é obrigatório no `PUT`.
 */
export type DnsCredentialInput = (
  | { name: string; provider: 'cloudflare'; secret: { api_token: string } }
  | {
      name: string
      provider: 'route53'
      secret: { access_key_id: string; secret_access_key: string }
    }
) & { row_version?: number }

/**
 * Ação de um host ou de uma regra: `proxy` encaminha a um pool; `redirect` responde com
 * `status` e `Location` em `target`, que é `http(s)://autoridade` com caminho opcional ou
 * só um caminho iniciado por `/` (no mesmo host da requisição). `preserve_path` anexa o
 * caminho e a query da requisição ao destino e só é aceito com destino sem caminho.
 */
export type HostAction =
  | { kind: 'proxy'; pool_id: Id; preserve_host: boolean }
  | { kind: 'redirect'; target: string; status: 301 | 302 | 307 | 308; preserve_path: boolean }

/**
 * Como o caminho de uma {@link PathRule} é comparado: `exact` exige igualdade; `prefix`,
 * que o caminho da requisição comece pelo texto, caractere a caractere.
 */
export type PathMatchKind = 'exact' | 'prefix'

/** Ação de um host para as requisições cujo caminho, sem a query, casa com a regra. */
export type PathRule = {
  /** Forma de comparação. */
  match_kind: PathMatchKind
  /** Texto comparado; começa com `/`, até 2048 caracteres, sem espaço, `?` nem `#`. */
  path: string
  /** O que fazer com a requisição. */
  action: HostAction
}

/** Um conjunto de domínios e o que as instâncias fazem com as requisições deles. */
export type HttpHost = {
  /** Identificador do host. */
  id: Id
  /** Domínios atendidos; nunca vazio. */
  domains: string[]
  /** O que fazer com a requisição quando nenhuma regra de `rules` casa. */
  action: HostAction
  /**
   * Regras por caminho, até 50, avaliadas em ordem antes de `action`; a primeira que
   * casa define a ação. Ausente no corpo enviado vale `[]`.
   */
  rules: PathRule[]
  /** Certificado servido para os domínios; `null` usa o padrão da instância. */
  certificate_id: Id | null
  /** Redireciona HTTP para HTTPS; exige certificado. */
  force_https: boolean
  /** Envia `Strict-Transport-Security`; exige `force_https`. */
  hsts: boolean
  /** Lista de acesso aplicada antes da ação. */
  access_list_id: Id | null
  /**
   * Túnel pelo qual o host é publicado; `null` atende o host na porta aberta. Não é
   * aceito com domínio curinga.
   */
  tunnel_id: Id | null
  /** `false` tira o host do snapshot das instâncias. */
  enabled: boolean
  /** Versão da linha, devolvida no `PUT` para detectar edição concorrente. */
  row_version: number
  /** Instante da criação, ISO 8601. */
  created_at: string
  /** Instante da última alteração, ISO 8601. */
  updated_at: string
}

/** Corpo de `POST http-hosts` e de `PUT http-hosts/{id}`; `row_version` é obrigatório no `PUT`. */
export type HttpHostInput = Omit<HttpHost, 'id' | 'created_at' | 'updated_at' | 'row_version'> & {
  row_version?: number
}

/** Porta TCP encaminhada a um pool. */
export type Stream = {
  /** Identificador do stream. */
  id: Id
  /** Nome único. */
  name: string
  /** Porta em que as instâncias escutam, de 1 a 65535. */
  listen_port: number
  /** Pool de destino. */
  pool_id: Id
  /** `false` tira o stream do snapshot das instâncias. */
  enabled: boolean
  /** Versão da linha, devolvida no `PUT` para detectar edição concorrente. */
  row_version: number
}

/** Corpo de `POST streams` e de `PUT streams/{id}`; `row_version` é obrigatório no `PUT`. */
export type StreamInput = Omit<Stream, 'id' | 'row_version'> & { row_version?: number }

/** Configuração da emissão por Let's Encrypt. */
export type AcmeSettings = {
  /** Diretório ACME usado nas emissões. */
  directory: 'staging' | 'production'
  /** E-mail de contato da conta ACME. */
  contact_email: string
}

/**
 * Corpo de `GET` e de `PUT settings/trusted-proxies`: de onde as instâncias tiram o
 * endereço do cliente quando a conexão chega por um proxy confiável.
 */
export type TrustedProxies = {
  /** Redes em CIDR cujos endereços são proxies confiáveis, até 200; vazia desliga o recurso. */
  cidrs: string[]
  /** Cabeçalho lido quando quem conecta é um proxy confiável. */
  header: 'x_forwarded_for' | 'cf_connecting_ip'
}

/**
 * Corpo de `GET` e de `PUT settings/tunnel-access`: as redes que alcançam os hosts
 * publicados por túnel diretamente, sem passar pelo túnel.
 */
export type TunnelAccess = {
  /**
   * Redes em CIDR, até 200; vazia deixa só o próprio computador da instância alcançar os
   * hosts de túnel.
   */
  cidrs: string[]
}

/**
 * Estado de um nome público de um túnel no DNS:
 * - `pending`: o registro do túnel ainda não foi gravado;
 * - `needs_confirmation`: o nome já tem registros, que só são trocados pelo do túnel
 *   depois da confirmação;
 * - `applied`: o registro do túnel está gravado;
 * - `restoring`: o nome saiu do túnel e os registros anteriores estão sendo recolocados.
 */
export type TunnelHostnameState = 'pending' | 'needs_confirmation' | 'applied' | 'restoring'

/** Registro DNS encontrado num nome público antes da troca pelo do túnel. */
export type FoundDnsRecord = {
  /** Tipo do registro, como `A`, `AAAA` ou `CNAME`. */
  type: string
  /** Conteúdo do registro, como o endereço de um `A`. */
  content: string
  /** `true` quando o registro passa pelo proxy da Cloudflare. */
  proxied: boolean
}

/** Nome público publicado por um túnel: um domínio de um host que usa o túnel. */
export type TunnelHostname = {
  /** Domínio. */
  hostname: string
  /** Situação do registro DNS do nome. */
  state: TunnelHostnameState
  /** Erro da última tentativa de ajustar o DNS do nome. */
  last_error: string | null
  /** Registros encontrados no nome; só preenchido em `needs_confirmation`, vazio nos demais. */
  found: FoundDnsRecord[]
  /**
   * `false` enquanto o host ainda atende pela porta aberta, além do túnel; `true` quando
   * atende só pelo túnel. Ausente é tratado como `true`.
   */
  exclusive?: boolean
}

/** Nome que saiu do túnel e continua publicado na Cloudflare até `until`. */
export type TunnelDraining = {
  /** Domínio em escoamento. */
  hostname: string
  /** Instante em que o nome deixa de ser publicado pelo túnel, ISO 8601. */
  until: string
}

/** Processo `cloudflared` de um túnel numa instância, conforme o último relatório dela. */
export type TunnelConnector = {
  /** Identificador da instância. */
  edge_id: Id
  /** Nome da instância. */
  edge_name: string
  /** `true` quando o processo está em execução. */
  running: boolean
  /** Motivo da última parada ou da falha ao iniciar. */
  last_error: string | null
}

/** Estado de um túnel informado pela Cloudflare. */
export type TunnelCfStatus = 'inactive' | 'healthy' | 'degraded' | 'down'

/** Túnel da Cloudflare pelo qual hosts podem ser publicados. */
export type Tunnel = {
  /** Identificador do túnel na gestão. */
  id: Id
  /** Nome único. */
  name: string
  /** Credencial DNS da Cloudflare usada para criar o túnel e gravar o DNS. */
  dns_credential_id: Id
  /**
   * `pending` enquanto o túnel ou o token ainda não existem na Cloudflare; `active`
   * depois; `deleting` durante a remoção, até o túnel sair da listagem.
   */
  state: 'pending' | 'active' | 'deleting'
  /** Identificador do túnel na Cloudflare; `null` antes da criação. */
  cf_tunnel_id: string | null
  /** Estado na Cloudflare; `null` enquanto desconhecido. */
  cf_status: TunnelCfStatus | null
  /** Tentativas de sincronização desde o último sucesso. */
  attempts: number
  /** Instante da próxima tentativa, ISO 8601. */
  next_attempt_at: string
  /** Erro da última tentativa de sincronização. */
  last_error: string | null
  /** Nomes públicos dos hosts que usam o túnel. */
  hostnames: TunnelHostname[]
  /** Nomes que saíram do túnel e ainda estão em escoamento. Ausente é tratado como vazio. */
  draining?: TunnelDraining[]
  /** Processo do túnel em cada instância que o reportou. */
  connectors: TunnelConnector[]
  /** Versão da linha. */
  row_version: number
  /** Instante da criação, ISO 8601. */
  created_at: string
}

/** Corpo de `POST tunnels`. */
export type TunnelCreate = {
  /** Nome do túnel. */
  name: string
  /** Credencial DNS do provedor `cloudflare`. */
  dns_credential_id: Id
}

/** Resposta de `GET settings/trusted-proxies/cloudflare`: as faixas publicadas pela Cloudflare. */
export type CloudflareRanges = {
  /** Redes IPv4 e IPv6 em CIDR. */
  cidrs: string[]
}

/** Intervalo aceito por `GET traffic`: última hora, 6 horas, 24 horas ou 7 dias. */
export type TrafficRange = '1h' | '6h' | '24h' | '7d'

/**
 * Tráfego somado das instâncias e hosts filtrados num passo do intervalo. Os percentis
 * são o limite superior da faixa do histograma, em milissegundos; `null` quando não
 * houve requisição ou quando caem acima de 30 segundos.
 */
export type TrafficPoint = {
  /** Início do passo, ISO 8601. */
  at: string
  /** Requisições encerradas no passo. */
  requests: number
  /** Respostas 2xx. */
  s2xx: number
  /** Respostas 3xx. */
  s3xx: number
  /** Respostas 4xx. */
  s4xx: number
  /** Respostas 5xx. */
  s5xx: number
  /** Requisições encerradas sem resposta. */
  no_response: number
  /** Bytes de corpo enviados aos clientes. */
  bytes_sent: number
  /** Mediana da duração total. */
  p50_ms: number | null
  /** Percentil 95 da duração total. */
  p95_ms: number | null
  /** Percentil 99 da duração total. */
  p99_ms: number | null
  /** Percentil 95 do tempo até o destino responder. */
  upstream_p95_ms: number | null
}

/** Tráfego de um host no intervalo inteiro. */
export type HostTraffic = {
  /** Primeiro domínio do host, ou o rótulo de host desconhecido. */
  host: string
  /** Requisições encerradas. */
  requests: number
  /** Respostas 5xx. */
  s5xx: number
  /** Percentil 95 da duração total, em milissegundos; `null` como em {@link TrafficPoint}. */
  p95_ms: number | null
}

/** Resposta de `GET traffic`. */
export type Traffic = {
  /** Duração de cada passo de `points`, em segundos. */
  step_secs: number
  /** Todos os passos do intervalo em ordem cronológica, com zeros onde não houve tráfego. */
  points: TrafficPoint[]
  /** Hosts em ordem decrescente de `requests`, no máximo 50. */
  hosts: HostTraffic[]
  /** Somas do intervalo inteiro; percentis em milissegundos, como em {@link TrafficPoint}. */
  totals: {
    /** Requisições encerradas. */
    requests: number
    /** Respostas 5xx. */
    s5xx: number
    /** Bytes de corpo enviados aos clientes. */
    bytes_sent: number
    /** Mediana da duração total. */
    p50_ms: number | null
    /** Percentil 95 da duração total. */
    p95_ms: number | null
    /** Percentil 99 da duração total. */
    p99_ms: number | null
  }
}

/** Registro de auditoria de uma mutação ou de um login. */
export type AuditEntry = {
  /** Número sequencial do registro. */
  id: number
  /** Instante do registro, ISO 8601. */
  at: string
  /** Quem agiu: e-mail do usuário ou nome de um processo interno. */
  actor: string
  /** `create`, `update`, `delete`, `login`, `issue` ou `renew`. */
  action: string
  /** Tipo da entidade afetada. */
  entity_type: string
  /** Identificador da entidade afetada. */
  entity_id: string
  /** Versão de configuração criada pela mutação; `null` quando não altera a configuração. */
  config_version: number | null
  /** Entidade antes da mutação, sem segredos; `null` em criação. */
  before: unknown
  /** Entidade depois da mutação, sem segredos; `null` em exclusão. */
  after: unknown
}

/** Resposta de `GET overview`. */
export type Overview = {
  /** Versão atual da configuração. */
  config_version: number
  /** Todas as instâncias cadastradas. */
  edges: Edge[]
  /** Quantidade de registros por recurso. */
  counts: { http_hosts: number; pools: number; streams: number; certificates: number }
  /** Certificados que vencem em menos de 30 dias. */
  certificates_expiring: { id: Id; name: string; not_after: string }[]
}

/** Página de uma listagem paginada por cursor. */
export type Page<T> = {
  /** Registros da página, na ordenação estável do recurso. */
  items: T[]
  /** Cursor da página seguinte; `null` na última. */
  next_cursor: string | null
}

/** Código de erro devolvido pela API. */
export type ErrorCode =
  | 'validation'
  | 'unauthorized'
  | 'forbidden'
  | 'not_found'
  | 'conflict'
  | 'in_use'
  | 'unavailable'

/** Corpo de toda resposta de erro da API. */
export type ErrorBody = {
  error: {
    /** Classe do erro. */
    code: ErrorCode
    /** Descrição legível. */
    message: string
    /** Em `validation`, a mensagem de cada campo recusado, por nome do campo. */
    fields?: Record<string, string>
  }
}

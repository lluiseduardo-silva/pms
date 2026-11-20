import {
  useMutation,
  useQueries,
  useQuery,
  useQueryClient,
  type UseMutationResult,
  type UseQueryResult,
} from '@tanstack/react-query'
import { ApiError, queryString, request } from './client'
import type {
  AccessList,
  AccessListInput,
  AcmeSettings,
  AuditEntry,
  Certificate,
  CloudflareRanges,
  CertificateCreate,
  DnsCredential,
  DnsCredentialInput,
  Edge,
  EdgeInput,
  EdgeStatus,
  HttpHost,
  HttpHostInput,
  Id,
  Overview,
  Page,
  Pool,
  PoolHealth,
  PoolInput,
  Stream,
  StreamInput,
  Traffic,
  TrafficRange,
  TrustedProxies,
  Tunnel,
  TunnelAccess,
  TunnelCreate,
  User,
  UserInput,
} from './types'

/** Intervalo de atualização das telas de estado, em milissegundos. */
const LIVE_INTERVAL_MS = 5_000

/** Intervalo de atualização da tela de desempenho, em milissegundos. */
const TRAFFIC_INTERVAL_MS = 10_000

/** Chave de cache da resposta de `GET settings/trusted-proxies`. */
const TRUSTED_PROXIES_KEY = ['settings/trusted-proxies']

/** Chave de cache da resposta de `GET settings/tunnel-access`. */
const TUNNEL_ACCESS_KEY = ['settings/tunnel-access']

/** Chave de cache da resposta de `GET overview`. */
const OVERVIEW_KEY = ['overview']

/** Parâmetros de uma listagem (`limit`, `cursor` e filtros); valores vazios são omitidos. */
export type ListParams = Record<string, string | undefined>

/** Parâmetros que pedem a maior página aceita pela API, usados para preencher seletores. */
export const ALL: ListParams = { limit: '200' }

/**
 * Escrita em um recurso:
 * - `create`: `POST recurso` com `body`;
 * - `update`: `PUT` ou `PATCH recurso/{id}` com `body`, conforme o recurso;
 * - `delete`: `DELETE recurso/{id}`;
 * - `action`: `method recurso/{id}/{name}` com `body` opcional.
 */
export type Write<B> =
  | { op: 'create'; body: B }
  | { op: 'update'; id: Id; body: B }
  | { op: 'delete'; id: Id }
  | { op: 'action'; id: Id; name: string; method: 'POST' | 'PATCH'; body?: unknown }

/**
 * Acesso a um recurso da API: `T` é o registro listado, `B` o corpo de criação e de
 * edição, `R` a resposta das escritas.
 */
export type Resource<T, B, R = T> = {
  /** Caminho do recurso relativo a `/api/v1/`. */
  path: string
  /**
   * Hook que lista uma página do recurso. Não altera nada no servidor.
   *
   * @param params Paginação e filtros.
   * @param live `true` refaz a consulta a cada 5 segundos.
   * @returns A consulta com a página; o erro é sempre um `ApiError`.
   */
  useList: (params?: ListParams, live?: boolean) => UseQueryResult<Page<T>, ApiError>
  /**
   * Hook de escrita no recurso. Cada escrita bem-sucedida altera o servidor e invalida
   * o cache das consultas do recurso e de `overview`.
   *
   * @returns A mutação; resolve com a resposta do servidor, ou `null` em `delete`, e
   *   rejeita com `ApiError`.
   */
  useMutation: () => UseMutationResult<R | null, ApiError, Write<B>>
  /**
   * Busca um registro pelo identificador; ausente nos recursos cuja API não tem leitura
   * por identificador. Não altera nada no servidor nem no cache.
   *
   * @param id Identificador do registro.
   * @returns O registro.
   * @throws ApiError Conforme `request`; 404 quando o registro não existe.
   */
  fetchOne?: (id: Id) => Promise<T>
}

/**
 * Executa uma escrita na API.
 *
 * Altera o servidor conforme `write`. Não modifica os argumentos.
 *
 * @param path Caminho do recurso relativo a `/api/v1/`.
 * @param updateMethod Método usado em `update`.
 * @param write Escrita a executar.
 * @returns A resposta do servidor; `null` em `delete`.
 * @throws ApiError Conforme `request`.
 */
async function execute<B, R>(
  path: string,
  updateMethod: 'PUT' | 'PATCH',
  write: Write<B>,
): Promise<R | null> {
  switch (write.op) {
    case 'create':
      return request<R>('POST', path, write.body)
    case 'update':
      return request<R>(updateMethod, `${path}/${write.id}`, write.body)
    case 'delete':
      await request<void>('DELETE', `${path}/${write.id}`)
      return null
    case 'action':
      return request<R>(write.method, `${path}/${write.id}/${write.name}`, write.body)
  }
}

/**
 * Cria o acesso a um recurso da API.
 *
 * Não chama o servidor nem modifica os argumentos.
 *
 * @param path Caminho do recurso relativo a `/api/v1/`.
 * @param updateMethod Método que o recurso usa em `update`.
 * @param byId `true` quando a API tem `GET recurso/{id}`.
 * @returns Os hooks de listagem e de escrita e, com `byId`, a busca por identificador.
 */
function defineResource<T, B, R = T>(
  path: string,
  updateMethod: 'PUT' | 'PATCH' = 'PUT',
  byId = true,
): Resource<T, B, R> {
  return {
    path,
    useList: (params = {}, live = false) =>
      useQuery<Page<T>, ApiError>({
        queryKey: [path, 'list', params],
        queryFn: () => request<Page<T>>('GET', path + queryString(params)),
        refetchInterval: live ? LIVE_INTERVAL_MS : false,
      }),
    useMutation: () => {
      const client = useQueryClient()
      return useMutation<R | null, ApiError, Write<B>>({
        mutationFn: (write) => execute<B, R>(path, updateMethod, write),
        onSuccess: async () => {
          await Promise.all([
            client.invalidateQueries({ queryKey: [path] }),
            client.invalidateQueries({ queryKey: OVERVIEW_KEY }),
          ])
        },
      })
    },
    fetchOne: byId ? (id) => request<T>('GET', `${path}/${id}`) : undefined,
  }
}

/** Usuários da interface. */
export const users = defineResource<User, UserInput>('users', 'PATCH', false)
/** Instâncias Pingora; criação e rotação devolvem também o `token`. */
export const edges = defineResource<Edge, EdgeInput, Edge & { token?: string }>(
  'edges',
  'PATCH',
  false,
)
/** Pools de destinos. */
export const pools = defineResource<Pool, PoolInput>('pools')
/** Listas de acesso. */
export const accessLists = defineResource<AccessList, AccessListInput>('access-lists')
/** Certificados; não aceitam `update`. */
export const certificates = defineResource<Certificate, CertificateCreate>('certificates')
/**
 * Credenciais de provedor DNS. A API não tem `GET dns-credentials/{id}`: `fetchOne`
 * procura o registro nas 200 primeiras credenciais por nome e lança `ApiError` 404
 * quando não o encontra.
 */
export const dnsCredentials: Resource<DnsCredential, DnsCredentialInput> = {
  ...defineResource<DnsCredential, DnsCredentialInput>('dns-credentials', 'PUT', false),
  fetchOne: async (id) => {
    const page = await request<Page<DnsCredential>>('GET', 'dns-credentials' + queryString(ALL))
    const found = page.items.find((item) => item.id === id)
    if (!found) throw new ApiError(404, 'not_found', 'Credencial não encontrada')
    return found
  },
}
/** Hosts HTTP. */
export const hosts = defineResource<HttpHost, HttpHostInput>('http-hosts')
/**
 * Túneis da Cloudflare; não aceitam `update`. As ações são `sync` (`POST`, sem corpo) e
 * `dns/confirm` (`POST` com `{ hostname }`).
 */
export const tunnels = defineResource<Tunnel, TunnelCreate>('tunnels')
/** Streams TCP. */
export const streams = defineResource<Stream, StreamInput>('streams')
/** Auditoria; somente leitura, filtrada por `entity_type` e `entity_id`. */
export const audit = defineResource<AuditEntry, never>('audit', 'PUT', false)

/**
 * Hook com o resumo do sistema, refeito a cada 5 segundos. Não altera nada no servidor.
 *
 * @returns A consulta de `GET overview`.
 */
export function useOverview(): UseQueryResult<Overview, ApiError> {
  return useQuery<Overview, ApiError>({
    queryKey: OVERVIEW_KEY,
    queryFn: () => request<Overview>('GET', 'overview'),
    refetchInterval: LIVE_INTERVAL_MS,
  })
}

/**
 * Hook com um pool. Não altera nada no servidor.
 *
 * @param id Identificador do pool.
 * @returns A consulta de `GET pools/{id}`; escritas em pools a invalidam.
 */
export function usePool(id: Id): UseQueryResult<Pool, ApiError> {
  return useQuery<Pool, ApiError>({
    queryKey: [pools.path, 'item', id],
    queryFn: () => request<Pool>('GET', `${pools.path}/${id}`),
  })
}

/**
 * Hook com a saúde dos destinos de um pool em cada instância, refeito a cada 5 segundos.
 * Não altera nada no servidor.
 *
 * @param id Identificador do pool.
 * @returns A consulta de `GET pools/{id}/health`.
 */
export function usePoolHealth(id: Id): UseQueryResult<PoolHealth, ApiError> {
  return useQuery<PoolHealth, ApiError>({
    queryKey: [pools.path, 'health', id],
    queryFn: () => request<PoolHealth>('GET', `pools/${id}/health`),
    refetchInterval: LIVE_INTERVAL_MS,
  })
}

/**
 * Busca o último relatório de uma instância.
 *
 * Não altera nada no servidor.
 *
 * @param id Identificador da instância.
 * @returns O relatório; `null` quando a instância ainda não enviou nenhum (404).
 * @throws ApiError Conforme `request`, exceto 404.
 */
async function fetchEdgeStatus(id: Id): Promise<EdgeStatus | null> {
  try {
    return await request<EdgeStatus>('GET', `edges/${id}/status`)
  } catch (error) {
    if (error instanceof ApiError && error.status === 404) return null
    throw error
  }
}

/**
 * Hook com os erros de abertura de porta reportados pelas instâncias, refeito a cada
 * 5 segundos. Não altera nada no servidor.
 *
 * Faz uma consulta de relatório por instância, até as 200 primeiras por nome.
 *
 * @returns Para cada identificador de stream com erro, uma linha `instância: erro` por
 *   instância afetada. Instâncias sem relatório ou cuja consulta falhou não contribuem.
 */
export function useStreamErrors(): Map<Id, string[]> {
  const list = edges.useList(ALL).data?.items ?? []
  const reports = useQueries({
    queries: list.map((edge) => ({
      queryKey: [edges.path, 'status', edge.id],
      queryFn: () => fetchEdgeStatus(edge.id),
      refetchInterval: LIVE_INTERVAL_MS,
    })),
  })
  const errors = new Map<Id, string[]>()
  reports.forEach((result, index) => {
    for (const failure of result.data?.report.stream_errors ?? []) {
      const lines = errors.get(failure.stream_id) ?? []
      lines.push(`${list[index].name}: ${failure.error}`)
      errors.set(failure.stream_id, lines)
    }
  })
  return errors
}

/**
 * Hook com a configuração ACME. Não altera nada no servidor.
 *
 * @returns A consulta de `GET settings/acme`.
 */
export function useAcmeSettings(): UseQueryResult<AcmeSettings, ApiError> {
  return useQuery<AcmeSettings, ApiError>({
    queryKey: ['settings/acme'],
    queryFn: () => request<AcmeSettings>('GET', 'settings/acme'),
  })
}

/**
 * Hook que grava a configuração ACME. Cada gravação bem-sucedida altera o servidor e
 * substitui o valor em cache de `settings/acme` pela resposta.
 *
 * @returns A mutação de `PUT settings/acme`; rejeita com `ApiError`.
 */
export function useSaveAcmeSettings(): UseMutationResult<AcmeSettings, ApiError, AcmeSettings> {
  const client = useQueryClient()
  return useMutation<AcmeSettings, ApiError, AcmeSettings>({
    mutationFn: (settings) => request<AcmeSettings>('PUT', 'settings/acme', settings),
    onSuccess: (saved) => client.setQueryData(['settings/acme'], saved),
  })
}

/** Filtros de `GET traffic`. */
export type TrafficParams = {
  /** Intervalo consultado, que termina agora. */
  range: TrafficRange
  /** Domínio do host; ausente ou vazio soma todos os hosts. */
  host?: string
  /** Identificador da instância; ausente ou vazio soma todas as instâncias. */
  edge_id?: Id
}

/**
 * Hook com a série e os totais de tráfego, refeito a cada 10 segundos. Não altera nada
 * no servidor.
 *
 * @param params Intervalo e filtros por host e por instância.
 * @returns A consulta de `GET traffic`; o erro é sempre um `ApiError`.
 */
export function useTraffic(params: TrafficParams): UseQueryResult<Traffic, ApiError> {
  return useQuery<Traffic, ApiError>({
    queryKey: ['traffic', params],
    queryFn: () => request<Traffic>('GET', 'traffic' + queryString(params)),
    refetchInterval: TRAFFIC_INTERVAL_MS,
  })
}

/**
 * Hook com a configuração de proxies confiáveis. Não altera nada no servidor.
 *
 * @returns A consulta de `GET settings/trusted-proxies`.
 */
export function useTrustedProxies(): UseQueryResult<TrustedProxies, ApiError> {
  return useQuery<TrustedProxies, ApiError>({
    queryKey: TRUSTED_PROXIES_KEY,
    queryFn: () => request<TrustedProxies>('GET', 'settings/trusted-proxies'),
  })
}

/**
 * Hook que grava a configuração de proxies confiáveis. Cada gravação bem-sucedida
 * altera o servidor, que leva a mudança às instâncias, e invalida o cache de
 * `settings/trusted-proxies`.
 *
 * @returns A mutação de `PUT settings/trusted-proxies`; rejeita com `ApiError`, que em
 *   `validation` traz o erro de cada rede recusada em `fields["cidrs.{índice}"]`.
 */
export function useSaveTrustedProxies(): UseMutationResult<unknown, ApiError, TrustedProxies> {
  const client = useQueryClient()
  return useMutation<unknown, ApiError, TrustedProxies>({
    mutationFn: (settings) => request<unknown>('PUT', 'settings/trusted-proxies', settings),
    onSuccess: () => client.invalidateQueries({ queryKey: TRUSTED_PROXIES_KEY }),
  })
}

/**
 * Hook com as redes de acesso direto aos hosts de túnel. Não altera nada no servidor.
 *
 * @returns A consulta de `GET settings/tunnel-access`.
 */
export function useTunnelAccess(): UseQueryResult<TunnelAccess, ApiError> {
  return useQuery<TunnelAccess, ApiError>({
    queryKey: TUNNEL_ACCESS_KEY,
    queryFn: () => request<TunnelAccess>('GET', 'settings/tunnel-access'),
  })
}

/**
 * Hook que grava as redes de acesso direto aos hosts de túnel. Cada gravação
 * bem-sucedida altera o servidor, que leva a mudança às instâncias, e substitui o valor
 * em cache de `settings/tunnel-access` pela lista normalizada da resposta.
 *
 * @returns A mutação de `PUT settings/tunnel-access`; rejeita com `ApiError`, que em
 *   `validation` traz o erro de cada rede recusada em `fields["cidrs.{índice}"]`.
 */
export function useSaveTunnelAccess(): UseMutationResult<TunnelAccess, ApiError, TunnelAccess> {
  const client = useQueryClient()
  return useMutation<TunnelAccess, ApiError, TunnelAccess>({
    mutationFn: (access) => request<TunnelAccess>('PUT', 'settings/tunnel-access', access),
    onSuccess: (saved) => client.setQueryData(TUNNEL_ACCESS_KEY, saved),
  })
}

/**
 * Busca as faixas de endereço publicadas pela Cloudflare, por meio da gestão.
 *
 * Não altera nada no servidor nem no cache.
 *
 * @returns As redes IPv4 e IPv6 em CIDR.
 * @throws ApiError Conforme `request`; `unavailable` quando a gestão não obtém as faixas.
 */
export async function fetchCloudflareRanges(): Promise<string[]> {
  const ranges = await request<CloudflareRanges>('GET', 'settings/trusted-proxies/cloudflare')
  return ranges.cidrs
}

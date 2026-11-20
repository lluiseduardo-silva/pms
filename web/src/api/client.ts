import type { ErrorBody, ErrorCode } from './types'

/** Prefixo de todas as rotas da API da interface. */
const BASE = '/api/v1/'

/** Tempo máximo de espera por uma resposta da API, em milissegundos. */
const TIMEOUT_MS = 30_000

/** Caminho da tela de login na SPA. */
export const LOGIN_PATH = '/login'

/** Método HTTP aceito por {@link request}. */
export type Method = 'GET' | 'POST' | 'PUT' | 'PATCH' | 'DELETE'

/**
 * Falha de uma chamada à API: resposta com status de erro, resposta ilegível, falha de
 * rede ou tempo esgotado.
 */
export class ApiError extends Error {
  /** Status HTTP da resposta; 0 quando não houve resposta. */
  readonly status: number
  /** Classe do erro; `unavailable` quando não houve resposta ou o corpo não é o esperado. */
  readonly code: ErrorCode
  /** Mensagem de cada campo recusado, por nome do campo; vazio fora de `validation`. */
  readonly fields: Record<string, string>

  /**
   * @param status Status HTTP da resposta; 0 quando não houve resposta.
   * @param code Classe do erro.
   * @param message Descrição legível.
   * @param fields Mensagens por campo.
   */
  constructor(
    status: number,
    code: ErrorCode,
    message: string,
    fields: Record<string, string> = {},
  ) {
    super(message)
    this.name = 'ApiError'
    this.status = status
    this.code = code
    this.fields = fields
  }
}

/**
 * Monta a query string de uma listagem.
 *
 * Não modifica o argumento.
 *
 * @param params Parâmetros por nome; valores `undefined` ou vazios são omitidos.
 * @returns `?a=1&b=2` com os valores codificados, ou texto vazio sem parâmetros.
 */
export function queryString(params: Record<string, string | undefined>): string {
  const search = new URLSearchParams()
  for (const [key, value] of Object.entries(params)) {
    if (value) search.set(key, value)
  }
  const text = search.toString()
  return text ? `?${text}` : ''
}

/**
 * Converte uma resposta de erro em {@link ApiError}.
 *
 * Consome o corpo de `response`.
 *
 * @param response Resposta com status fora de 2xx.
 * @returns O erro com código, mensagem e campos do corpo; com `unavailable` e uma
 *   mensagem genérica quando o corpo não segue o formato de erro da API.
 */
async function toApiError(response: Response): Promise<ApiError> {
  try {
    const body = (await response.json()) as Partial<ErrorBody>
    if (body.error?.code && typeof body.error.message === 'string') {
      return new ApiError(response.status, body.error.code, body.error.message, body.error.fields)
    }
  } catch {
    // Corpo vazio ou que não é JSON: cai na mensagem genérica abaixo.
  }
  return new ApiError(response.status, 'unavailable', `Erro ${response.status} no servidor`)
}

/**
 * Faz uma chamada à API da interface, com o cookie de sessão e limite de 30 segundos.
 *
 * Efeito no servidor conforme a rota. Numa resposta 401 recebida fora da tela de login,
 * navega a janela para {@link LOGIN_PATH} antes de lançar o erro. Não modifica os
 * argumentos.
 *
 * @param method Método HTTP.
 * @param path Caminho relativo a `/api/v1/`, sem barra inicial, com a query string.
 * @param body Valor enviado como JSON; `undefined` envia a requisição sem corpo.
 * @returns O corpo JSON da resposta; `undefined` em resposta 204.
 * @throws ApiError Com o status e o código da resposta quando o status não é 2xx; com
 *   status 0 e código `unavailable` em falha de rede, tempo esgotado ou resposta 2xx
 *   cujo corpo não é JSON.
 */
export async function request<T>(method: Method, path: string, body?: unknown): Promise<T> {
  let response: Response
  try {
    response = await fetch(BASE + path, {
      method,
      credentials: 'same-origin',
      // A API recusa método diferente de GET sem este cabeçalho, mesmo sem corpo.
      headers: method === 'GET' ? undefined : { 'Content-Type': 'application/json' },
      body: body === undefined ? undefined : JSON.stringify(body),
      signal: AbortSignal.timeout(TIMEOUT_MS),
    })
  } catch {
    throw new ApiError(0, 'unavailable', 'Servidor de gestão inacessível')
  }
  if (response.status === 401 && window.location.pathname !== LOGIN_PATH) {
    window.location.assign(LOGIN_PATH)
  }
  if (!response.ok) throw await toApiError(response)
  if (response.status === 204) return undefined as T
  try {
    return (await response.json()) as T
  } catch {
    throw new ApiError(0, 'unavailable', 'Resposta ilegível do servidor de gestão')
  }
}

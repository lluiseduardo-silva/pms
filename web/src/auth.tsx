import { Center, Loader } from '@mantine/core'
import { useQuery, useQueryClient } from '@tanstack/react-query'
import { createContext, useContext, type ReactNode } from 'react'
import { Navigate, Outlet } from 'react-router-dom'
import { ApiError, LOGIN_PATH, request } from './api/client'
import type { User } from './api/types'

/** Chave de cache da resposta de `GET auth/me`. */
const ME_KEY = ['auth/me']

/** Estado de autenticação exposto por {@link useAuth}. */
export type Auth = {
  /** Usuário da sessão; `null` sem sessão válida ou enquanto `loading`. */
  user: User | null
  /** `true` até a primeira resposta de `auth/me`. */
  loading: boolean
  /** `true` quando o usuário da sessão tem perfil `admin`. */
  isAdmin: boolean
  /**
   * Abre uma sessão. Cria a sessão no servidor (cookie) e recarrega `user`.
   *
   * @param email E-mail do usuário.
   * @param password Senha do usuário.
   * @throws ApiError 401 com credencial errada; demais conforme `request`.
   */
  login: (email: string, password: string) => Promise<void>
  /**
   * Encerra a sessão. Apaga a sessão no servidor e navega a janela para a tela de
   * login, o que descarta todo o estado da SPA.
   *
   * @throws ApiError Conforme `request`; a janela não navega nesse caso.
   */
  logout: () => Promise<void>
}

/** Contexto do estado de autenticação; `null` fora de um {@link AuthProvider}. */
const AuthContext = createContext<Auth | null>(null)

/**
 * Provê o estado de autenticação, lido de `GET auth/me`, aos componentes filhos.
 *
 * Não altera nada no servidor ao montar. Precisa estar dentro de um
 * `QueryClientProvider`.
 *
 * @param props.children Árvore que consome {@link useAuth}.
 */
export function AuthProvider({ children }: { children: ReactNode }) {
  const client = useQueryClient()
  const me = useQuery<User, ApiError>({
    queryKey: ME_KEY,
    queryFn: () => request<User>('GET', 'auth/me'),
    retry: false,
    staleTime: Infinity,
  })
  const user = me.data ?? null
  const auth: Auth = {
    user,
    loading: me.isPending,
    isAdmin: user?.role === 'admin',
    login: async (email, password) => {
      await request<void>('POST', 'auth/login', { email, password })
      await client.resetQueries({ queryKey: ME_KEY })
    },
    logout: async () => {
      await request<void>('POST', 'auth/logout')
      window.location.assign(LOGIN_PATH)
    },
  }
  return <AuthContext.Provider value={auth}>{children}</AuthContext.Provider>
}

/**
 * Hook com o estado de autenticação. Não altera estado algum.
 *
 * @returns O estado provido pelo {@link AuthProvider} mais próximo.
 * @throws Error Quando usado fora de um {@link AuthProvider}.
 */
export function useAuth(): Auth {
  const auth = useContext(AuthContext)
  if (!auth) throw new Error('useAuth fora de AuthProvider')
  return auth
}

/**
 * Rota de layout que só renderiza as rotas filhas com sessão válida: mostra um indicador
 * de carga enquanto `auth/me` não responde e navega para a tela de login sem sessão.
 *
 * Não altera estado além da navegação.
 */
export function RequireAuth() {
  const { user, loading } = useAuth()
  if (loading) {
    return (
      <Center h="100vh">
        <Loader />
      </Center>
    )
  }
  if (!user) return <Navigate to={LOGIN_PATH} replace />
  return <Outlet />
}

/**
 * Renderiza os filhos só para o perfil `admin`; usado em toda ação de escrita.
 *
 * Não altera estado algum.
 *
 * @param props.children Ação de escrita a esconder de quem não é `admin`.
 */
export function AdminOnly({ children }: { children: ReactNode }) {
  return useAuth().isAdmin ? <>{children}</> : null
}

import {
  ActionIcon,
  AppShell,
  Button,
  Group,
  MantineProvider,
  NavLink,
  Text,
  Title,
  useComputedColorScheme,
  useMantineColorScheme,
} from '@mantine/core'
import { Notifications } from '@mantine/notifications'
import { QueryClientProvider, type QueryClient } from '@tanstack/react-query'
import type { ReactNode } from 'react'
import { Link, Navigate, Outlet, Route, Routes, useLocation } from 'react-router-dom'
import { LOGIN_PATH } from './api/client'
import { AuthProvider, RequireAuth, useAuth } from './auth'
import { AccessLists } from './pages/AccessLists'
import { Audit } from './pages/Audit'
import { Certificates } from './pages/Certificates'
import { DnsCredentials } from './pages/DnsCredentials'
import { Edges } from './pages/Edges'
import { Hosts } from './pages/Hosts'
import { Login } from './pages/Login'
import { Overview } from './pages/Overview'
import { Performance } from './pages/Performance'
import { PoolDetail } from './pages/PoolDetail'
import { Pools } from './pages/Pools'
import { Settings } from './pages/Settings'
import { Streams } from './pages/Streams'
import { Tunnels } from './pages/Tunnels'
import { Users } from './pages/Users'

/** Uma tela do menu lateral. */
type Screen = {
  /** Caminho da rota. */
  path: string
  /** Texto do item de menu. */
  label: string
  /** Conteúdo da tela. */
  element: ReactNode
}

/** Telas autenticadas, na ordem do menu lateral. */
const SCREENS: Screen[] = [
  { path: '/', label: 'Visão geral', element: <Overview /> },
  { path: '/performance', label: 'Desempenho', element: <Performance /> },
  { path: '/hosts', label: 'Hosts', element: <Hosts /> },
  { path: '/pools', label: 'Pools', element: <Pools /> },
  { path: '/streams', label: 'Streams', element: <Streams /> },
  { path: '/access-lists', label: 'Listas de acesso', element: <AccessLists /> },
  { path: '/certificates', label: 'Certificados', element: <Certificates /> },
  { path: '/dns-credentials', label: 'Credenciais DNS', element: <DnsCredentials /> },
  { path: '/tunnels', label: 'Túneis', element: <Tunnels /> },
  { path: '/edges', label: 'Instâncias', element: <Edges /> },
  { path: '/users', label: 'Usuários', element: <Users /> },
  { path: '/audit', label: 'Auditoria', element: <Audit /> },
  { path: '/settings', label: 'Configurações', element: <Settings /> },
]

/**
 * Provedores de que toda a aplicação depende: tema, notificações, cache de consultas e
 * autenticação.
 *
 * O esquema de cores inicial é o do sistema; a escolha feita em {@link ColorSchemeToggle}
 * fica no armazenamento local do navegador, sob a chave `mantine-color-scheme-value`, e
 * vale também para a tela de login.
 *
 * Aplica em `client` os padrões de consulta da aplicação (uma nova tentativa em falha de
 * consulta; nenhuma em mutação).
 *
 * @param props.client Cache de consultas usado pela árvore.
 * @param props.env `test` desliga transições e portais do Mantine; padrão `default`.
 * @param props.children Árvore da aplicação; precisa estar dentro de um roteador.
 */
export function AppProviders({
  client,
  env = 'default',
  children,
}: {
  client: QueryClient
  env?: 'default' | 'test'
  children: ReactNode
}) {
  client.setDefaultOptions({
    queries: { retry: 1, refetchOnWindowFocus: false },
    mutations: { retry: false },
  })
  return (
    <MantineProvider env={env} defaultColorScheme="auto">
      <Notifications />
      <QueryClientProvider client={client}>
        <AuthProvider>{children}</AuthProvider>
      </QueryClientProvider>
    </MantineProvider>
  )
}

/**
 * Botão do cabeçalho que alterna a interface entre os esquemas claro e escuro.
 *
 * Grava o esquema escolhido no armazenamento local do navegador e atualiza o atributo
 * `data-mantine-color-scheme` do documento. Precisa estar dentro de {@link AppProviders}.
 */
function ColorSchemeToggle() {
  const { setColorScheme } = useMantineColorScheme()
  const computed = useComputedColorScheme('light', { getInitialValueInEffect: false })
  const dark = computed === 'dark'
  const label = dark ? 'Usar tema claro' : 'Usar tema escuro'
  return (
    <ActionIcon
      variant="default"
      size="md"
      aria-label={label}
      title={label}
      onClick={() => setColorScheme(dark ? 'light' : 'dark')}
    >
      <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
        {dark ? (
          <>
            <circle cx="12" cy="12" r="4" />
            <path d="M12 2v2M12 20v2M4.9 4.9l1.4 1.4M17.7 17.7l1.4 1.4M2 12h2M20 12h2M4.9 19.1l1.4-1.4M17.7 6.3l1.4-1.4" />
          </>
        ) : (
          <path d="M21 12.8A9 9 0 1 1 11.2 3a7 7 0 0 0 9.8 9.8z" />
        )}
      </svg>
    </ActionIcon>
  )
}

/**
 * Moldura das telas autenticadas: cabeçalho com o usuário, o botão de esquema de cores e o
 * botão de sair, menu
 * lateral com as telas de {@link SCREENS} e a rota filha ao centro.
 *
 * Não altera estado; o botão de sair encerra a sessão.
 */
function Layout() {
  const { user, logout } = useAuth()
  const { pathname } = useLocation()
  return (
    <AppShell header={{ height: 56 }} navbar={{ width: 220, breakpoint: 0 }} padding="md">
      <AppShell.Header>
        <Group h="100%" px="md" justify="space-between">
          <Title order={4}>Gestão do Pingora</Title>
          <Group>
            <Text size="sm">
              {user?.email} ({user?.role === 'admin' ? 'administrador' : 'leitura'})
            </Text>
            <ColorSchemeToggle />
            <Button variant="default" size="xs" onClick={() => void logout()}>
              Sair
            </Button>
          </Group>
        </Group>
      </AppShell.Header>
      <AppShell.Navbar p="xs">
        {SCREENS.map((screen) => (
          <NavLink
            key={screen.path}
            component={Link}
            to={screen.path}
            label={screen.label}
            active={
              screen.path === '/' ? pathname === '/' : `${pathname}/`.startsWith(`${screen.path}/`)
            }
          />
        ))}
      </AppShell.Navbar>
      <AppShell.Main>
        <Outlet />
      </AppShell.Main>
    </AppShell>
  )
}

/**
 * Rotas da SPA: a tela de login e, atrás de {@link RequireAuth}, as telas do menu.
 *
 * Não altera estado. Precisa estar dentro de um roteador e de {@link AppProviders}.
 */
export function App() {
  return (
    <Routes>
      <Route path={LOGIN_PATH} element={<Login />} />
      <Route element={<RequireAuth />}>
        <Route element={<Layout />}>
          {SCREENS.map((screen) => (
            <Route key={screen.path} path={screen.path} element={screen.element} />
          ))}
          <Route path="/pools/:id" element={<PoolDetail />} />
          <Route path="*" element={<Navigate to="/" replace />} />
        </Route>
      </Route>
    </Routes>
  )
}

import { Alert, Button, Center, Paper, PasswordInput, Stack, TextInput, Title } from '@mantine/core'
import { useState, type FormEvent } from 'react'
import { Navigate } from 'react-router-dom'
import { ApiError } from '../api/client'
import { useAuth } from '../auth'

/**
 * Tela de login: e-mail e senha. Com sessão válida, navega para a visão geral.
 *
 * Enviar o formulário abre uma sessão no servidor; credencial errada mostra o aviso
 * sem sair da tela.
 */
export function Login() {
  const { user, login } = useAuth()
  const [email, setEmail] = useState('')
  const [password, setPassword] = useState('')
  const [error, setError] = useState<string | null>(null)
  const [busy, setBusy] = useState(false)

  if (user) return <Navigate to="/" replace />

  /**
   * Envia as credenciais digitadas. Abre a sessão no servidor e atualiza `error` e
   * `busy`; não lança.
   *
   * @param event Envio do formulário, cujo comportamento padrão é cancelado.
   */
  async function submit(event: FormEvent) {
    event.preventDefault()
    setBusy(true)
    setError(null)
    try {
      await login(email, password)
    } catch (cause) {
      const unauthorized = cause instanceof ApiError && cause.status === 401
      setError(unauthorized ? 'E-mail ou senha inválidos' : (cause as Error).message)
    } finally {
      setBusy(false)
    }
  }

  return (
    <Center h="100vh">
      <Paper withBorder p="xl" w={360}>
        <form onSubmit={(event) => void submit(event)}>
          <Stack>
            <Title order={3}>Gestão do Pingora</Title>
            {error && <Alert color="red">{error}</Alert>}
            <TextInput
              label="E-mail"
              type="email"
              required
              value={email}
              onChange={(event) => setEmail(event.currentTarget.value)}
            />
            <PasswordInput
              label="Senha"
              required
              value={password}
              onChange={(event) => setPassword(event.currentTarget.value)}
            />
            <Button type="submit" loading={busy}>
              Entrar
            </Button>
          </Stack>
        </form>
      </Paper>
    </Center>
  )
}

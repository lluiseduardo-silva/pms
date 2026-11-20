import {
  Alert,
  Button,
  Group,
  Loader,
  NativeSelect,
  Stack,
  Textarea,
  TextInput,
  Title,
} from '@mantine/core'
import { notifications } from '@mantine/notifications'
import { useState, type FormEvent } from 'react'
import { ApiError } from '../api/client'
import {
  fetchCloudflareRanges,
  useAcmeSettings,
  useSaveAcmeSettings,
  useSaveTrustedProxies,
  useSaveTunnelAccess,
  useTrustedProxies,
  useTunnelAccess,
} from '../api/hooks'
import type { AcmeSettings, TrustedProxies } from '../api/types'
import { AdminOnly, useAuth } from '../auth'

/**
 * Tela `/settings`: a configuração ACME, a de proxies confiáveis e a de acesso direto a
 * hosts de túnel, cada uma com seu formulário. Os campos ficam bloqueados para quem não
 * é `admin`.
 *
 * Salvar grava a seção correspondente no servidor.
 */
export function Settings() {
  return (
    <Stack maw={480}>
      <Title order={3}>Configurações</Title>
      <AcmeSection />
      <TrustedProxiesSection />
      <TunnelAccessSection />
    </Stack>
  )
}

/**
 * Formulário do diretório ACME (staging ou produção) e do e-mail de contato.
 *
 * Salvar grava em `settings/acme`.
 */
function AcmeSection() {
  const { isAdmin } = useAuth()
  const settings = useAcmeSettings()
  const save = useSaveAcmeSettings()
  const [draft, setDraft] = useState<AcmeSettings | null>(null)

  if (settings.isPending) return <Loader />
  if (settings.isError) return <Alert color="red">{settings.error.message}</Alert>
  const values = draft ?? settings.data

  /**
   * Grava a configuração editada. Altera o servidor, descarta o rascunho em sucesso e
   * mostra uma notificação com o resultado; não lança.
   *
   * @param event Envio do formulário, cujo comportamento padrão é cancelado.
   */
  async function submit(event: FormEvent) {
    event.preventDefault()
    try {
      await save.mutateAsync(values)
      setDraft(null)
      notifications.show({ message: 'Configuração salva', color: 'green' })
    } catch (cause) {
      notifications.show({ message: (cause as Error).message, color: 'red' })
    }
  }

  return (
    <form onSubmit={(event) => void submit(event)}>
      <Stack>
        <NativeSelect
          label="Diretório do Let's Encrypt"
          description="Produção tem limites de emissão; use staging para testar"
          disabled={!isAdmin}
          data={[
            { value: 'staging', label: 'Staging (testes)' },
            { value: 'production', label: 'Produção' },
          ]}
          value={values.directory}
          onChange={(event) =>
            setDraft({ ...values, directory: event.currentTarget.value as AcmeSettings['directory'] })
          }
        />
        <TextInput
          label="E-mail de contato da conta ACME"
          type="email"
          disabled={!isAdmin}
          value={values.contact_email}
          onChange={(event) => setDraft({ ...values, contact_email: event.currentTarget.value })}
        />
        <AdminOnly>
          <Button type="submit" loading={save.isPending} style={{ alignSelf: 'flex-start' }}>
            Salvar
          </Button>
        </AdminOnly>
      </Stack>
    </form>
  )
}

/** Rascunho do formulário de proxies confiáveis: as redes como digitadas e o cabeçalho. */
type TrustedProxiesDraft = {
  /** Uma rede por linha. */
  text: string
  /** Cabeçalho escolhido. */
  header: TrustedProxies['header']
}

/**
 * Separa as redes digitadas, uma por linha.
 *
 * Não modifica o argumento.
 *
 * @param text Conteúdo da área de texto.
 * @returns As linhas sem espaços nas pontas, sem as vazias, na ordem digitada.
 */
function parseCidrs(text: string): string[] {
  return text
    .split('\n')
    .map((line) => line.trim())
    .filter((line) => line !== '')
}

/**
 * Descreve os campos recusados de um erro de validação da gravação.
 *
 * Não modifica os argumentos.
 *
 * @param fields Mensagens por campo do `ApiError`.
 * @param cidrs Redes enviadas, na ordem do corpo.
 * @returns Uma linha por campo; em `cidrs.{índice}`, a rede recusada seguida da mensagem.
 */
function describeErrors(fields: Record<string, string>, cidrs: string[]): string {
  return Object.entries(fields)
    .map(([field, message]) => {
      const match = /^cidrs\.(\d+)$/.exec(field)
      const line = match ? cidrs[Number(match[1])] : undefined
      return line === undefined ? message : `${line}: ${message}`
    })
    .join('\n')
}

/**
 * Formulário dos proxies confiáveis: redes, uma por linha, e o cabeçalho de onde vem o
 * endereço do cliente.
 *
 * "Preencher com as faixas da Cloudflare" só substitui o conteúdo da área de texto.
 * Salvar grava em `settings/trusted-proxies`; uma rede recusada aparece no erro da área
 * de texto.
 */
function TrustedProxiesSection() {
  const { isAdmin } = useAuth()
  const settings = useTrustedProxies()
  const save = useSaveTrustedProxies()
  const [draft, setDraft] = useState<TrustedProxiesDraft | null>(null)
  const [error, setError] = useState<string | null>(null)
  const [filling, setFilling] = useState(false)

  if (settings.isPending) return <Loader />
  if (settings.isError) return <Alert color="red">{settings.error.message}</Alert>
  const values = draft ?? { text: settings.data.cidrs.join('\n'), header: settings.data.header }

  /**
   * Substitui as redes do rascunho pelas faixas publicadas pela Cloudflare. Não grava
   * nada no servidor; em falha mostra uma notificação e não lança.
   */
  async function fillCloudflare() {
    setFilling(true)
    try {
      const cidrs = await fetchCloudflareRanges()
      setDraft({ ...values, text: cidrs.join('\n') })
      setError(null)
    } catch (cause) {
      notifications.show({ message: (cause as Error).message, color: 'red' })
    } finally {
      setFilling(false)
    }
  }

  /**
   * Grava as redes e o cabeçalho do rascunho. Altera o servidor; em sucesso descarta o
   * rascunho e mostra uma notificação; em erro de validação mantém o rascunho e mostra
   * os campos recusados; noutro erro, uma notificação. Não lança.
   *
   * @param event Envio do formulário, cujo comportamento padrão é cancelado.
   */
  async function submit(event: FormEvent) {
    event.preventDefault()
    const cidrs = parseCidrs(values.text)
    try {
      await save.mutateAsync({ cidrs, header: values.header })
      setDraft(null)
      setError(null)
      notifications.show({ message: 'Proxies confiáveis salvos', color: 'green' })
    } catch (cause) {
      if (cause instanceof ApiError && Object.keys(cause.fields).length > 0) {
        setError(describeErrors(cause.fields, cidrs))
      } else {
        notifications.show({ message: (cause as Error).message, color: 'red' })
      }
    }
  }

  return (
    <form onSubmit={(event) => void submit(event)}>
      <Stack>
        <Title order={4}>Proxies confiáveis</Title>
        <Textarea
          label="Redes dos proxies confiáveis"
          description="Uma rede por linha, em CIDR; vazio desliga o recurso"
          rows={6}
          disabled={!isAdmin}
          value={values.text}
          error={error}
          styles={{ error: { whiteSpace: 'pre-line' } }}
          onChange={(event) => setDraft({ ...values, text: event.currentTarget.value })}
        />
        <NativeSelect
          label="Cabeçalho com o endereço do cliente"
          disabled={!isAdmin}
          data={[
            { value: 'x_forwarded_for', label: 'X-Forwarded-For' },
            { value: 'cf_connecting_ip', label: 'CF-Connecting-IP' },
          ]}
          value={values.header}
          onChange={(event) =>
            setDraft({
              ...values,
              header: event.currentTarget.value as TrustedProxies['header'],
            })
          }
        />
        <AdminOnly>
          <Group>
            <Button variant="default" loading={filling} onClick={() => void fillCloudflare()}>
              Preencher com as faixas da Cloudflare
            </Button>
            <Button type="submit" loading={save.isPending}>
              Salvar
            </Button>
          </Group>
        </AdminOnly>
      </Stack>
    </form>
  )
}

/**
 * Formulário das redes de acesso direto aos hosts de túnel, uma por linha.
 *
 * Salvar grava em `settings/tunnel-access`; uma rede recusada aparece no erro da área
 * de texto.
 */
function TunnelAccessSection() {
  const { isAdmin } = useAuth()
  const settings = useTunnelAccess()
  const save = useSaveTunnelAccess()
  const [draft, setDraft] = useState<string | null>(null)
  const [error, setError] = useState<string | null>(null)

  if (settings.isPending) return <Loader />
  if (settings.isError) return <Alert color="red">{settings.error.message}</Alert>
  const text = draft ?? settings.data.cidrs.join('\n')

  /**
   * Grava as redes do rascunho. Altera o servidor; em sucesso descarta o rascunho, o que
   * mostra a lista normalizada devolvida, e mostra uma notificação; em erro de validação
   * mantém o rascunho e mostra as redes recusadas; noutro erro, uma notificação. Não
   * lança.
   *
   * @param event Envio do formulário, cujo comportamento padrão é cancelado.
   */
  async function submit(event: FormEvent) {
    event.preventDefault()
    const cidrs = parseCidrs(text)
    try {
      await save.mutateAsync({ cidrs })
      setDraft(null)
      setError(null)
      notifications.show({ message: 'Acesso direto salvo', color: 'green' })
    } catch (cause) {
      if (cause instanceof ApiError && Object.keys(cause.fields).length > 0) {
        setError(describeErrors(cause.fields, cidrs))
      } else {
        notifications.show({ message: (cause as Error).message, color: 'red' })
      }
    }
  }

  return (
    <form onSubmit={(event) => void submit(event)}>
      <Stack>
        <Title order={4}>Acesso direto a hosts de túnel</Title>
        <Textarea
          label="Redes com acesso direto"
          description="Redes que alcançam os hosts publicados por túnel sem passar pela Cloudflare, como a rede interna. Vazio: só o túnel."
          rows={4}
          disabled={!isAdmin}
          value={text}
          error={error}
          styles={{ error: { whiteSpace: 'pre-line' } }}
          onChange={(event) => setDraft(event.currentTarget.value)}
        />
        <AdminOnly>
          <Button type="submit" loading={save.isPending} style={{ alignSelf: 'flex-start' }}>
            Salvar
          </Button>
        </AdminOnly>
      </Stack>
    </form>
  )
}

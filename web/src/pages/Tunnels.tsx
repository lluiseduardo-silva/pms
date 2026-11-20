import { Badge, Button, Group, List, NativeSelect, Stack, Text, TextInput } from '@mantine/core'
import { notifications } from '@mantine/notifications'
import { useState } from 'react'
import { ALL, dnsCredentials, tunnels } from '../api/hooks'
import type {
  FoundDnsRecord,
  Tunnel,
  TunnelCfStatus,
  TunnelCreate,
  TunnelHostname,
  TunnelHostnameState,
} from '../api/types'
import { useAuth } from '../auth'
import { ConfirmDelete } from '../components/ConfirmDelete'
import { CrudPage } from '../components/CrudPage'
import { formatDate, nameById, NONE, selectOptions } from '../format'

/** Valores do formulário de criação de túnel. */
type Values = {
  name: string
  /** Credencial DNS da Cloudflare; `''` quando não escolhida. */
  dns_credential_id: string
}

/** Rótulo e cor do selo de cada estado do túnel na gestão. */
const STATES: Record<Tunnel['state'], { label: string; color: string }> = {
  pending: { label: 'pendente', color: 'yellow' },
  active: { label: 'ativo', color: 'green' },
  deleting: { label: 'removendo', color: 'gray' },
}

/** Rótulo e cor do selo de cada estado do túnel na Cloudflare. */
const CF_STATUSES: Record<TunnelCfStatus, { label: string; color: string }> = {
  inactive: { label: 'inativo', color: 'gray' },
  healthy: { label: 'saudável', color: 'green' },
  degraded: { label: 'degradado', color: 'yellow' },
  down: { label: 'fora do ar', color: 'red' },
}

/** Rótulo e cor do selo de cada estado de um nome público no DNS. */
const HOSTNAME_STATES: Record<TunnelHostnameState, { label: string; color: string }> = {
  pending: { label: 'pendente', color: 'yellow' },
  needs_confirmation: { label: 'aguarda confirmação', color: 'orange' },
  applied: { label: 'aplicado', color: 'green' },
  restoring: { label: 'restaurando', color: 'gray' },
}

/** Largura mínima da tabela de túneis, em pixels, abaixo da qual ela rola por dentro. */
const TABLE_MIN_WIDTH = 900

/**
 * Descreve um registro DNS encontrado num nome público.
 *
 * Não modifica o argumento.
 *
 * @param record Registro encontrado.
 * @returns Tipo e conteúdo, seguidos de se o registro passa pelo proxy da Cloudflare.
 */
function describeRecord(record: FoundDnsRecord): string {
  const proxy = record.proxied ? 'pelo proxy da Cloudflare' : 'sem o proxy da Cloudflare'
  return `${record.type} ${record.content} (${proxy})`
}

/**
 * Validação local do formulário de túnel.
 *
 * Não modifica o argumento.
 *
 * @param values Valores do formulário.
 * @returns Mensagem por campo inválido.
 */
function validate(values: Values) {
  return {
    name: values.name.trim() ? null : 'Informe o nome',
    dns_credential_id: values.dns_credential_id ? null : 'Escolha uma credencial da Cloudflare',
  }
}

/**
 * Lista dos nomes públicos de um túnel, um por linha com o seu estado e o último erro.
 * Num nome em `needs_confirmation`, mostra os registros encontrados e, para `admin`, o
 * botão "Substituir pelo túnel". Num nome `applied` com `exclusive` falso, avisa que ele
 * ainda atende pela porta aberta.
 *
 * Não altera estado; o botão só chama `onReplace`.
 *
 * @param props.tunnel Túnel da linha.
 * @param props.isAdmin `true` mostra o botão de substituição.
 * @param props.onReplace Chamado com o nome cujo registro o usuário quer substituir.
 */
function Hostnames({
  tunnel,
  isAdmin,
  onReplace,
}: {
  tunnel: Tunnel
  isAdmin: boolean
  onReplace: (hostname: TunnelHostname) => void
}) {
  if (tunnel.hostnames.length === 0) return NONE
  return (
    <Stack gap="xs">
      {tunnel.hostnames.map((item) => (
        <Stack key={item.hostname} gap={2}>
          <Group gap="xs" wrap="nowrap">
            <Text size="sm" style={{ wordBreak: 'break-all' }}>
              {item.hostname}
            </Text>
            <Badge color={HOSTNAME_STATES[item.state].color} variant="light">
              {HOSTNAME_STATES[item.state].label}
            </Badge>
          </Group>
          {item.state === 'applied' && item.exclusive === false && (
            <Text size="xs" c="dimmed">
              Em transição: ainda atende pela porta aberta
            </Text>
          )}
          {item.state === 'needs_confirmation' && (
            <>
              <Text size="xs" c="dimmed">
                Enquanto não for confirmado, o host continua atendendo pela porta aberta.
              </Text>
              {item.found.map((record, index) => (
                <Text key={index} size="xs" c="dimmed">
                  {describeRecord(record)}
                </Text>
              ))}
              {isAdmin && (
                <Group>
                  <Button size="compact-xs" color="orange" variant="light" onClick={() => onReplace(item)}>
                    Substituir pelo túnel
                  </Button>
                </Group>
              )}
            </>
          )}
          {item.last_error && (
            <Text size="xs" c="red">
              {item.last_error}
            </Text>
          )}
        </Stack>
      ))}
    </Stack>
  )
}

/**
 * Lista dos nomes de um túnel em escoamento, cada um com o horário em que deixa de ser
 * publicado.
 *
 * Não altera estado. Não renderiza nada quando a lista está vazia ou ausente.
 *
 * @param props.tunnel Túnel da linha.
 */
function Draining({ tunnel }: { tunnel: Tunnel }) {
  const draining = tunnel.draining ?? []
  if (draining.length === 0) return null
  return (
    <Stack gap={2} mt="xs">
      <Text size="xs" fw={600}>
        Em escoamento
      </Text>
      {draining.map((item) => (
        <Text key={item.hostname} size="xs" c="dimmed" style={{ wordBreak: 'break-all' }}>
          {item.hostname} até {formatDate(item.until)}
        </Text>
      ))}
    </Stack>
  )
}

/**
 * Tela `/tunnels`: lista de túneis da Cloudflare com credencial, estado na gestão e na
 * Cloudflare, nomes públicos com o estado do DNS, conectores das instâncias e último
 * erro, refeita a cada 5 segundos; criação com nome e credencial da Cloudflare;
 * sincronização imediata; confirmação da troca de registros DNS existentes; exclusão.
 * As escritas só aparecem para `admin`.
 *
 * As escritas gravam em `tunnels`; o seletor lê até 200 credenciais DNS e oferece só as
 * do provedor `cloudflare`.
 */
export function Tunnels() {
  const { isAdmin } = useAuth()
  const credentialItems = dnsCredentials.useList(ALL).data?.items ?? []
  const credentialNames = nameById(credentialItems)
  const cloudflareCredentials = credentialItems.filter((item) => item.provider === 'cloudflare')
  const mutation = tunnels.useMutation()
  const [replacing, setReplacing] = useState<{ tunnel: Tunnel; hostname: TunnelHostname } | null>(
    null,
  )

  /**
   * Pede a sincronização imediata de um túnel. Grava no servidor e mostra uma
   * notificação com o resultado; não lança.
   *
   * @param tunnel Túnel a sincronizar.
   */
  async function sync(tunnel: Tunnel) {
    try {
      await mutation.mutateAsync({ op: 'action', id: tunnel.id, name: 'sync', method: 'POST' })
      notifications.show({ message: `Sincronização de ${tunnel.name} agendada`, color: 'green' })
    } catch (cause) {
      notifications.show({ message: (cause as Error).message, color: 'red' })
    }
  }

  /**
   * Confirma a troca dos registros encontrados no nome em `replacing` pelo registro do
   * túnel. Grava no servidor e mostra uma notificação em sucesso.
   *
   * @throws ApiError Quando o servidor recusa a confirmação; 422 em `hostname` quando o
   *   nome não está mais em `needs_confirmation`.
   */
  async function confirmReplace() {
    if (!replacing) return
    const { tunnel, hostname } = replacing
    await mutation.mutateAsync({
      op: 'action',
      id: tunnel.id,
      name: 'dns/confirm',
      method: 'POST',
      body: { hostname: hostname.hostname },
    })
    notifications.show({
      message: `Substituição de ${hostname.hostname} agendada`,
      color: 'green',
    })
  }

  return (
    <>
      <CrudPage<Tunnel, Values, TunnelCreate>
        title="Túneis"
        resource={tunnels}
        live
        minWidth={TABLE_MIN_WIDTH}
        describe={(tunnel) => tunnel.name}
        empty={() => ({ name: '', dns_credential_id: '' })}
        toBody={(values) => ({
          name: values.name.trim(),
          dns_credential_id: values.dns_credential_id,
        })}
        validate={validate}
        columns={[
          { header: 'Nome', render: (tunnel) => tunnel.name },
          {
            header: 'Credencial',
            render: (tunnel) => credentialNames.get(tunnel.dns_credential_id) ?? tunnel.dns_credential_id,
          },
          {
            header: 'Estado',
            render: (tunnel) => (
              <Stack gap={4} align="flex-start">
                <Badge color={STATES[tunnel.state].color}>{STATES[tunnel.state].label}</Badge>
                {tunnel.cf_status && (
                  <Badge color={CF_STATUSES[tunnel.cf_status].color} variant="light">
                    Cloudflare: {CF_STATUSES[tunnel.cf_status].label}
                  </Badge>
                )}
              </Stack>
            ),
          },
          {
            header: 'Nomes públicos',
            render: (tunnel) => (
              <>
                <Hostnames
                  tunnel={tunnel}
                  isAdmin={isAdmin}
                  onReplace={(hostname) => setReplacing({ tunnel, hostname })}
                />
                <Draining tunnel={tunnel} />
              </>
            ),
          },
          {
            header: 'Conectores',
            render: (tunnel) =>
              tunnel.connectors.length === 0 ? (
                NONE
              ) : (
                <Stack gap={2}>
                  {tunnel.connectors.map((connector) => (
                    <Stack key={connector.edge_id} gap={0}>
                      <Group gap="xs" wrap="nowrap">
                        <Text size="sm">{connector.edge_name}</Text>
                        {connector.running ? (
                          <Badge color="green" variant="light">
                            em execução
                          </Badge>
                        ) : (
                          <Badge color="red" variant="light">
                            parado
                          </Badge>
                        )}
                      </Group>
                      {connector.last_error && (
                        <Text size="xs" c="red">
                          {connector.last_error}
                        </Text>
                      )}
                    </Stack>
                  ))}
                </Stack>
              ),
          },
          {
            header: 'Último erro',
            render: (tunnel) =>
              tunnel.last_error ? (
                <Text size="sm" c="red">
                  {tunnel.last_error}
                </Text>
              ) : (
                NONE
              ),
          },
        ]}
        rowActions={(tunnel) => (
          <Button size="compact-xs" variant="default" onClick={() => void sync(tunnel)}>
            Sincronizar agora
          </Button>
        )}
        fields={(form) => (
          <>
            <TextInput label="Nome" {...form.getInputProps('name')} />
            <NativeSelect
              label="Credencial da Cloudflare"
              data={selectOptions(cloudflareCredentials, '— escolha —')}
              {...form.getInputProps('dns_credential_id')}
            />
          </>
        )}
      />
      <ConfirmDelete
        opened={replacing !== null}
        title="Substituir registros DNS"
        message={
          replacing
            ? `Os registros abaixo de ${replacing.hostname.hostname} serão apagados e trocados pelo do túnel ${replacing.tunnel.name}. Eles voltam quando o nome deixar o túnel.`
            : ''
        }
        confirmLabel="Substituir pelo túnel"
        onConfirm={confirmReplace}
        onClose={() => setReplacing(null)}
      >
        {replacing && (
          <List size="sm">
            {replacing.hostname.found.map((record, index) => (
              <List.Item key={index}>{describeRecord(record)}</List.Item>
            ))}
          </List>
        )}
      </ConfirmDelete>
    </>
  )
}

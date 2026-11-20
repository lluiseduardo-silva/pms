import {
  ActionIcon,
  Badge,
  Button,
  Fieldset,
  Group,
  NativeSelect,
  Stack,
  Switch,
  Text,
  TextInput,
} from '@mantine/core'
import type { UseFormReturnType } from '@mantine/form'
import { accessLists, ALL, certificates, hosts, pools, tunnels } from '../api/hooks'
import type { HostAction, HttpHost, HttpHostInput, PathMatchKind, Pool } from '../api/types'
import { CrudPage } from '../components/CrudPage'
import { DomainInput } from '../components/DomainInput'
import { nameById, NONE, selectOptions } from '../format'

/** Campos das duas ações; só os da ação escolhida em `kind` são enviados. */
type ActionValues = {
  kind: HostAction['kind']
  pool_id: string
  preserve_host: boolean
  target: string
  status: string
  preserve_path: boolean
}

/** Valores de uma regra por caminho no formulário. */
type RuleValues = {
  match_kind: PathMatchKind
  path: string
  action: ActionValues
}

/** Valores do formulário de host; seletores vazios usam `''` no lugar de `null`. */
type Values = {
  domains: string[]
  action: ActionValues
  /** Regras na ordem de avaliação. */
  rules: RuleValues[]
  certificate_id: string
  force_https: boolean
  hsts: boolean
  access_list_id: string
  /** Túnel de publicação; `''` publica na porta aberta. */
  tunnel_id: string
  enabled: boolean
  /** Versão da linha em edição; ausente em criação. */
  row_version?: number
}

/** Número máximo de regras por host. */
const MAX_RULES = 50

/** Tamanho máximo, em caracteres, do caminho de uma regra e do destino de redirecionamento. */
const MAX_LENGTH = 2048

/** Status aceitos num redirecionamento. */
const REDIRECT_STATUSES = ['301', '302', '307', '308']

/** Nome de exibição de cada forma de comparação de caminho. */
const MATCH_KINDS: Record<PathMatchKind, string> = {
  exact: 'Igual a',
  prefix: 'Começa com',
}

/** Espaço ou caractere de controle. */
const SPACE_OR_CONTROL = /[\u0000-\u0020\u007f]/

/**
 * Valores de uma ação nova.
 *
 * Não altera estado.
 *
 * @returns Ação do tipo proxy sem pool, com os padrões dos campos de redirecionamento.
 */
function emptyAction(): ActionValues {
  return {
    kind: 'proxy',
    pool_id: '',
    preserve_host: true,
    target: '',
    status: '301',
    preserve_path: true,
  }
}

/**
 * Valores de uma regra nova.
 *
 * Não altera estado.
 *
 * @returns Regra de prefixo com caminho vazio e a ação de {@link emptyAction}.
 */
function emptyRule(): RuleValues {
  return { match_kind: 'prefix', path: '', action: emptyAction() }
}

/**
 * Valores de um formulário de criação de host.
 *
 * Não altera estado.
 *
 * @returns Host do tipo proxy, habilitado, na porta aberta, sem domínios e sem regras.
 */
function empty(): Values {
  return {
    domains: [],
    action: emptyAction(),
    rules: [],
    certificate_id: '',
    force_https: false,
    hsts: false,
    access_list_id: '',
    tunnel_id: '',
    enabled: true,
  }
}

/**
 * Converte uma ação da API nos valores do formulário.
 *
 * Não modifica o argumento.
 *
 * @param action Ação do host ou de uma regra.
 * @returns Os valores, com os campos da ação não usada nos padrões de {@link emptyAction}.
 */
function toActionValues(action: HostAction): ActionValues {
  return action.kind === 'proxy'
    ? { ...emptyAction(), ...action }
    : { ...emptyAction(), ...action, status: String(action.status) }
}

/**
 * Converte um host nos valores do formulário de edição.
 *
 * Não modifica o argumento.
 *
 * @param host Host a editar.
 * @returns Os valores, com as regras na ordem do host.
 */
function toValues(host: HttpHost): Values {
  return {
    domains: host.domains,
    action: toActionValues(host.action),
    rules: host.rules.map((rule) => ({
      match_kind: rule.match_kind,
      path: rule.path,
      action: toActionValues(rule.action),
    })),
    certificate_id: host.certificate_id ?? '',
    force_https: host.force_https,
    hsts: host.hsts,
    access_list_id: host.access_list_id ?? '',
    tunnel_id: host.tunnel_id ?? '',
    enabled: host.enabled,
    row_version: host.row_version,
  }
}

/**
 * Converte os valores de uma ação no formato da API.
 *
 * Não modifica o argumento.
 *
 * @param action Valores validados da ação.
 * @returns A ação, só com os campos do tipo escolhido.
 */
function toAction(action: ActionValues): HostAction {
  return action.kind === 'proxy'
    ? { kind: 'proxy', pool_id: action.pool_id, preserve_host: action.preserve_host }
    : {
        kind: 'redirect',
        target: action.target.trim(),
        status: Number(action.status) as 301 | 302 | 307 | 308,
        preserve_path: action.preserve_path,
      }
}

/**
 * Converte os valores do formulário no corpo da API.
 *
 * Não modifica o argumento.
 *
 * @param values Valores validados.
 * @returns O corpo, com as regras na ordem da tela, só com os campos da ação escolhida e
 *   `null` nos seletores vazios.
 */
function toBody(values: Values): HttpHostInput {
  return {
    domains: values.domains,
    action: toAction(values.action),
    rules: values.rules.map((rule) => ({
      match_kind: rule.match_kind,
      path: rule.path.trim(),
      action: toAction(rule.action),
    })),
    certificate_id: values.certificate_id || null,
    force_https: values.force_https,
    hsts: values.hsts,
    access_list_id: values.access_list_id || null,
    tunnel_id: values.tunnel_id || null,
    enabled: values.enabled,
    row_version: values.row_version,
  }
}

/**
 * Analisa o destino de um redirecionamento: `http(s)://autoridade` com caminho opcional
 * iniciado por `/`, ou só um caminho iniciado por `/` e não por `//`; até
 * {@link MAX_LENGTH} caracteres, sem espaço nem caractere de controle.
 *
 * Não altera estado.
 *
 * @param target Destino já sem espaços nas pontas.
 * @returns `null` quando o destino é inválido; senão `hasPath`, `true` quando o destino
 *   traz caminho (todo destino que é só caminho traz).
 */
function parseTarget(target: string): { hasPath: boolean } | null {
  if (target.length > MAX_LENGTH || SPACE_OR_CONTROL.test(target)) return null
  if (target.startsWith('/')) return target.startsWith('//') ? null : { hasPath: true }
  const absolute = /^https?:\/\/([^/]+)(\/.*)?$/.exec(target)
  return absolute ? { hasPath: absolute[2] !== undefined } : null
}

/**
 * Validação local de uma ação.
 *
 * Não modifica os argumentos.
 *
 * @param prefix Caminho da ação no formulário: `action` ou `rules.{índice}.action`.
 * @param action Valores da ação.
 * @returns Mensagem por campo inválido, com as chaves prefixadas por `prefix`.
 */
function validateAction(prefix: string, action: ActionValues): Record<string, string | null> {
  if (action.kind === 'proxy') {
    return { [`${prefix}.pool_id`]: action.pool_id ? null : 'Escolha um pool' }
  }
  const target = parseTarget(action.target.trim())
  return {
    [`${prefix}.target`]: target
      ? null
      : 'Use http(s)://autoridade, com caminho opcional, ou um caminho iniciado por /',
    [`${prefix}.status`]: REDIRECT_STATUSES.includes(action.status) ? null : 'Use 301, 302, 307 ou 308',
    [`${prefix}.preserve_path`]:
      action.preserve_path && target?.hasPath ? 'Preservar o caminho exige destino sem caminho' : null,
  }
}

/**
 * Validação local do caminho de uma regra: começa com `/`, até {@link MAX_LENGTH}
 * caracteres, sem espaço, caractere de controle, `?` nem `#`.
 *
 * Não altera estado.
 *
 * @param path Caminho já sem espaços nas pontas.
 * @returns A mensagem de erro; `null` para caminho válido.
 */
function validateRulePath(path: string): string | null {
  if (!path.startsWith('/')) return 'O caminho começa com /'
  if (path.length > MAX_LENGTH) return `Use até ${MAX_LENGTH} caracteres`
  if (SPACE_OR_CONTROL.test(path) || /[?#]/.test(path)) return 'Sem espaço, ? ou #'
  return null
}

/**
 * Validação local do formulário de host, com as regras de cada regra por caminho; uma
 * regra que repete a comparação e o caminho de uma anterior é marcada no caminho, e um
 * túnel escolhido para um host com domínio curinga é marcado na publicação.
 *
 * Não modifica o argumento.
 *
 * @param values Valores do formulário.
 * @returns Mensagem por campo inválido.
 */
function validate(values: Values) {
  const errors: Record<string, string | null> = {
    domains: values.domains.length ? null : 'Informe ao menos um domínio',
    ...validateAction('action', values.action),
    rules: values.rules.length > MAX_RULES ? `Use no máximo ${MAX_RULES} regras` : null,
    force_https:
      values.force_https && !values.certificate_id ? 'Forçar HTTPS exige um certificado' : null,
    hsts: values.hsts && !values.force_https ? 'HSTS exige forçar HTTPS' : null,
    tunnel_id:
      values.tunnel_id && values.domains.some((domain) => domain.startsWith('*.'))
        ? 'Domínio curinga não pode ser publicado por túnel'
        : null,
  }
  const seen = new Set<string>()
  values.rules.forEach((rule, index) => {
    const path = rule.path.trim()
    const key = `${rule.match_kind} ${path}`
    errors[`rules.${index}.path`] =
      validateRulePath(path) ?? (seen.has(key) ? 'Já existe uma regra com esta comparação e caminho' : null)
    seen.add(key)
    Object.assign(errors, validateAction(`rules.${index}.action`, rule.action))
  })
  return errors
}

/**
 * Campos de uma ação: tipo e, conforme o tipo, pool e preservação do Host, ou destino,
 * status e preservação do caminho.
 *
 * Os campos gravam em `form` sob `prefix`; não altera nenhum outro estado.
 *
 * @param props.form Formulário de host.
 * @param props.prefix Caminho da ação no formulário: `action` ou `rules.{índice}.action`.
 * @param props.action Valores atuais da ação em `prefix`.
 * @param props.poolItems Pools oferecidos no seletor.
 */
function ActionFields({
  form,
  prefix,
  action,
  poolItems,
}: {
  form: UseFormReturnType<Values>
  prefix: string
  action: ActionValues
  poolItems: Pool[]
}) {
  return (
    <>
      <NativeSelect
        label="Tipo"
        data={[
          { value: 'proxy', label: 'Proxy' },
          { value: 'redirect', label: 'Redirecionamento' },
        ]}
        {...form.getInputProps(`${prefix}.kind`)}
      />
      {action.kind === 'proxy' ? (
        <>
          <NativeSelect
            label="Pool"
            data={selectOptions(poolItems, '— escolha —')}
            {...form.getInputProps(`${prefix}.pool_id`)}
          />
          <Switch
            label="Preservar o cabeçalho Host"
            {...form.getInputProps(`${prefix}.preserve_host`, { type: 'checkbox' })}
          />
        </>
      ) : (
        <>
          <TextInput
            label="Destino"
            placeholder="https://exemplo.com ou /caminho"
            {...form.getInputProps(`${prefix}.target`)}
          />
          <NativeSelect
            label="Status"
            data={REDIRECT_STATUSES}
            {...form.getInputProps(`${prefix}.status`)}
          />
          <Switch
            label="Preservar caminho e query"
            {...form.getInputProps(`${prefix}.preserve_path`, { type: 'checkbox' })}
          />
        </>
      )}
    </>
  )
}

/**
 * Resumo de uma ação para a tabela.
 *
 * Não modifica os argumentos.
 *
 * @param action Ação do host.
 * @param poolNames Nome de cada pool por identificador.
 * @returns `proxy → pool` ou `status → destino`; o identificador quando o pool não está
 *   em `poolNames`.
 */
function describeAction(action: HostAction, poolNames: Map<string, string>): string {
  return action.kind === 'proxy'
    ? `proxy → ${poolNames.get(action.pool_id) ?? action.pool_id}`
    : `${action.status} → ${action.target}`
}

/**
 * Tela `/hosts`: lista e formulário de hosts HTTP do tipo proxy ou redirecionamento, com
 * regras por caminho em ordem e publicação na porta aberta ou por um túnel; a tabela
 * marca com o selo "túnel" os hosts publicados por túnel.
 *
 * As escritas gravam em `http-hosts`; os seletores leem até 200 pools, certificados,
 * listas de acesso e túneis, e não oferecem túneis em remoção.
 */
export function Hosts() {
  const poolItems = pools.useList(ALL).data?.items ?? []
  const tunnelItems = (tunnels.useList(ALL).data?.items ?? []).filter(
    (tunnel) => tunnel.state !== 'deleting',
  )
  const certificateItems = certificates.useList(ALL).data?.items ?? []
  const accessListItems = accessLists.useList(ALL).data?.items ?? []
  const poolNames = nameById(poolItems)
  const certificatesById = new Map(certificateItems.map((certificate) => [certificate.id, certificate]))

  return (
    <CrudPage
      title="Hosts"
      resource={hosts}
      describe={(host) => host.domains[0] ?? host.id}
      empty={empty}
      toValues={toValues}
      toBody={toBody}
      validate={validate}
      columns={[
        {
          header: 'Domínios',
          render: (host) =>
            host.tunnel_id ? (
              <Group gap="xs">
                {host.domains.join(', ')}
                <Badge color="blue" variant="light">
                  túnel
                </Badge>
              </Group>
            ) : (
              host.domains.join(', ')
            ),
        },
        {
          header: 'Ação',
          render: (host) => {
            const action = describeAction(host.action, poolNames)
            const count = host.rules.length
            if (count === 0) return action
            return `${action} + ${count} ${count === 1 ? 'regra' : 'regras'}`
          },
        },
        {
          header: 'Certificado',
          render: (host) => {
            if (!host.certificate_id) return NONE
            const certificate = certificatesById.get(host.certificate_id)
            return (
              <Group gap="xs">
                {certificate?.name ?? host.certificate_id}
                {certificate?.status === 'pending' && <Badge color="yellow">pendente</Badge>}
              </Group>
            )
          },
        },
        {
          header: 'Estado',
          render: (host) =>
            host.enabled ? <Badge color="green">habilitado</Badge> : <Badge color="gray">desabilitado</Badge>,
        },
      ]}
      fields={(form) => (
        <>
          <DomainInput label="Domínios" {...form.getInputProps('domains')} />
          <ActionFields form={form} prefix="action" action={form.values.action} poolItems={poolItems} />
          <Fieldset legend="Regras por caminho">
            <Stack gap="sm">
              <Text size="sm" c="dimmed">
                A primeira regra que casar vale; as demais requisições seguem a ação do host.
              </Text>
              {form.values.rules.map((rule, index) => (
                <Fieldset key={index} legend={`Regra ${index + 1}`} variant="filled">
                  <Stack gap="xs">
                    <Group align="flex-end" gap="xs">
                      <NativeSelect
                        label="Comparação"
                        data={Object.entries(MATCH_KINDS).map(([value, label]) => ({ value, label }))}
                        {...form.getInputProps(`rules.${index}.match_kind`)}
                      />
                      <TextInput
                        label="Caminho"
                        placeholder="/api/"
                        style={{ flex: 1, minWidth: 160 }}
                        {...form.getInputProps(`rules.${index}.path`)}
                      />
                      <Group gap="xs" wrap="nowrap">
                        <ActionIcon
                          variant="default"
                          aria-label={`Subir regra ${index + 1}`}
                          disabled={index === 0}
                          onClick={() => form.reorderListItem('rules', { from: index, to: index - 1 })}
                        >
                          ↑
                        </ActionIcon>
                        <ActionIcon
                          variant="default"
                          aria-label={`Descer regra ${index + 1}`}
                          disabled={index === form.values.rules.length - 1}
                          onClick={() => form.reorderListItem('rules', { from: index, to: index + 1 })}
                        >
                          ↓
                        </ActionIcon>
                        <ActionIcon
                          color="red"
                          variant="light"
                          aria-label={`Remover regra ${index + 1}`}
                          onClick={() => form.removeListItem('rules', index)}
                        >
                          ×
                        </ActionIcon>
                      </Group>
                    </Group>
                    <ActionFields
                      form={form}
                      prefix={`rules.${index}.action`}
                      action={rule.action}
                      poolItems={poolItems}
                    />
                  </Stack>
                </Fieldset>
              ))}
              {form.errors.rules && (
                <Text size="sm" c="red">
                  {form.errors.rules}
                </Text>
              )}
              <Group>
                <Button
                  size="xs"
                  variant="default"
                  disabled={form.values.rules.length >= MAX_RULES}
                  onClick={() => form.insertListItem('rules', emptyRule())}
                >
                  Adicionar regra
                </Button>
              </Group>
            </Stack>
          </Fieldset>
          <NativeSelect
            label="Certificado"
            data={selectOptions(certificateItems, '— padrão da instância —')}
            {...form.getInputProps('certificate_id')}
          />
          <Switch label="Forçar HTTPS" {...form.getInputProps('force_https', { type: 'checkbox' })} />
          <Switch label="HSTS" {...form.getInputProps('hsts', { type: 'checkbox' })} />
          <NativeSelect
            label="Lista de acesso"
            data={selectOptions(accessListItems)}
            {...form.getInputProps('access_list_id')}
          />
          <NativeSelect
            label="Publicação"
            description="Um host de túnel só é atendido pelo túnel e pelas redes de acesso direto"
            data={selectOptions(tunnelItems, '— porta aberta —')}
            {...form.getInputProps('tunnel_id')}
          />
          <Switch label="Habilitado" {...form.getInputProps('enabled', { type: 'checkbox' })} />
        </>
      )}
    />
  )
}

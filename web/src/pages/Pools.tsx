import {
  ActionIcon,
  Anchor,
  Button,
  Fieldset,
  Group,
  NativeSelect,
  NumberInput,
  SimpleGrid,
  Switch,
  TextInput,
} from '@mantine/core'
import { Link } from 'react-router-dom'
import { pools } from '../api/hooks'
import type { HcParams, Pool, PoolInput, Timeouts, UpstreamProtocol } from '../api/types'
import { CrudPage } from '../components/CrudPage'

/** Valor de um campo numérico: texto vazio enquanto o campo está em branco. */
type Num = number | string

/** Valores do formulário de pool. */
type Values = {
  name: string
  algorithm: Pool['algorithm']
  targets: { address: string; weight: Num; enabled: boolean }[]
  protocol: UpstreamProtocol
  /** `true` envia `upstream_tls`; `false` envia `null`. */
  tls: boolean
  upstream_tls: { sni: string; verify: boolean }
  /** Campos de todos os tipos de health check; só os do tipo em `kind` são enviados. */
  health_check: {
    kind: 'none' | 'tcp' | 'http'
    params: Record<keyof HcParams, Num>
    path: string
    host: string
    expect_status: Num
  }
  timeouts: Record<keyof Timeouts, Num>
  /** Versão da linha em edição; ausente em criação. */
  row_version?: number
}

/** Nome de exibição de cada algoritmo. */
const ALGORITHMS: Record<Pool['algorithm'], string> = {
  round_robin: 'Round-robin',
  random: 'Aleatório',
  ip_hash: 'Hash do IP do cliente',
}

/** Nome de exibição de cada protocolo com o destino. */
const PROTOCOLS: Record<UpstreamProtocol, string> = {
  http1: 'HTTP/1.1',
  http2: 'HTTP/2',
}

/** Rótulo de cada parâmetro de health check. */
const HC_LABELS: Record<keyof HcParams, string> = {
  interval_secs: 'Intervalo (s)',
  timeout_ms: 'Tempo limite (ms)',
  fail_threshold: 'Falhas para doente',
  success_threshold: 'Sucessos para saudável',
}

/** Rótulo de cada limite de tempo. */
const TIMEOUT_LABELS: Record<keyof Timeouts, string> = {
  connect_ms: 'Conexão (ms)',
  read_ms: 'Leitura (ms)',
  write_ms: 'Escrita (ms)',
  idle_ms: 'Ociosa (ms)',
}

/**
 * Valores de um formulário de criação de pool.
 *
 * Não altera estado.
 *
 * @returns Pool round-robin em HTTP/1.1 com um destino em branco, health check TCP e os
 *   limites padrão do servidor.
 */
function empty(): Values {
  return {
    name: '',
    algorithm: 'round_robin',
    targets: [{ address: '', weight: 1, enabled: true }],
    protocol: 'http1',
    tls: false,
    upstream_tls: { sni: '', verify: true },
    health_check: {
      kind: 'tcp',
      params: { interval_secs: 5, timeout_ms: 2000, fail_threshold: 2, success_threshold: 1 },
      path: '/',
      host: '',
      expect_status: 200,
    },
    timeouts: { connect_ms: 5000, read_ms: 60000, write_ms: 60000, idle_ms: 60000 },
  }
}

/**
 * Converte um pool nos valores do formulário de edição.
 *
 * Não modifica o argumento.
 *
 * @param pool Pool a editar.
 * @returns Os valores, com os campos não usados pelo pool nos padrões de {@link empty}.
 */
function toValues(pool: Pool): Values {
  const defaults = empty()
  return {
    name: pool.name,
    algorithm: pool.algorithm,
    targets: pool.targets,
    protocol: pool.protocol,
    tls: pool.upstream_tls !== null,
    upstream_tls: pool.upstream_tls ?? defaults.upstream_tls,
    health_check: { ...defaults.health_check, ...pool.health_check },
    timeouts: pool.timeouts,
    row_version: pool.row_version,
  }
}

/**
 * Converte um grupo de campos numéricos do formulário em números.
 *
 * Não modifica o argumento.
 *
 * @param fields Campos por nome.
 * @returns Os mesmos nomes com os valores numéricos; campo em branco vira 0.
 */
function numbers<K extends string>(fields: Record<K, Num>): Record<K, number> {
  const entries = Object.entries<Num>(fields).map(([key, value]) => [key, Number(value)])
  return Object.fromEntries(entries) as Record<K, number>
}

/**
 * Converte os valores do formulário no corpo da API.
 *
 * Não modifica o argumento.
 *
 * @param values Valores validados.
 * @returns O corpo, só com os campos do health check escolhido e `upstream_tls` nulo
 *   quando o TLS está desligado.
 */
function toBody(values: Values): PoolInput {
  const { kind, path, host, expect_status } = values.health_check
  const params = numbers(values.health_check.params)
  return {
    name: values.name.trim(),
    algorithm: values.algorithm,
    targets: values.targets.map((target) => ({
      address: target.address.trim(),
      weight: Number(target.weight),
      enabled: target.enabled,
    })),
    protocol: values.protocol,
    upstream_tls: values.tls
      ? { sni: values.upstream_tls.sni.trim(), verify: values.upstream_tls.verify }
      : null,
    health_check:
      kind === 'none'
        ? { kind }
        : kind === 'tcp'
          ? { kind, params }
          : { kind, params, path, host, expect_status: Number(expect_status) },
    timeouts: numbers(values.timeouts),
    row_version: values.row_version,
  }
}

/**
 * Validação local do formulário de pool.
 *
 * Não modifica o argumento.
 *
 * @param values Valores do formulário.
 * @returns Mensagem por campo inválido.
 */
function validate(values: Values) {
  const errors: Record<string, string | null> = {
    name: values.name.trim() ? null : 'Informe o nome',
    targets: values.targets.length ? null : 'Informe ao menos um destino',
    'upstream_tls.sni': values.tls && !values.upstream_tls.sni.trim() ? 'Informe o SNI' : null,
    'health_check.path':
      values.health_check.kind === 'http' && !values.health_check.path.startsWith('/')
        ? 'O caminho começa com /'
        : null,
  }
  values.targets.forEach((target, index) => {
    errors[`targets.${index}.address`] = /^[^:\s]+:\d{1,5}$|^\[[0-9a-fA-F:]+\]:\d{1,5}$/.test(
      target.address.trim(),
    )
      ? null
      : 'Use host:porta'
  })
  return errors
}

/**
 * Tela `/pools`: lista e formulário de pools, com destinos, protocolo, TLS, health check
 * e limites de tempo. O nome de cada pool leva à tela de saúde.
 *
 * As escritas gravam em `pools`.
 */
export function Pools() {
  return (
    <CrudPage
      title="Pools"
      resource={pools}
      describe={(pool) => pool.name}
      empty={empty}
      toValues={toValues}
      toBody={toBody}
      validate={validate}
      columns={[
        {
          header: 'Nome',
          render: (pool) => (
            <Anchor component={Link} to={`/pools/${pool.id}`}>
              {pool.name}
            </Anchor>
          ),
        },
        { header: 'Algoritmo', render: (pool) => ALGORITHMS[pool.algorithm] },
        {
          header: 'Destinos',
          render: (pool) => {
            const active = pool.targets.filter((target) => target.enabled).length
            return `${active} de ${pool.targets.length} ativos`
          },
        },
        { header: 'Health check', render: (pool) => pool.health_check.kind },
      ]}
      fields={(form) => (
        <>
          <TextInput label="Nome" {...form.getInputProps('name')} />
          <NativeSelect
            label="Algoritmo"
            data={Object.entries(ALGORITHMS).map(([value, label]) => ({ value, label }))}
            {...form.getInputProps('algorithm')}
          />
          <Fieldset legend="Destinos">
            {form.values.targets.map((_, index) => (
              <Group key={index} align="flex-end" mb="xs">
                <TextInput
                  label="Endereço"
                  placeholder="10.0.0.1:8080"
                  style={{ flex: 1 }}
                  {...form.getInputProps(`targets.${index}.address`)}
                />
                <NumberInput
                  label="Peso"
                  min={1}
                  max={1000}
                  allowDecimal={false}
                  w={90}
                  {...form.getInputProps(`targets.${index}.weight`)}
                />
                <Switch
                  label="Habilitado"
                  {...form.getInputProps(`targets.${index}.enabled`, { type: 'checkbox' })}
                />
                <ActionIcon
                  color="red"
                  variant="light"
                  aria-label={`Remover destino ${index + 1}`}
                  onClick={() => form.removeListItem('targets', index)}
                >
                  ×
                </ActionIcon>
              </Group>
            ))}
            <Button
              size="xs"
              variant="default"
              onClick={() => form.insertListItem('targets', { address: '', weight: 1, enabled: true })}
            >
              Adicionar destino
            </Button>
          </Fieldset>
          <NativeSelect
            label="Protocolo com o destino"
            description="HTTP/2 é necessário para gRPC. Sem TLS, o destino precisa aceitar HTTP/2 direto."
            data={Object.entries(PROTOCOLS).map(([value, label]) => ({ value, label }))}
            {...form.getInputProps('protocol')}
          />
          <Fieldset legend="TLS com o destino">
            <Switch label="Conectar com TLS" {...form.getInputProps('tls', { type: 'checkbox' })} />
            {form.values.tls && (
              <>
                <TextInput label="SNI" {...form.getInputProps('upstream_tls.sni')} />
                <Switch
                  mt="xs"
                  label="Verificar o certificado do destino"
                  {...form.getInputProps('upstream_tls.verify', { type: 'checkbox' })}
                />
              </>
            )}
          </Fieldset>
          <Fieldset legend="Health check">
            <NativeSelect
              label="Tipo"
              data={[
                { value: 'none', label: 'Nenhum' },
                { value: 'tcp', label: 'TCP' },
                { value: 'http', label: 'HTTP' },
              ]}
              {...form.getInputProps('health_check.kind')}
            />
            {form.values.health_check.kind !== 'none' && (
              <SimpleGrid cols={2}>
                {Object.entries(HC_LABELS).map(([key, label]) => (
                  <NumberInput
                    key={key}
                    label={label}
                    min={1}
                    allowDecimal={false}
                    {...form.getInputProps(`health_check.params.${key}`)}
                  />
                ))}
              </SimpleGrid>
            )}
            {form.values.health_check.kind === 'http' && (
              <SimpleGrid cols={3}>
                <TextInput label="Caminho" {...form.getInputProps('health_check.path')} />
                <TextInput label="Cabeçalho Host" {...form.getInputProps('health_check.host')} />
                <NumberInput
                  label="Status esperado"
                  min={100}
                  max={599}
                  allowDecimal={false}
                  {...form.getInputProps('health_check.expect_status')}
                />
              </SimpleGrid>
            )}
          </Fieldset>
          <Fieldset legend="Limites de tempo">
            <SimpleGrid cols={4}>
              {Object.entries(TIMEOUT_LABELS).map(([key, label]) => (
                <NumberInput
                  key={key}
                  label={label}
                  min={100}
                  allowDecimal={false}
                  {...form.getInputProps(`timeouts.${key}`)}
                />
              ))}
            </SimpleGrid>
          </Fieldset>
        </>
      )}
    />
  )
}

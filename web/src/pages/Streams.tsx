import { Badge, NativeSelect, NumberInput, Switch, Text, TextInput } from '@mantine/core'
import { ALL, pools, streams, useStreamErrors } from '../api/hooks'
import type { Stream, StreamInput } from '../api/types'
import { CrudPage } from '../components/CrudPage'
import { nameById, NONE, selectOptions } from '../format'

/** Valores do formulário de stream. */
type Values = {
  name: string
  /** Porta; texto vazio enquanto o campo está em branco. */
  listen_port: number | string
  pool_id: string
  enabled: boolean
  /** Versão da linha em edição; ausente em criação. */
  row_version?: number
}

/**
 * Tela `/streams`: lista e formulário de streams TCP, com os erros de abertura de porta
 * reportados por cada instância.
 *
 * As escritas gravam em `streams`; o seletor lê até 200 pools.
 */
export function Streams() {
  const poolItems = pools.useList(ALL).data?.items ?? []
  const poolNames = nameById(poolItems)
  const errors = useStreamErrors()

  return (
    <CrudPage<Stream, Values, StreamInput>
      title="Streams"
      resource={streams}
      describe={(stream) => stream.name}
      empty={() => ({ name: '', listen_port: '', pool_id: '', enabled: true })}
      toValues={(stream) => ({
        name: stream.name,
        listen_port: stream.listen_port,
        pool_id: stream.pool_id,
        enabled: stream.enabled,
        row_version: stream.row_version,
      })}
      toBody={(values) => ({
        name: values.name.trim(),
        listen_port: Number(values.listen_port),
        pool_id: values.pool_id,
        enabled: values.enabled,
        row_version: values.row_version,
      })}
      validate={(values) => ({
        name: values.name.trim() ? null : 'Informe o nome',
        listen_port: values.listen_port === '' ? 'Informe a porta' : null,
        pool_id: values.pool_id ? null : 'Escolha um pool',
      })}
      columns={[
        { header: 'Nome', render: (stream) => stream.name },
        { header: 'Porta', render: (stream) => stream.listen_port },
        { header: 'Pool', render: (stream) => poolNames.get(stream.pool_id) ?? stream.pool_id },
        {
          header: 'Estado',
          render: (stream) =>
            stream.enabled ? <Badge color="green">habilitado</Badge> : <Badge color="gray">desabilitado</Badge>,
        },
        {
          header: 'Erros de porta',
          render: (stream) =>
            errors.get(stream.id)?.map((line) => (
              <Text key={line} size="sm" c="red">
                {line}
              </Text>
            )) ?? NONE,
        },
      ]}
      fields={(form) => (
        <>
          <TextInput label="Nome" {...form.getInputProps('name')} />
          <NumberInput
            label="Porta"
            min={1}
            max={65535}
            allowDecimal={false}
            {...form.getInputProps('listen_port')}
          />
          <NativeSelect
            label="Pool"
            data={selectOptions(poolItems, '— escolha —')}
            {...form.getInputProps('pool_id')}
          />
          <Switch label="Habilitado" {...form.getInputProps('enabled', { type: 'checkbox' })} />
        </>
      )}
    />
  )
}

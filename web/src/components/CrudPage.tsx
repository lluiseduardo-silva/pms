import { Button, Group, Stack, Title } from '@mantine/core'
import { useForm, type FormErrors, type UseFormReturnType } from '@mantine/form'
import { notifications } from '@mantine/notifications'
import { useState, type ReactNode } from 'react'
import type { ListParams, Resource } from '../api/hooks'
import type { Id } from '../api/types'
import { AdminOnly, useAuth } from '../auth'
import { ConfirmDelete } from './ConfirmDelete'
import { FormModal } from './FormModal'
import { ResourceTable, type Column } from './ResourceTable'

/**
 * Propriedades de {@link CrudPage}: `T` é o registro listado, `V` os valores do
 * formulário, `B` o corpo enviado ao servidor e `R` a resposta das escritas.
 */
type Props<T extends { id: Id }, V extends Record<string, unknown>, B, R> = {
  /** Título da tela. */
  title: string
  /** Recurso listado e escrito. */
  resource: Resource<T, B, R>
  /** Filtros fixos da listagem. */
  listParams?: ListParams
  /** `true` refaz a listagem a cada 5 segundos. */
  live?: boolean
  /**
   * Largura mínima da tabela, em pixels; abaixo dela a tabela rola dentro do próprio
   * contêiner em vez de alargar a página. Ausente não limita a largura.
   */
  minWidth?: number
  /** Colunas da tabela. */
  columns: Column<T>[]
  /**
   * Nome do registro na pergunta de exclusão.
   *
   * @param row Registro a excluir.
   */
  describe: (row: T) => string
  /** Valores de um formulário de criação. */
  empty: () => V
  /**
   * Valores do formulário de edição de um registro; ausente desabilita a edição.
   *
   * @param row Registro a editar.
   */
  toValues?: (row: T) => V
  /**
   * Validação local, antes do envio.
   *
   * @param values Valores do formulário.
   * @param row Registro em edição; `null` em criação.
   * @returns Mensagem por caminho de campo; `null` ou ausente para campo válido.
   */
  validate?: (values: V, row: T | null) => FormErrors
  /**
   * Corpo enviado ao servidor.
   *
   * @param values Valores validados do formulário.
   * @param row Registro em edição; `null` em criação.
   */
  toBody: (values: V, row: T | null) => B
  /**
   * Campos do formulário.
   *
   * @param form Formulário a que os campos se ligam.
   * @param row Registro em edição; `null` em criação.
   */
  fields: (form: UseFormReturnType<V>, row: T | null) => ReactNode
  /**
   * Chamado com a resposta de uma criação bem-sucedida.
   *
   * @param created Resposta do servidor.
   */
  onCreated?: (created: R) => void
  /**
   * Ações extras da linha, mostradas só para `admin`, antes de editar e excluir.
   *
   * @param row Registro da linha.
   */
  rowActions?: (row: T) => ReactNode
}

/**
 * Tela de um recurso: tabela paginada, botão de criação, formulário de criação e de
 * edição e confirmação de exclusão. As ações de escrita aparecem só para `admin`.
 *
 * Criar, editar e excluir gravam no servidor pelo `resource` e invalidam sua listagem.
 *
 * @param props Ver {@link Props}.
 */
export function CrudPage<T extends { id: Id }, V extends Record<string, unknown>, B, R = T>({
  title,
  resource,
  listParams,
  live,
  minWidth,
  columns,
  describe,
  empty,
  toValues,
  validate,
  toBody,
  fields,
  onCreated,
  rowActions,
}: Props<T, V, B, R>) {
  const { isAdmin } = useAuth()
  const mutation = resource.useMutation()
  const { fetchOne } = resource
  const [target, setTarget] = useState<{ row: T | null } | null>(null)
  const [removing, setRemoving] = useState<T | null>(null)
  const row = target?.row ?? null
  const form = useForm<V>({
    initialValues: empty(),
    validate: (values) => validate?.(values, row) ?? {},
  })

  /**
   * Abre o formulário. Substitui os valores e limpa os erros de `form`.
   *
   * @param editing Registro a editar; `null` abre um formulário de criação.
   */
  function open(editing: T | null) {
    const values = editing && toValues ? toValues(editing) : empty()
    form.setValues(values)
    form.resetDirty(values)
    form.clearErrors()
    setTarget({ row: editing })
  }

  /**
   * Grava o formulário no servidor: cria quando não há registro em edição, senão
   * atualiza. Mostra uma notificação e chama `onCreated` em criação.
   *
   * @param values Valores validados do formulário.
   * @throws ApiError Quando o servidor recusa a gravação.
   */
  async function save(values: V) {
    const body = toBody(values, row)
    const saved = await mutation.mutateAsync(
      row ? { op: 'update', id: row.id, body } : { op: 'create', body },
    )
    notifications.show({ message: 'Registro salvo', color: 'green' })
    if (!row && saved !== null) onCreated?.(saved)
  }

  return (
    <Stack>
      <Group justify="space-between">
        <Title order={3}>{title}</Title>
        <AdminOnly>
          <Button onClick={() => open(null)}>Novo</Button>
        </AdminOnly>
      </Group>
      <ResourceTable
        useList={resource.useList}
        params={listParams}
        live={live}
        minWidth={minWidth}
        columns={columns}
        rowKey={(item) => item.id}
        actions={
          isAdmin
            ? (item) => (
                <Group gap="xs" wrap="nowrap">
                  {rowActions?.(item)}
                  {toValues && (
                    <Button size="compact-xs" variant="default" onClick={() => open(item)}>
                      Editar
                    </Button>
                  )}
                  <Button size="compact-xs" color="red" variant="light" onClick={() => setRemoving(item)}>
                    Excluir
                  </Button>
                </Group>
              )
            : undefined
        }
      />
      <FormModal
        opened={target !== null}
        title={row ? `Editar ${describe(row)}` : `${title}: novo registro`}
        form={form}
        onClose={() => setTarget(null)}
        onSubmit={save}
        reload={
          row && toValues && fetchOne
            ? async () => {
                const fresh = await fetchOne(row.id)
                setTarget({ row: fresh })
                return toValues(fresh)
              }
            : undefined
        }
      >
        {fields(form, row)}
      </FormModal>
      <ConfirmDelete
        opened={removing !== null}
        message={removing ? `Excluir ${describe(removing)}?` : ''}
        onConfirm={() =>
          removing ? mutation.mutateAsync({ op: 'delete', id: removing.id }) : Promise.resolve()
        }
        onClose={() => setRemoving(null)}
      />
    </Stack>
  )
}

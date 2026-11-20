import { Alert, Button, Group, Modal, Stack } from '@mantine/core'
import type { UseFormReturnType } from '@mantine/form'
import { useState, type ReactNode } from 'react'
import { ApiError } from '../api/client'

/** Aviso mostrado quando a edição perde para uma alteração concorrente. */
export const STALE_MESSAGE = 'Registro alterado por outra pessoa; o formulário foi recarregado.'

/** Propriedades de {@link FormModal}. */
type Props<V extends Record<string, unknown>> = {
  /** `true` mostra o modal. */
  opened: boolean
  /** Título do modal. */
  title: string
  /** Formulário cujos campos são renderizados em `children`. */
  form: UseFormReturnType<V>
  /** Chamado ao cancelar e depois de um envio bem-sucedido. */
  onClose: () => void
  /**
   * Grava os valores no servidor.
   *
   * @param values Valores do formulário, já aprovados pela validação local.
   * @throws ApiError Quando o servidor recusa a gravação.
   */
  onSubmit: (values: V) => Promise<void>
  /**
   * Em edição, busca no servidor os valores atuais do registro, incluindo `row_version`;
   * ausente em criação.
   *
   * @throws ApiError Quando a busca falha.
   */
  reload?: () => Promise<V>
  /** Campos do formulário. */
  children: ReactNode
}

/**
 * Modal de formulário que envia os valores e traduz as recusas do servidor:
 * - 422 marca cada campo de `fields` cujo nome é um caminho do formulário;
 * - 409 `conflict` com `reload` busca o registro de novo e, se o `row_version` mudou,
 *   troca os valores do formulário pelos do servidor e mostra {@link STALE_MESSAGE};
 * - qualquer recusa mostra também a mensagem do servidor no topo do modal.
 *
 * Modifica `form` (erros e, no conflito de versão, valores) e chama `onClose` após o
 * envio bem-sucedido.
 *
 * @param props Ver {@link Props}.
 */
export function FormModal<V extends Record<string, unknown>>({
  opened,
  title,
  form,
  onClose,
  onSubmit,
  reload,
  children,
}: Props<V>) {
  const [error, setError] = useState<string | null>(null)
  const [busy, setBusy] = useState(false)

  /**
   * Fecha o modal. Limpa a mensagem de erro e chama `onClose`.
   */
  function close() {
    setError(null)
    onClose()
  }

  /**
   * Trata um 409 `conflict` em edição. Em conflito de versão, substitui os valores de
   * `form` pelos do servidor.
   *
   * @param values Valores enviados.
   * @param cause Recusa recebida do servidor.
   * @returns A mensagem a mostrar: {@link STALE_MESSAGE} quando o `row_version` do
   *   servidor difere do enviado; a mensagem do servidor nos demais casos.
   * @throws ApiError Quando `reload` falha.
   */
  async function resolveConflict(values: V, cause: ApiError): Promise<string> {
    if (!reload) return cause.message
    const fresh = await reload()
    if (fresh.row_version === values.row_version) return cause.message
    form.setValues(fresh)
    form.resetDirty(fresh)
    return STALE_MESSAGE
  }

  /**
   * Envia o formulário. Grava no servidor por `onSubmit` e atualiza `error`, `busy` e
   * os erros de `form`; não lança.
   *
   * @param values Valores aprovados pela validação local.
   */
  async function submit(values: V) {
    setBusy(true)
    setError(null)
    try {
      await onSubmit(values)
      close()
    } catch (cause) {
      try {
        if (!(cause instanceof ApiError)) throw cause
        if (cause.status === 422) form.setErrors(cause.fields)
        const conflict = cause.status === 409 && cause.code === 'conflict'
        setError(conflict ? await resolveConflict(values, cause) : cause.message)
      } catch (failure) {
        setError(failure instanceof Error ? failure.message : String(failure))
      }
    } finally {
      setBusy(false)
    }
  }

  return (
    <Modal opened={opened} onClose={close} title={title} size="lg">
      <form onSubmit={form.onSubmit((values) => void submit(values))} noValidate>
        <Stack>
          {error && <Alert color="red">{error}</Alert>}
          {children}
          <Group justify="flex-end">
            <Button variant="default" onClick={close}>
              Cancelar
            </Button>
            <Button type="submit" loading={busy}>
              Salvar
            </Button>
          </Group>
        </Stack>
      </form>
    </Modal>
  )
}

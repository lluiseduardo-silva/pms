import { Alert, Button, Group, Modal, Stack, Text } from '@mantine/core'
import { useState, type ReactNode } from 'react'

/** Propriedades de {@link ConfirmDelete}. */
type Props = {
  /** `true` mostra o modal. */
  opened: boolean
  /** Título do modal. */
  title?: string
  /** Pergunta mostrada ao usuário. */
  message: string
  /** Detalhes mostrados abaixo da pergunta, como os registros afetados pela ação. */
  children?: ReactNode
  /** Texto do botão que confirma. */
  confirmLabel?: string
  /**
   * Executa a ação confirmada.
   *
   * @throws Error Quando a ação falha; a mensagem é mostrada no modal.
   */
  onConfirm: () => Promise<unknown>
  /** Chamado ao cancelar e depois de uma ação bem-sucedida. */
  onClose: () => void
}

/**
 * Modal de confirmação de uma ação destrutiva; por padrão, uma exclusão.
 *
 * Executa `onConfirm` ao confirmar: em sucesso chama `onClose`; em falha permanece
 * aberto com a mensagem do erro.
 *
 * @param props Ver {@link Props}.
 */
export function ConfirmDelete({
  opened,
  title = 'Confirmar exclusão',
  message,
  children,
  confirmLabel = 'Excluir',
  onConfirm,
  onClose,
}: Props) {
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
   * Executa a ação confirmada. Atualiza `error` e `busy`; não lança.
   */
  async function confirm() {
    setBusy(true)
    setError(null)
    try {
      await onConfirm()
      close()
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : String(cause))
    } finally {
      setBusy(false)
    }
  }

  return (
    <Modal opened={opened} onClose={close} title={title}>
      <Stack>
        {error && <Alert color="red">{error}</Alert>}
        <Text>{message}</Text>
        {children}
        <Group justify="flex-end">
          <Button variant="default" onClick={close}>
            Cancelar
          </Button>
          <Button color="red" loading={busy} onClick={() => void confirm()}>
            {confirmLabel}
          </Button>
        </Group>
      </Stack>
    </Modal>
  )
}

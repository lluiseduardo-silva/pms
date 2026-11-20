import { Alert, Button, Code, CopyButton, Group, Modal, Stack, TextInput } from '@mantine/core'
import { notifications } from '@mantine/notifications'
import { useState } from 'react'
import { edges } from '../api/hooks'
import type { Edge, EdgeInput } from '../api/types'
import { ConfirmDelete } from '../components/ConfirmDelete'
import { CrudPage } from '../components/CrudPage'
import { formatDate, NONE } from '../format'
import { EdgeBadge } from './Overview'

/** Token recém-criado ou rotacionado, mostrado uma única vez. */
type Issued = {
  /** Nome da instância dona do token. */
  name: string
  /** Token em claro. */
  token: string
}

/**
 * Tela `/edges`: lista de instâncias; criação e rotação de token mostram o token uma
 * única vez; desabilitar; excluir. A lista atualiza a cada 5 segundos.
 *
 * As escritas gravam em `edges`; o token mostrado fica só no estado desta tela.
 */
export function Edges() {
  const mutation = edges.useMutation()
  const [issued, setIssued] = useState<Issued | null>(null)
  const [rotating, setRotating] = useState<Edge | null>(null)

  /**
   * Mostra o token devolvido por uma criação ou rotação. Atualiza `issued`.
   *
   * @param edge Resposta do servidor; sem `token`, nada é mostrado.
   */
  function reveal(edge: Edge & { token?: string }) {
    if (edge.token) setIssued({ name: edge.name, token: edge.token })
  }

  /**
   * Troca o token de uma instância. Grava no servidor, invalidando o token anterior, e
   * mostra o novo.
   *
   * @param edge Instância cujo token será trocado.
   * @throws ApiError Quando o servidor recusa a rotação.
   */
  async function rotate(edge: Edge) {
    const rotated = await mutation.mutateAsync({
      op: 'action',
      id: edge.id,
      name: 'rotate-token',
      method: 'POST',
    })
    if (rotated) reveal(rotated)
  }

  /**
   * Desabilita ou reabilita uma instância. Grava no servidor e mostra uma notificação
   * em falha; não lança.
   *
   * @param edge Instância cujo `disabled` será invertido.
   */
  async function toggle(edge: Edge) {
    try {
      await mutation.mutateAsync({ op: 'update', id: edge.id, body: { disabled: !edge.disabled } })
    } catch (cause) {
      notifications.show({ message: (cause as Error).message, color: 'red' })
    }
  }

  return (
    <>
      <CrudPage<Edge, { name: string }, EdgeInput, Edge & { token?: string }>
        title="Instâncias"
        resource={edges}
        live
        describe={(edge) => edge.name}
        empty={() => ({ name: '' })}
        toBody={(values) => ({ name: values.name.trim() })}
        validate={(values) => ({ name: values.name.trim() ? null : 'Informe o nome' })}
        onCreated={reveal}
        columns={[
          { header: 'Nome', render: (edge) => edge.name },
          { header: 'Estado', render: (edge) => <EdgeBadge edge={edge} /> },
          { header: 'Versão aplicada', render: (edge) => edge.applied_version ?? NONE },
          { header: 'Último relatório', render: (edge) => formatDate(edge.last_seen_at) },
        ]}
        rowActions={(edge) => (
          <>
            <Button size="compact-xs" variant="default" onClick={() => setRotating(edge)}>
              Rotacionar token
            </Button>
            <Button size="compact-xs" variant="default" onClick={() => void toggle(edge)}>
              {edge.disabled ? 'Habilitar' : 'Desabilitar'}
            </Button>
          </>
        )}
        fields={(form) => <TextInput label="Nome" {...form.getInputProps('name')} />}
      />
      <ConfirmDelete
        opened={rotating !== null}
        title="Rotacionar token"
        message={`Gerar um novo token para ${rotating?.name ?? ''}? O token atual deixa de funcionar.`}
        confirmLabel="Rotacionar"
        onConfirm={() => (rotating ? rotate(rotating) : Promise.resolve())}
        onClose={() => setRotating(null)}
      />
      <Modal
        opened={issued !== null}
        onClose={() => setIssued(null)}
        title={`Token da instância ${issued?.name ?? ''}`}
        closeOnClickOutside={false}
      >
        <Stack>
          <Alert color="yellow">Copie o token agora: ele não será mostrado de novo.</Alert>
          <Code block data-testid="edge-token">
            {issued?.token}
          </Code>
          <Group justify="flex-end">
            <CopyButton value={issued?.token ?? ''}>
              {({ copied, copy }) => (
                <Button variant="default" onClick={copy}>
                  {copied ? 'Copiado' : 'Copiar'}
                </Button>
              )}
            </CopyButton>
            <Button onClick={() => setIssued(null)}>Fechar</Button>
          </Group>
        </Stack>
      </Modal>
    </>
  )
}

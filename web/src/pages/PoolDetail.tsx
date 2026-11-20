import { Alert, Anchor, Badge, Button, Group, Loader, Stack, Table, Text, Title } from '@mantine/core'
import { notifications } from '@mantine/notifications'
import { Link, useParams } from 'react-router-dom'
import { pools, usePool, usePoolHealth } from '../api/hooks'
import type { PoolHealth, Target } from '../api/types'
import { AdminOnly } from '../auth'
import { NONE } from '../format'

/**
 * Célula da matriz de saúde: o estado de um destino em uma instância.
 *
 * Não altera estado.
 *
 * @param props.edge Instância da coluna.
 * @param props.address Endereço configurado do destino da linha.
 */
function HealthCell({ edge, address }: { edge: PoolHealth['edges'][number]; address: string }) {
  if (!edge.online) return <Badge color="gray">offline</Badge>
  const backends = edge.backends.filter((backend) => backend.target === address)
  if (backends.length === 0) return <Text c="dimmed">{NONE}</Text>
  return (
    <Group gap={4}>
      {backends.map((backend) => (
        <Badge key={backend.resolved} color={backend.ready ? 'green' : 'red'} title={backend.resolved}>
          {backend.ready ? 'pronto' : 'fora'} · {backend.resolved}
        </Badge>
      ))}
    </Group>
  )
}

/**
 * Tela `/pools/:id`: matriz destino × instância com a saúde reportada, atualizada a
 * cada 5 segundos, e botão de drenar ou reativar cada destino.
 *
 * O botão grava `enabled` do destino por `PATCH pools/{id}/targets`.
 */
export function PoolDetail() {
  const { id = '' } = useParams()
  const pool = usePool(id)
  const health = usePoolHealth(id)
  const mutation = pools.useMutation()

  /**
   * Drena ou reativa um destino. Grava no servidor e mostra uma notificação em falha;
   * não lança.
   *
   * @param target Destino cujo `enabled` será invertido.
   */
  async function toggle(target: Target) {
    try {
      await mutation.mutateAsync({
        op: 'action',
        id,
        name: 'targets',
        method: 'PATCH',
        body: { address: target.address, enabled: !target.enabled },
      })
    } catch (cause) {
      notifications.show({ message: (cause as Error).message, color: 'red' })
    }
  }

  if (pool.isPending) return <Loader />
  if (pool.isError) return <Alert color="red">{pool.error.message}</Alert>
  const edges = health.data?.edges ?? []

  return (
    <Stack>
      <Anchor component={Link} to="/pools">
        ← Pools
      </Anchor>
      <Title order={3}>Saúde do pool {pool.data.name}</Title>
      {health.isError && <Alert color="red">{health.error.message}</Alert>}
      <Table striped withTableBorder>
        <Table.Thead>
          <Table.Tr>
            <Table.Th>Destino</Table.Th>
            <Table.Th>Configuração</Table.Th>
            {edges.map((edge) => (
              <Table.Th key={edge.edge_id}>{edge.edge_name}</Table.Th>
            ))}
            <AdminOnly>
              <Table.Th>Ações</Table.Th>
            </AdminOnly>
          </Table.Tr>
        </Table.Thead>
        <Table.Tbody>
          {pool.data.targets.map((target) => (
            <Table.Tr key={target.address}>
              <Table.Td>{target.address}</Table.Td>
              <Table.Td>
                {target.enabled ? <Badge color="green">habilitado</Badge> : <Badge color="yellow">drenado</Badge>}
              </Table.Td>
              {edges.map((edge) => (
                <Table.Td key={edge.edge_id}>
                  <HealthCell edge={edge} address={target.address} />
                </Table.Td>
              ))}
              <AdminOnly>
                <Table.Td>
                  <Button
                    size="compact-xs"
                    variant="default"
                    loading={mutation.isPending}
                    onClick={() => void toggle(target)}
                  >
                    {target.enabled ? 'Drenar' : 'Reativar'}
                  </Button>
                </Table.Td>
              </AdminOnly>
            </Table.Tr>
          ))}
        </Table.Tbody>
      </Table>
    </Stack>
  )
}

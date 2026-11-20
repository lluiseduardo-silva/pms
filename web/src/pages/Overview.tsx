import { Alert, Badge, Card, Loader, SimpleGrid, Stack, Table, Text, Title } from '@mantine/core'
import { useOverview } from '../api/hooks'
import type { Edge } from '../api/types'
import { formatDate, NONE } from '../format'

/**
 * Selo com o estado de uma instância: desabilitada, online ou offline.
 *
 * Não altera estado.
 *
 * @param props.edge Instância exibida.
 */
export function EdgeBadge({ edge }: { edge: Edge }) {
  if (edge.disabled) return <Badge color="gray">desabilitada</Badge>
  return edge.online ? <Badge color="green">online</Badge> : <Badge color="red">offline</Badge>
}

/**
 * Descreve o atraso de uma instância em relação à configuração atual.
 *
 * Não modifica os argumentos.
 *
 * @param edge Instância avaliada.
 * @param configVersion Versão atual da configuração.
 * @returns `em dia`, a quantidade de versões de atraso, ou {@link NONE} sem relatório.
 */
function lag(edge: Edge, configVersion: number): string {
  if (edge.applied_version === null) return NONE
  const behind = configVersion - edge.applied_version
  return behind <= 0 ? 'em dia' : `${behind} ${behind === 1 ? 'versão' : 'versões'} atrás`
}

/**
 * Tela inicial: versão da configuração, contagens, instâncias com estado, versão
 * aplicada e atraso, e certificados a vencer. Atualiza a cada 5 segundos.
 *
 * Não altera nada no servidor.
 */
export function Overview() {
  const overview = useOverview()
  if (overview.isPending) return <Loader />
  if (overview.isError) return <Alert color="red">{overview.error.message}</Alert>
  const { config_version, counts, edges, certificates_expiring } = overview.data
  const cards: [string, number][] = [
    ['Versão da configuração', config_version],
    ['Hosts', counts.http_hosts],
    ['Pools', counts.pools],
    ['Streams', counts.streams],
    ['Certificados', counts.certificates],
  ]
  return (
    <Stack>
      <Title order={3}>Visão geral</Title>
      <SimpleGrid cols={5}>
        {cards.map(([label, value]) => (
          <Card key={label} withBorder>
            <Text size="sm" c="dimmed">
              {label}
            </Text>
            <Text size="xl" fw={700}>
              {value}
            </Text>
          </Card>
        ))}
      </SimpleGrid>
      <Title order={4}>Instâncias</Title>
      <Table striped withTableBorder>
        <Table.Thead>
          <Table.Tr>
            <Table.Th>Nome</Table.Th>
            <Table.Th>Estado</Table.Th>
            <Table.Th>Versão aplicada</Table.Th>
            <Table.Th>Atraso</Table.Th>
            <Table.Th>Último relatório</Table.Th>
          </Table.Tr>
        </Table.Thead>
        <Table.Tbody>
          {edges.map((edge) => (
            <Table.Tr key={edge.id}>
              <Table.Td>{edge.name}</Table.Td>
              <Table.Td>
                <EdgeBadge edge={edge} />
              </Table.Td>
              <Table.Td>{edge.applied_version ?? NONE}</Table.Td>
              <Table.Td>{lag(edge, config_version)}</Table.Td>
              <Table.Td>{formatDate(edge.last_seen_at)}</Table.Td>
            </Table.Tr>
          ))}
        </Table.Tbody>
      </Table>
      <Title order={4}>Certificados a vencer em 30 dias</Title>
      {certificates_expiring.length === 0 ? (
        <Text c="dimmed">Nenhum</Text>
      ) : (
        <Table striped withTableBorder>
          <Table.Thead>
            <Table.Tr>
              <Table.Th>Nome</Table.Th>
              <Table.Th>Vence em</Table.Th>
            </Table.Tr>
          </Table.Thead>
          <Table.Tbody>
            {certificates_expiring.map((certificate) => (
              <Table.Tr key={certificate.id}>
                <Table.Td>{certificate.name}</Table.Td>
                <Table.Td>{formatDate(certificate.not_after)}</Table.Td>
              </Table.Tr>
            ))}
          </Table.Tbody>
        </Table>
      )}
    </Stack>
  )
}

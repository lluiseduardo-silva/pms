import { Alert, Button, Group, Loader, Table, Text } from '@mantine/core'
import { useState, type ReactNode } from 'react'
import type { ListParams, Resource } from '../api/hooks'

/** Uma coluna de {@link ResourceTable}. */
export type Column<T> = {
  /** Título da coluna. */
  header: string
  /**
   * Conteúdo da célula. Não deve alterar estado.
   *
   * @param row Registro da linha.
   */
  render: (row: T) => ReactNode
}

/** Propriedades de {@link ResourceTable}. */
type Props<T> = {
  /** Hook de listagem do recurso. */
  useList: Resource<T, never, unknown>['useList']
  /** Filtros da listagem, sem `cursor`; mudá-los volta à primeira página. */
  params?: ListParams
  /** `true` refaz a consulta a cada 5 segundos. */
  live?: boolean
  /**
   * Largura mínima da tabela, em pixels; abaixo dela a tabela rola dentro do próprio
   * contêiner em vez de alargar a página. Ausente não limita a largura.
   */
  minWidth?: number
  /** Colunas, na ordem de exibição. */
  columns: Column<T>[]
  /**
   * Chave estável da linha.
   *
   * @param row Registro da linha.
   */
  rowKey: (row: T) => string
  /**
   * Conteúdo da coluna de ações; ausente esconde a coluna.
   *
   * @param row Registro da linha.
   */
  actions?: (row: T) => ReactNode
}

/**
 * Tabela de um recurso paginada por cursor, com botões de página anterior e seguinte.
 *
 * Guarda os cursores das páginas já percorridas; não altera nada no servidor.
 *
 * @param props Ver {@link Props}.
 */
export function ResourceTable<T>({
  useList,
  params = {},
  live,
  minWidth,
  columns,
  rowKey,
  actions,
}: Props<T>) {
  const filter = JSON.stringify(params)
  const [state, setState] = useState<{ filter: string; trail: string[] }>({ filter, trail: [] })
  const trail = state.filter === filter ? state.trail : []
  const page = useList({ ...params, cursor: trail.at(-1) }, live)

  if (page.isPending) return <Loader />
  if (page.isError) return <Alert color="red">{page.error.message}</Alert>

  const next = page.data.next_cursor
  const table = (
    <Table striped withTableBorder>
      <Table.Thead>
        <Table.Tr>
          {columns.map((column) => (
            <Table.Th key={column.header}>{column.header}</Table.Th>
          ))}
          {actions && <Table.Th>Ações</Table.Th>}
        </Table.Tr>
      </Table.Thead>
      <Table.Tbody>
        {page.data.items.map((row) => (
          <Table.Tr key={rowKey(row)}>
            {columns.map((column) => (
              <Table.Td key={column.header}>{column.render(row)}</Table.Td>
            ))}
            {actions && <Table.Td>{actions(row)}</Table.Td>}
          </Table.Tr>
        ))}
      </Table.Tbody>
    </Table>
  )
  return (
    <>
      {minWidth === undefined ? (
        table
      ) : (
        <Table.ScrollContainer minWidth={minWidth}>{table}</Table.ScrollContainer>
      )}
      {page.data.items.length === 0 && (
        <Text c="dimmed" ta="center" my="md">
          Nenhum registro
        </Text>
      )}
      <Group justify="flex-end" mt="sm">
        <Button
          variant="default"
          size="xs"
          disabled={trail.length === 0}
          onClick={() => setState({ filter, trail: trail.slice(0, -1) })}
        >
          Anterior
        </Button>
        <Button
          variant="default"
          size="xs"
          disabled={!next}
          onClick={() => next && setState({ filter, trail: [...trail, next] })}
        >
          Próxima
        </Button>
      </Group>
    </>
  )
}

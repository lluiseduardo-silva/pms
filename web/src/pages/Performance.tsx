import { AreaChart, LineChart } from '@mantine/charts'
import {
  Alert,
  Card,
  Group,
  Loader,
  NativeSelect,
  SimpleGrid,
  Stack,
  Table,
  Text,
  Title,
} from '@mantine/core'
import { useState } from 'react'
import { ALL, edges, useTraffic, type TrafficParams } from '../api/hooks'
import type { Traffic, TrafficPoint, TrafficRange } from '../api/types'
import { NONE } from '../format'

/** Intervalos oferecidos no filtro, com rótulo e duração em segundos. */
const RANGES: { value: TrafficRange; label: string; secs: number }[] = [
  { value: '1h', label: 'Última hora', secs: 3_600 },
  { value: '6h', label: 'Últimas 6 horas', secs: 21_600 },
  { value: '24h', label: 'Últimas 24 horas', secs: 86_400 },
  { value: '7d', label: 'Últimos 7 dias', secs: 604_800 },
]

/** Texto de um percentil que caiu acima do último limite do histograma. */
const ABOVE_LIMIT = 'acima de 30 s'

/**
 * Formata um percentil de latência.
 *
 * Não modifica os argumentos.
 *
 * @param ms Percentil em milissegundos; `null` quando ausente.
 * @param requests Requisições do período a que o percentil se refere.
 * @returns `N ms`; {@link ABOVE_LIMIT} para `null` com requisições; {@link NONE} para
 *   `null` sem requisições.
 */
function formatPercentile(ms: number | null, requests: number): string {
  if (ms !== null) return `${ms.toLocaleString('pt-BR')} ms`
  return requests > 0 ? ABOVE_LIMIT : NONE
}

/**
 * Formata uma quantidade de bytes com o múltiplo binário mais próximo.
 *
 * Não modifica o argumento.
 *
 * @param bytes Quantidade, zero ou positiva.
 * @returns `N B`, `N,N KiB`, `N,N MiB`, `N,N GiB` ou `N,N TiB`.
 */
function formatBytes(bytes: number): string {
  const units = ['B', 'KiB', 'MiB', 'GiB', 'TiB']
  let value = bytes
  let unit = 0
  while (value >= 1024 && unit < units.length - 1) {
    value /= 1024
    unit += 1
  }
  const digits = unit === 0 ? 0 : 1
  return `${value.toLocaleString('pt-BR', { maximumFractionDigits: digits, minimumFractionDigits: digits })} ${units[unit]}`
}

/**
 * Formata uma taxa por segundo com até duas casas decimais.
 *
 * Não modifica o argumento.
 *
 * @param value Taxa.
 * @returns O número em português do Brasil.
 */
function formatRate(value: number): string {
  return value.toLocaleString('pt-BR', { maximumFractionDigits: 2 })
}

/**
 * Rótulo do eixo de tempo para o início de um passo.
 *
 * Não modifica os argumentos.
 *
 * @param iso Início do passo, ISO 8601.
 * @param range Intervalo da consulta; `7d` inclui o dia.
 * @returns Hora e minuto no fuso do navegador, precedidos de dia e mês em `7d`.
 */
function timeLabel(iso: string, range: TrafficRange): string {
  const date = new Date(iso)
  return range === '7d'
    ? date.toLocaleString('pt-BR', { day: '2-digit', month: '2-digit', hour: '2-digit', minute: '2-digit' })
    : date.toLocaleTimeString('pt-BR', { hour: '2-digit', minute: '2-digit' })
}

/** Linha dos gráficos: rótulo de tempo, taxas por classe e percentis de um passo. */
type ChartRow = {
  /** Rótulo do eixo de tempo. */
  label: string
  /** Respostas 2xx por segundo. */
  s2xx: number
  /** Respostas 3xx por segundo. */
  s3xx: number
  /** Respostas 4xx por segundo. */
  s4xx: number
  /** Respostas 5xx por segundo. */
  s5xx: number
  /** Requisições sem resposta por segundo. */
  no_response: number
  /** Mediana da duração total, em milissegundos. */
  p50: number | null
  /** Percentil 95 da duração total, em milissegundos. */
  p95: number | null
  /** Percentil 99 da duração total, em milissegundos. */
  p99: number | null
  /** Percentil 95 do tempo do destino, em milissegundos. */
  upstream_p95: number | null
}

/**
 * Converte um passo da resposta numa linha dos gráficos.
 *
 * Não modifica os argumentos.
 *
 * @param point Passo da série.
 * @param stepSecs Duração do passo, em segundos; maior que zero.
 * @param range Intervalo da consulta, para o rótulo de tempo.
 * @returns A linha com as contagens divididas pela duração do passo.
 */
function toChartRow(point: TrafficPoint, stepSecs: number, range: TrafficRange): ChartRow {
  return {
    label: timeLabel(point.at, range),
    s2xx: point.s2xx / stepSecs,
    s3xx: point.s3xx / stepSecs,
    s4xx: point.s4xx / stepSecs,
    s5xx: point.s5xx / stepSecs,
    no_response: point.no_response / stepSecs,
    p50: point.p50_ms,
    p95: point.p95_ms,
    p99: point.p99_ms,
    upstream_p95: point.upstream_p95_ms,
  }
}

/**
 * Os quatro números do intervalo: requisições por segundo, taxa de erro 5xx, p95 e
 * bytes enviados.
 *
 * Não altera estado.
 *
 * @param props.traffic Resposta de `GET traffic`.
 * @param props.rangeSecs Duração do intervalo consultado, em segundos.
 */
function Totals({ traffic, rangeSecs }: { traffic: Traffic; rangeSecs: number }) {
  const { totals } = traffic
  const errorRate =
    totals.requests > 0
      ? `${((totals.s5xx / totals.requests) * 100).toLocaleString('pt-BR', { maximumFractionDigits: 2 })}%`
      : NONE
  const cards: [string, string][] = [
    ['Requisições por segundo', formatRate(totals.requests / rangeSecs)],
    ['Taxa de erro 5xx', errorRate],
    ['Latência p95', formatPercentile(totals.p95_ms, totals.requests)],
    ['Bytes enviados', formatBytes(totals.bytes_sent)],
  ]
  return (
    <SimpleGrid cols={{ base: 1, xs: 2, md: 4 }}>
      {cards.map(([label, value]) => (
        <Card key={label} withBorder data-testid="traffic-total">
          <Text size="sm" c="dimmed">
            {label}
          </Text>
          <Text size="xl" fw={700}>
            {value}
          </Text>
        </Card>
      ))}
    </SimpleGrid>
  )
}

/**
 * Gráficos da série: requisições por segundo por classe de status, latência total e
 * tempo do destino.
 *
 * Não altera estado.
 *
 * @param props.traffic Resposta de `GET traffic`.
 * @param props.range Intervalo consultado.
 */
function Charts({ traffic, range }: { traffic: Traffic; range: TrafficRange }) {
  const rows = traffic.points.map((point) => toChartRow(point, traffic.step_secs, range))
  const ms = (value: number) => `${value.toLocaleString('pt-BR')} ms`
  return (
    <Stack>
      <Title order={4}>Requisições por segundo</Title>
      <AreaChart
        h={240}
        data={rows}
        dataKey="label"
        type="stacked"
        withLegend
        valueFormatter={formatRate}
        series={[
          { name: 's2xx', label: '2xx', color: 'teal.6' },
          { name: 's3xx', label: '3xx', color: 'blue.6' },
          { name: 's4xx', label: '4xx', color: 'yellow.6' },
          { name: 's5xx', label: '5xx', color: 'red.6' },
          { name: 'no_response', label: 'Sem resposta', color: 'gray.6' },
        ]}
      />
      <Title order={4}>Latência</Title>
      <LineChart
        h={240}
        data={rows}
        dataKey="label"
        withLegend
        valueFormatter={ms}
        series={[
          { name: 'p50', label: 'Mediana', color: 'teal.6' },
          { name: 'p95', label: 'p95', color: 'yellow.6' },
          { name: 'p99', label: 'p99', color: 'red.6' },
        ]}
      />
      <Title order={4}>Tempo do destino (p95)</Title>
      <LineChart
        h={240}
        data={rows}
        dataKey="label"
        valueFormatter={ms}
        series={[{ name: 'upstream_p95', label: 'p95 do destino', color: 'blue.6' }]}
      />
    </Stack>
  )
}

/**
 * Tabela dos hosts do intervalo, na ordem da resposta.
 *
 * Não altera estado.
 *
 * @param props.traffic Resposta de `GET traffic`.
 */
function HostsTable({ traffic }: { traffic: Traffic }) {
  return (
    <Table.ScrollContainer minWidth={360}>
      <Table striped withTableBorder>
        <Table.Thead>
          <Table.Tr>
            <Table.Th>Host</Table.Th>
            <Table.Th>Requisições</Table.Th>
            <Table.Th>5xx</Table.Th>
            <Table.Th>p95</Table.Th>
          </Table.Tr>
        </Table.Thead>
        <Table.Tbody>
          {traffic.hosts.map((item) => (
            <Table.Tr key={item.host}>
              <Table.Td style={{ wordBreak: 'break-all' }}>{item.host}</Table.Td>
              <Table.Td>{item.requests.toLocaleString('pt-BR')}</Table.Td>
              <Table.Td>{item.s5xx.toLocaleString('pt-BR')}</Table.Td>
              <Table.Td>{formatPercentile(item.p95_ms, item.requests)}</Table.Td>
            </Table.Tr>
          ))}
        </Table.Tbody>
      </Table>
    </Table.ScrollContainer>
  )
}

/**
 * Tela `/performance`: tráfego atendido pelas instâncias no intervalo escolhido, filtrável
 * por host e por instância. Mostra os totais, os gráficos de requisições por segundo e
 * de latência e a tabela dos hosts; atualiza a cada 10 segundos.
 *
 * Não altera nada no servidor.
 */
export function Performance() {
  const [params, setParams] = useState<TrafficParams>({ range: '1h' })
  const traffic = useTraffic(params)
  const edgeList = edges.useList(ALL).data?.items ?? []
  const range = RANGES.find((item) => item.value === params.range) ?? RANGES[0]
  const hostNames = traffic.data?.hosts.map((item) => item.host) ?? []
  if (params.host && !hostNames.includes(params.host)) hostNames.unshift(params.host)

  let content
  if (traffic.isPending) content = <Loader />
  else if (traffic.isError) content = <Alert color="red">{traffic.error.message}</Alert>
  else if (traffic.data.totals.requests === 0)
    content = <Text c="dimmed">Sem tráfego no intervalo</Text>
  else
    content = (
      <>
        <Totals traffic={traffic.data} rangeSecs={range.secs} />
        <Charts traffic={traffic.data} range={params.range} />
        <Title order={4}>Hosts</Title>
        <HostsTable traffic={traffic.data} />
      </>
    )

  return (
    <Stack>
      <Title order={3}>Desempenho</Title>
      <Group align="flex-end" wrap="wrap">
        <NativeSelect
          label="Intervalo"
          data={RANGES.map(({ value, label }) => ({ value, label }))}
          value={params.range}
          onChange={(event) =>
            setParams({ ...params, range: event.currentTarget.value as TrafficRange })
          }
        />
        <NativeSelect
          label="Host"
          maw="100%"
          data={[{ value: '', label: 'Todos' }, ...hostNames.map((name) => ({ value: name, label: name }))]}
          value={params.host ?? ''}
          onChange={(event) => setParams({ ...params, host: event.currentTarget.value || undefined })}
        />
        <NativeSelect
          label="Instância"
          maw="100%"
          data={[
            { value: '', label: 'Todas' },
            ...edgeList.map((edge) => ({ value: edge.id, label: edge.name })),
          ]}
          value={params.edge_id ?? ''}
          onChange={(event) =>
            setParams({ ...params, edge_id: event.currentTarget.value || undefined })
          }
        />
      </Group>
      {content}
    </Stack>
  )
}

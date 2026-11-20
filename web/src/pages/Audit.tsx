import { Button, Code, Group, Modal, NativeSelect, Stack, Text, TextInput, Title } from '@mantine/core'
import { useState } from 'react'
import { audit } from '../api/hooks'
import type { AuditEntry } from '../api/types'
import { ResourceTable } from '../components/ResourceTable'
import { formatDate, NONE } from '../format'

/** Valores de `entity_type` oferecidos no filtro, com o nome de exibição. */
const ENTITY_TYPES = [
  { value: '', label: 'Todas as entidades' },
  { value: 'user', label: 'Usuário' },
  { value: 'edge', label: 'Instância' },
  { value: 'pool', label: 'Pool' },
  { value: 'access_list', label: 'Lista de acesso' },
  { value: 'certificate', label: 'Certificado' },
  { value: 'dns_credential', label: 'Credencial DNS' },
  { value: 'http_host', label: 'Host' },
  { value: 'stream', label: 'Stream' },
  { value: 'settings', label: 'Configurações' },
]

/**
 * Tela `/audit`: registros de auditoria do mais novo para o mais antigo, com filtro por
 * tipo e identificador de entidade e detalhe do antes e depois de cada registro.
 *
 * Não altera nada no servidor.
 */
export function Audit() {
  const [entityType, setEntityType] = useState('')
  const [entityId, setEntityId] = useState('')
  const [detail, setDetail] = useState<AuditEntry | null>(null)

  return (
    <Stack>
      <Title order={3}>Auditoria</Title>
      <Group>
        <NativeSelect
          label="Entidade"
          data={ENTITY_TYPES}
          value={entityType}
          onChange={(event) => setEntityType(event.currentTarget.value)}
        />
        <TextInput
          label="Identificador da entidade"
          value={entityId}
          onChange={(event) => setEntityId(event.currentTarget.value)}
        />
      </Group>
      <ResourceTable
        useList={audit.useList}
        params={{ entity_type: entityType, entity_id: entityId.trim() }}
        rowKey={(entry) => String(entry.id)}
        columns={[
          { header: '#', render: (entry) => entry.id },
          { header: 'Quando', render: (entry) => formatDate(entry.at) },
          { header: 'Quem', render: (entry) => entry.actor },
          { header: 'Ação', render: (entry) => entry.action },
          { header: 'Entidade', render: (entry) => `${entry.entity_type} ${entry.entity_id}` },
          { header: 'Versão', render: (entry) => entry.config_version ?? NONE },
        ]}
        actions={(entry) => (
          <Button size="compact-xs" variant="default" onClick={() => setDetail(entry)}>
            Detalhes
          </Button>
        )}
      />
      <Modal
        opened={detail !== null}
        onClose={() => setDetail(null)}
        title={`Registro ${detail?.id ?? ''}`}
        size="lg"
      >
        <Stack>
          <Text fw={600}>Antes</Text>
          <Code block>{JSON.stringify(detail?.before ?? null, null, 2)}</Code>
          <Text fw={600}>Depois</Text>
          <Code block>{JSON.stringify(detail?.after ?? null, null, 2)}</Code>
        </Stack>
      </Modal>
    </Stack>
  )
}

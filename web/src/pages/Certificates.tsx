import { Badge, Button, FileInput, NativeSelect, Text, Textarea, TextInput } from '@mantine/core'
import { notifications } from '@mantine/notifications'
import { ALL, certificates, dnsCredentials } from '../api/hooks'
import type { Certificate, CertificateCreate } from '../api/types'
import { CrudPage } from '../components/CrudPage'
import { DomainInput } from '../components/DomainInput'
import { formatDate, NONE, selectOptions } from '../format'

/** Valores do formulário de criação de certificado, com os campos das duas origens. */
type Values = {
  name: string
  source: Certificate['source']
  /** Cadeia em PEM; só em `custom`. */
  cert_chain_pem: string
  /** Chave privada em PEM; só em `custom`. */
  private_key_pem: string
  /** Domínios a emitir; só em `acme`. */
  domains: string[]
  /** Desafio ACME; só em `acme`. */
  challenge: 'http-01' | 'dns-01'
  /** Credencial DNS do desafio `dns-01`; `''` quando não escolhida. */
  dns_credential_id: string
}

/**
 * Converte os valores do formulário no corpo da API.
 *
 * Não modifica o argumento.
 *
 * @param values Valores validados.
 * @returns O corpo no formato da origem escolhida.
 */
function toBody(values: Values): CertificateCreate {
  const name = values.name.trim()
  if (values.source === 'custom') {
    return {
      name,
      source: 'custom',
      cert_chain_pem: values.cert_chain_pem,
      private_key_pem: values.private_key_pem,
    }
  }
  return {
    name,
    source: 'acme',
    domains: values.domains,
    challenge: values.challenge,
    ...(values.challenge === 'dns-01' ? { dns_credential_id: values.dns_credential_id } : {}),
  }
}

/**
 * Validação local do formulário de certificado.
 *
 * Não modifica o argumento.
 *
 * @param values Valores do formulário.
 * @returns Mensagem por campo inválido.
 */
function validate(values: Values) {
  const custom = values.source === 'custom'
  const dns = values.challenge === 'dns-01'
  return {
    name: values.name.trim() ? null : 'Informe o nome',
    cert_chain_pem: custom && !values.cert_chain_pem.trim() ? 'Informe a cadeia em PEM' : null,
    private_key_pem: custom && !values.private_key_pem.trim() ? 'Informe a chave em PEM' : null,
    domains: !custom && values.domains.length === 0 ? 'Informe ao menos um domínio' : null,
    challenge:
      !custom && !dns && values.domains.some((domain) => domain.startsWith('*.'))
        ? 'Domínio curinga exige o desafio DNS-01'
        : null,
    dns_credential_id:
      !custom && dns && !values.dns_credential_id ? 'Escolha uma credencial DNS' : null,
  }
}

/**
 * Tela `/certificates`: lista de certificados com domínios, origem, estado, validade e
 * último erro; criação por upload de PEM ou por Let's Encrypt; renovação imediata;
 * exclusão.
 *
 * As escritas gravam em `certificates`; o seletor lê até 200 credenciais DNS.
 */
export function Certificates() {
  const credentialItems = dnsCredentials.useList(ALL).data?.items ?? []
  const mutation = certificates.useMutation()

  /**
   * Pede a renovação imediata de um certificado. Grava no servidor e mostra uma
   * notificação com o resultado; não lança.
   *
   * @param certificate Certificado ACME a renovar.
   */
  async function renew(certificate: Certificate) {
    try {
      await mutation.mutateAsync({ op: 'action', id: certificate.id, name: 'renew', method: 'POST' })
      notifications.show({ message: `Renovação de ${certificate.name} agendada`, color: 'green' })
    } catch (cause) {
      notifications.show({ message: (cause as Error).message, color: 'red' })
    }
  }

  return (
    <CrudPage<Certificate, Values, CertificateCreate>
      title="Certificados"
      resource={certificates}
      describe={(certificate) => certificate.name}
      empty={() => ({
        name: '',
        source: 'custom',
        cert_chain_pem: '',
        private_key_pem: '',
        domains: [],
        challenge: 'http-01',
        dns_credential_id: '',
      })}
      toBody={toBody}
      validate={validate}
      columns={[
        { header: 'Nome', render: (certificate) => certificate.name },
        { header: 'Domínios', render: (certificate) => certificate.domains.join(', ') },
        {
          header: 'Origem',
          render: (certificate) =>
            certificate.source === 'acme' ? `Let's Encrypt (${certificate.challenge})` : 'Upload',
        },
        {
          header: 'Estado',
          render: (certificate) =>
            certificate.status === 'active' ? (
              <Badge color="green">ativo</Badge>
            ) : (
              <Badge color="yellow">pendente</Badge>
            ),
        },
        { header: 'Válido até', render: (certificate) => formatDate(certificate.not_after) },
        {
          header: 'Último erro',
          render: (certificate) =>
            certificate.last_error ? (
              <Text size="sm" c="red">
                {certificate.last_error}
              </Text>
            ) : (
              NONE
            ),
        },
      ]}
      rowActions={(certificate) =>
        certificate.source === 'acme' && (
          <Button size="compact-xs" variant="default" onClick={() => void renew(certificate)}>
            Renovar agora
          </Button>
        )
      }
      fields={(form) => (
        <>
          <TextInput label="Nome" {...form.getInputProps('name')} />
          <NativeSelect
            label="Origem"
            data={[
              { value: 'custom', label: 'Upload de PEM' },
              { value: 'acme', label: "Let's Encrypt" },
            ]}
            {...form.getInputProps('source')}
          />
          {form.values.source === 'custom' ? (
            <>
              <FileInput
                label="Arquivo da cadeia (PEM)"
                accept=".pem,.crt,.cer"
                onChange={(file) =>
                  void file?.text().then((text) => form.setFieldValue('cert_chain_pem', text))
                }
              />
              <Textarea
                label="Cadeia de certificados (PEM, folha primeiro)"
                autosize
                minRows={3}
                maxRows={8}
                {...form.getInputProps('cert_chain_pem')}
              />
              <FileInput
                label="Arquivo da chave (PEM)"
                accept=".pem,.key"
                onChange={(file) =>
                  void file?.text().then((text) => form.setFieldValue('private_key_pem', text))
                }
              />
              <Textarea
                label="Chave privada (PEM)"
                autosize
                minRows={3}
                maxRows={8}
                {...form.getInputProps('private_key_pem')}
              />
            </>
          ) : (
            <>
              <DomainInput label="Domínios" {...form.getInputProps('domains')} />
              <NativeSelect
                label="Desafio"
                data={[
                  { value: 'http-01', label: 'HTTP-01' },
                  { value: 'dns-01', label: 'DNS-01' },
                ]}
                {...form.getInputProps('challenge')}
              />
              {form.values.challenge === 'dns-01' && (
                <NativeSelect
                  label="Credencial DNS"
                  data={selectOptions(credentialItems, '— escolha —')}
                  {...form.getInputProps('dns_credential_id')}
                />
              )}
            </>
          )}
        </>
      )}
    />
  )
}

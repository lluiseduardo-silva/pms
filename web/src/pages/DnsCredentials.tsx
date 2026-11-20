import { NativeSelect, PasswordInput, TextInput } from '@mantine/core'
import { dnsCredentials } from '../api/hooks'
import type { DnsCredential, DnsCredentialInput } from '../api/types'
import { CrudPage } from '../components/CrudPage'
import { formatDate } from '../format'

/** Valores do formulário de credencial DNS. */
type Values = {
  name: string
  provider: DnsCredential['provider']
  /** Campos dos dois provedores; só os do provedor escolhido são enviados. */
  secret: { api_token: string; access_key_id: string; secret_access_key: string }
  /** Versão da linha em edição; ausente em criação. */
  row_version?: number
}

/** Nome de exibição de cada provedor. */
const PROVIDERS: Record<DnsCredential['provider'], string> = {
  cloudflare: 'Cloudflare',
  route53: 'Route 53',
}

/**
 * Converte os valores do formulário no corpo da API.
 *
 * Não modifica o argumento.
 *
 * @param values Valores validados.
 * @returns O corpo, com o segredo no formato do provedor escolhido.
 */
function toBody(values: Values): DnsCredentialInput {
  const base = { name: values.name.trim(), row_version: values.row_version }
  const { api_token, access_key_id, secret_access_key } = values.secret
  return values.provider === 'cloudflare'
    ? { ...base, provider: 'cloudflare', secret: { api_token } }
    : { ...base, provider: 'route53', secret: { access_key_id, secret_access_key } }
}

/**
 * Tela `/dns-credentials`: lista e formulário de credenciais de provedor DNS. O campo
 * do token da Cloudflare descreve as permissões que o DNS e os túneis exigem.
 *
 * As escritas gravam em `dns-credentials`. O segredo nunca é lido do servidor: toda
 * edição exige digitá-lo de novo.
 */
export function DnsCredentials() {
  return (
    <CrudPage<DnsCredential, Values, DnsCredentialInput>
      title="Credenciais DNS"
      resource={dnsCredentials}
      describe={(credential) => credential.name}
      empty={() => ({
        name: '',
        provider: 'cloudflare',
        secret: { api_token: '', access_key_id: '', secret_access_key: '' },
      })}
      toValues={(credential) => ({
        name: credential.name,
        provider: credential.provider,
        secret: { api_token: '', access_key_id: '', secret_access_key: '' },
        row_version: credential.row_version,
      })}
      toBody={toBody}
      validate={(values) => {
        const required = (value: string) => (value ? null : 'Campo obrigatório')
        const cloudflare = values.provider === 'cloudflare'
        return {
          name: required(values.name.trim()),
          'secret.api_token': cloudflare ? required(values.secret.api_token) : null,
          'secret.access_key_id': cloudflare ? null : required(values.secret.access_key_id),
          'secret.secret_access_key': cloudflare ? null : required(values.secret.secret_access_key),
        }
      }}
      columns={[
        { header: 'Nome', render: (credential) => credential.name },
        { header: 'Provedor', render: (credential) => PROVIDERS[credential.provider] },
        { header: 'Criada em', render: (credential) => formatDate(credential.created_at) },
      ]}
      fields={(form) => (
        <>
          <TextInput label="Nome" {...form.getInputProps('name')} />
          <NativeSelect
            label="Provedor"
            data={Object.entries(PROVIDERS).map(([value, label]) => ({ value, label }))}
            {...form.getInputProps('provider')}
          />
          {form.values.provider === 'cloudflare' ? (
            <PasswordInput
              label="Token da API"
              description="Permissões: Zona → DNS → Editar. Para túneis, também Conta → Cloudflare Tunnel → Editar."
              {...form.getInputProps('secret.api_token')}
            />
          ) : (
            <>
              <TextInput label="Access key ID" {...form.getInputProps('secret.access_key_id')} />
              <PasswordInput
                label="Secret access key"
                {...form.getInputProps('secret.secret_access_key')}
              />
            </>
          )}
        </>
      )}
    />
  )
}

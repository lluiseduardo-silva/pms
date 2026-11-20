import { ActionIcon, Button, Fieldset, Group, NativeSelect, PasswordInput, TextInput } from '@mantine/core'
import { accessLists } from '../api/hooks'
import type { AccessList, AccessListInput } from '../api/types'
import { CrudPage } from '../components/CrudPage'

/** Valores do formulário de lista de acesso. */
type Values = {
  name: string
  satisfy: AccessList['satisfy']
  ip_rules: AccessList['ip_rules']
  /** Usuários; `password` vazio mantém a senha de um usuário que já existe. */
  basic_users: { username: string; password: string }[]
  /** Versão da linha em edição; ausente em criação. */
  row_version?: number
}

/**
 * Validação local do formulário de lista de acesso.
 *
 * Não modifica os argumentos.
 *
 * @param values Valores do formulário.
 * @param list Lista em edição; `null` em criação.
 * @returns Mensagem por campo inválido. Senha em branco só é aceita para usuário que
 *   já existe em `list`.
 */
function validate(values: Values, list: AccessList | null) {
  const errors: Record<string, string | null> = {
    name: values.name.trim() ? null : 'Informe o nome',
  }
  values.ip_rules.forEach((rule, index) => {
    errors[`ip_rules.${index}.cidr`] = rule.cidr.trim() ? null : 'Informe a rede em CIDR'
  })
  const existing = new Set(list?.basic_users.map((user) => user.username))
  values.basic_users.forEach((user, index) => {
    errors[`basic_users.${index}.username`] = user.username.trim() ? null : 'Informe o usuário'
    errors[`basic_users.${index}.password`] =
      user.password || existing.has(user.username) ? null : 'Informe a senha'
  })
  return errors
}

/**
 * Tela `/access-lists`: lista e formulário de listas de acesso, com regras de IP
 * ordenadas e usuários de autenticação básica.
 *
 * As escritas gravam em `access-lists`; senhas só são enviadas, nunca lidas.
 */
export function AccessLists() {
  return (
    <CrudPage<AccessList, Values, AccessListInput>
      title="Listas de acesso"
      resource={accessLists}
      describe={(list) => list.name}
      empty={() => ({ name: '', satisfy: 'all', ip_rules: [], basic_users: [] })}
      toValues={(list) => ({
        name: list.name,
        satisfy: list.satisfy,
        ip_rules: list.ip_rules,
        basic_users: list.basic_users.map((user) => ({ username: user.username, password: '' })),
        row_version: list.row_version,
      })}
      toBody={(values) => ({
        name: values.name.trim(),
        satisfy: values.satisfy,
        ip_rules: values.ip_rules.map((rule) => ({ action: rule.action, cidr: rule.cidr.trim() })),
        basic_users: values.basic_users.map((user) => ({
          username: user.username.trim(),
          ...(user.password ? { password: user.password } : {}),
        })),
        row_version: values.row_version,
      })}
      validate={validate}
      columns={[
        { header: 'Nome', render: (list) => list.name },
        { header: 'Combinação', render: (list) => (list.satisfy === 'all' ? 'todas' : 'qualquer uma') },
        { header: 'Regras de IP', render: (list) => list.ip_rules.length },
        { header: 'Usuários', render: (list) => list.basic_users.length },
      ]}
      fields={(form) => (
        <>
          <TextInput label="Nome" {...form.getInputProps('name')} />
          <NativeSelect
            label="Combinação das verificações"
            data={[
              { value: 'all', label: 'Todas precisam passar' },
              { value: 'any', label: 'Basta uma passar' },
            ]}
            {...form.getInputProps('satisfy')}
          />
          <Fieldset legend="Regras de IP (vale a primeira que casar)">
            {form.values.ip_rules.map((_, index) => (
              <Group key={index} align="flex-end" mb="xs">
                <NativeSelect
                  label="Efeito"
                  data={[
                    { value: 'allow', label: 'Permitir' },
                    { value: 'deny', label: 'Negar' },
                  ]}
                  {...form.getInputProps(`ip_rules.${index}.action`)}
                />
                <TextInput
                  label="Rede (CIDR)"
                  placeholder="10.0.0.0/8"
                  style={{ flex: 1 }}
                  {...form.getInputProps(`ip_rules.${index}.cidr`)}
                />
                <ActionIcon
                  variant="default"
                  aria-label={`Subir regra ${index + 1}`}
                  disabled={index === 0}
                  onClick={() => form.reorderListItem('ip_rules', { from: index, to: index - 1 })}
                >
                  ↑
                </ActionIcon>
                <ActionIcon
                  variant="default"
                  aria-label={`Descer regra ${index + 1}`}
                  disabled={index === form.values.ip_rules.length - 1}
                  onClick={() => form.reorderListItem('ip_rules', { from: index, to: index + 1 })}
                >
                  ↓
                </ActionIcon>
                <ActionIcon
                  color="red"
                  variant="light"
                  aria-label={`Remover regra ${index + 1}`}
                  onClick={() => form.removeListItem('ip_rules', index)}
                >
                  ×
                </ActionIcon>
              </Group>
            ))}
            <Button
              size="xs"
              variant="default"
              onClick={() => form.insertListItem('ip_rules', { action: 'allow', cidr: '' })}
            >
              Adicionar regra
            </Button>
          </Fieldset>
          <Fieldset legend="Usuários (autenticação básica)">
            {form.values.basic_users.map((_, index) => (
              <Group key={index} align="flex-end" mb="xs">
                <TextInput
                  label="Usuário"
                  style={{ flex: 1 }}
                  {...form.getInputProps(`basic_users.${index}.username`)}
                />
                <PasswordInput
                  label="Senha"
                  placeholder="em branco mantém a atual"
                  style={{ flex: 1 }}
                  {...form.getInputProps(`basic_users.${index}.password`)}
                />
                <ActionIcon
                  color="red"
                  variant="light"
                  aria-label={`Remover usuário ${index + 1}`}
                  onClick={() => form.removeListItem('basic_users', index)}
                >
                  ×
                </ActionIcon>
              </Group>
            ))}
            <Button
              size="xs"
              variant="default"
              onClick={() => form.insertListItem('basic_users', { username: '', password: '' })}
            >
              Adicionar usuário
            </Button>
          </Fieldset>
        </>
      )}
    />
  )
}

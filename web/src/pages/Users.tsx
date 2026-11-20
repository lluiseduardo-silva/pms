import { Badge, NativeSelect, PasswordInput, Switch, TextInput } from '@mantine/core'
import { users } from '../api/hooks'
import type { User, UserInput } from '../api/types'
import { CrudPage } from '../components/CrudPage'
import { formatDate } from '../format'

/** Tamanho mínimo da senha aceito pela API. */
const MIN_PASSWORD = 12

/** Valores do formulário de usuário. */
type Values = {
  email: string
  /** Nova senha; vazia em edição mantém a atual. */
  password: string
  role: User['role']
  disabled: boolean
}

/**
 * Tela `/users`: lista e formulário de usuários e perfis.
 *
 * As escritas gravam em `users`; a edição envia só perfil, bloqueio e, se preenchida,
 * a nova senha.
 */
export function Users() {
  return (
    <CrudPage<User, Values, UserInput>
      title="Usuários"
      resource={users}
      describe={(user) => user.email}
      empty={() => ({ email: '', password: '', role: 'viewer', disabled: false })}
      toValues={(user) => ({ email: user.email, password: '', role: user.role, disabled: user.disabled })}
      toBody={(values, user) =>
        user
          ? {
              role: values.role,
              disabled: values.disabled,
              ...(values.password ? { password: values.password } : {}),
            }
          : { email: values.email.trim().toLowerCase(), password: values.password, role: values.role }
      }
      validate={(values, user) => ({
        email: values.email.includes('@') ? null : 'Informe um e-mail',
        password:
          values.password.length >= MIN_PASSWORD || (user && !values.password)
            ? null
            : `A senha precisa de ${MIN_PASSWORD} ou mais caracteres`,
      })}
      columns={[
        { header: 'E-mail', render: (user) => user.email },
        { header: 'Perfil', render: (user) => (user.role === 'admin' ? 'administrador' : 'leitura') },
        {
          header: 'Estado',
          render: (user) =>
            user.disabled ? <Badge color="gray">desabilitado</Badge> : <Badge color="green">ativo</Badge>,
        },
        { header: 'Criado em', render: (user) => formatDate(user.created_at) },
      ]}
      fields={(form, user) => (
        <>
          <TextInput label="E-mail" type="email" disabled={user !== null} {...form.getInputProps('email')} />
          <PasswordInput
            label="Senha"
            description={user ? 'Deixe em branco para manter a senha atual' : undefined}
            {...form.getInputProps('password')}
          />
          <NativeSelect
            label="Perfil"
            data={[
              { value: 'viewer', label: 'Leitura' },
              { value: 'admin', label: 'Administrador' },
            ]}
            {...form.getInputProps('role')}
          />
          {user && <Switch label="Desabilitado" {...form.getInputProps('disabled', { type: 'checkbox' })} />}
        </>
      )}
    />
  )
}

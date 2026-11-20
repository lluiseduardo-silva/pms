import { TagsInput } from '@mantine/core'
import type { ReactNode } from 'react'

/** Propriedades de {@link DomainInput}; compatíveis com `form.getInputProps`. */
type Props = {
  /** Rótulo do campo. */
  label: string
  /** Domínios atuais. */
  value?: string[]
  /**
   * Recebe a nova lista a cada mudança.
   *
   * @param value Domínios em minúsculas, sem ponto final e sem repetição.
   */
  onChange?: (value: string[]) => void
  /** Mensagem de erro do campo. */
  error?: ReactNode
}

/**
 * Entrada de uma lista de domínios: cada domínio vira uma etiqueta ao teclar Enter,
 * vírgula ou espaço, ou ao sair do campo.
 *
 * Não guarda estado próprio da lista; entrega a `onChange` os domínios aparados, em
 * minúsculas, sem ponto final e sem repetição.
 *
 * @param props Ver {@link Props}.
 */
export function DomainInput({ label, value, onChange, error }: Props) {
  return (
    <TagsInput
      label={label}
      description="Tecle Enter após cada domínio; aceita curinga no primeiro rótulo (*.exemplo.com)"
      placeholder="exemplo.com"
      splitChars={[',', ' ']}
      value={value}
      error={error}
      onChange={(tags) => {
        const domains = tags.map((tag) => tag.trim().toLowerCase().replace(/\.$/, ''))
        onChange?.([...new Set(domains.filter(Boolean))])
      }}
    />
  )
}

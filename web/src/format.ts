/** Texto mostrado no lugar de um valor ausente. */
export const NONE = '—'

/**
 * Formata um instante para exibição em português do Brasil.
 *
 * Não modifica o argumento.
 *
 * @param iso Instante em ISO 8601; `null` quando ausente.
 * @returns Data e hora no fuso do navegador; {@link NONE} para `null`.
 */
export function formatDate(iso: string | null): string {
  return iso ? new Date(iso).toLocaleString('pt-BR') : NONE
}

/**
 * Monta as opções de um seletor de registro opcional.
 *
 * Não modifica o argumento.
 *
 * @param items Registros selecionáveis.
 * @param none Rótulo da opção vazia.
 * @returns A opção vazia (valor `''`) seguida de uma opção por registro, com o `id`
 *   como valor e o `name` como rótulo.
 */
export function selectOptions(
  items: { id: string; name: string }[],
  none = '— nenhum —',
): { value: string; label: string }[] {
  return [{ value: '', label: none }, ...items.map((item) => ({ value: item.id, label: item.name }))]
}

/**
 * Indexa os nomes de uma lista de registros pelo identificador.
 *
 * Não modifica o argumento.
 *
 * @param items Registros a indexar.
 * @returns Mapa de `id` para `name`.
 */
export function nameById(items: { id: string; name: string }[]): Map<string, string> {
  return new Map(items.map((item) => [item.id, item.name]))
}

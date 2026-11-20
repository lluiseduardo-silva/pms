#!/usr/bin/env bash
# Instala o PMS sem Docker a partir de uma release publicada: baixa o pacote
# pms-<versão>-linux-x86_64.tar.gz e o SHA256SUMS da release, confere a soma, extrai numa
# pasta temporária e executa o deploy/native/install.sh do pacote com os argumentos
# recebidos.
#
# Uso:
#   curl -fsSL https://raw.githubusercontent.com/lluiseduardo-silva/pms/main/install.sh | sudo bash
#   curl -fsSL https://raw.githubusercontent.com/lluiseduardo-silva/pms/main/install.sh | sudo bash -s -- --edge
#
# Argumentos: os de deploy/native/install.sh (--manager, --edge, --uninstall, --help).
#
# Variáveis de ambiente:
#   PMS_VERSION  versão a instalar, por exemplo 1.0.0; ausente, a release mais recente.
#
# Altera o sistema só pelo instalador do pacote. A pasta temporária é removida na saída,
# com sucesso ou com erro. A soma conferida vem da mesma release que o pacote: detecta
# download corrompido ou incompleto, não uma release adulterada na origem.

set -euo pipefail

readonly REPO="lluiseduardo-silva/pms"
readonly RELEASES="https://github.com/${REPO}/releases"
# Limites de cada download: conexão, duração total e novas tentativas.
readonly CURL=(curl --fail --silent --show-error --location
  --proto '=https' --tlsv1.2 --connect-timeout 15 --max-time 600 --retry 3)

# Imprime uma mensagem de erro e encerra com status 1. Não altera o sistema.
erro() {
  printf 'erro: %s\n' "$*" >&2
  exit 1
}

# Imprime em stdout a versão a instalar: PMS_VERSION quando definida, senão a da release
# mais recente, lida do redirecionamento de /releases/latest. Não altera o sistema; encerra
# com erro se a consulta falhar ou o valor não tiver a forma N.N.N com sufixo opcional.
resolver_versao() {
  local versao="${PMS_VERSION:-}"
  if [[ -z "$versao" ]]; then
    local destino
    destino="$("${CURL[@]}" --head --output /dev/null --write-out '%{url_effective}' "${RELEASES}/latest")" ||
      erro "não foi possível consultar a release mais recente em ${RELEASES}/latest"
    versao="${destino##*/}"
  fi
  [[ "$versao" =~ ^[0-9]+\.[0-9]+\.[0-9]+([-+][0-9A-Za-z.-]+)?$ ]] ||
    erro "versão inválida: '${versao}' (defina PMS_VERSION, por exemplo PMS_VERSION=1.0.0)"
  printf '%s\n' "$versao"
}

# Baixa, confere, extrai e executa o instalador do pacote com os argumentos recebidos.
#
# Cria uma pasta temporária, removida na saída. O que muda no sistema é o que o
# deploy/native/install.sh do pacote fizer; se ele falhar no meio, vale o que ele descreve.
# Encerra com erro, antes de qualquer download, sem root, fora de Linux x86_64 ou sem
# curl, tar ou sha256sum; e, antes de executar o instalador, se um download falhar ou a
# soma não conferir. O status de saída é o do instalador do pacote.
main() {
  [[ "$(id -u)" -eq 0 ]] || erro "execute como root (por exemplo: curl ... | sudo bash)"
  [[ "$(uname -s)" == Linux ]] || erro "só Linux é suportado (sistema encontrado: $(uname -s))"
  [[ "$(uname -m)" == x86_64 ]] || erro "só x86_64 é suportado (arquitetura encontrada: $(uname -m))"
  local ferramenta
  for ferramenta in curl tar sha256sum; do
    command -v "$ferramenta" >/dev/null 2>&1 || erro "$ferramenta não encontrado no PATH"
  done

  local versao pacote base tmp
  versao="$(resolver_versao)"
  pacote="pms-${versao}-linux-x86_64.tar.gz"
  base="${RELEASES}/download/${versao}"
  tmp="$(mktemp -d)"
  # shellcheck disable=SC2064
  trap "rm -rf '$tmp'" EXIT

  printf 'Baixando o PMS %s de %s\n' "$versao" "$base"
  "${CURL[@]}" --output "$tmp/$pacote" "$base/$pacote" ||
    erro "falha ao baixar $base/$pacote"
  "${CURL[@]}" --output "$tmp/SHA256SUMS" "$base/SHA256SUMS" ||
    erro "falha ao baixar $base/SHA256SUMS"
  (cd "$tmp" && sha256sum --check --strict --ignore-missing SHA256SUMS >/dev/null) ||
    erro "a soma SHA-256 de $pacote não confere com o SHA256SUMS da release"
  grep -q "  ${pacote}\$" "$tmp/SHA256SUMS" ||
    erro "o SHA256SUMS da release não lista $pacote"

  tar -xzf "$tmp/$pacote" -C "$tmp"
  local instalador="$tmp/pms-${versao}/deploy/native/install.sh"
  [[ -f "$instalador" ]] || erro "o pacote não traz deploy/native/install.sh"
  bash "$instalador" "$@"
}

# A chamada fica na última linha: um download interrompido deste script não executa nada.
main "$@"

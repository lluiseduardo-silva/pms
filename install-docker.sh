#!/usr/bin/env bash
# Instala ou atualiza o PMS com Docker numa máquina só: baixa o deploy/compose.yaml da
# versão escolhida, cria o .env com segredos gerados e sobe o banco, o servidor de gestão
# e uma instância com as imagens do ghcr.io.
#
# Uso:
#   curl -fsSL https://raw.githubusercontent.com/lluiseduardo-silva/pms/main/install-docker.sh | sudo bash
#
# Variáveis de ambiente:
#   PMS_VERSION      versão a instalar, por exemplo 1.0.0; ausente, a release mais recente.
#   PMS_DIR          pasta da instalação; padrão /opt/pms.
#   PMS_ADMIN_BIND   endereço IPv4 interno em que a interface escuta (porta 8080, sem TLS);
#                    ausente, o endereço de saída da rota padrão. Só vale na criação do .env.
#   PMS_ADMIN_EMAIL  e-mail do primeiro administrador; padrão admin@pms.local. Só vale na
#                    criação do .env.
#
# Com um .env já presente em PMS_DIR, nenhum segredo é gerado nem alterado: só PMS_TAG
# passa a ser a versão escolhida. Um compose.yaml diferente do baixado é guardado como
# compose.yaml.anterior antes de ser substituído. Nenhum segredo é escrito no terminal.

set -euo pipefail

readonly REPO="lluiseduardo-silva/pms"
readonly RELEASES="https://github.com/${REPO}/releases"
readonly RAW="https://raw.githubusercontent.com/${REPO}"
# Limites de cada download: conexão, duração total e novas tentativas.
readonly CURL=(curl --fail --silent --show-error --location
  --proto '=https' --tlsv1.2 --connect-timeout 15 --max-time 120 --retry 3)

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

# Imprime em stdout o endereço IPv4 em que a interface vai escutar: PMS_ADMIN_BIND quando
# definida, senão o endereço de origem da rota padrão. Não altera o sistema; encerra com
# erro se não houver endereço, se ele não for IPv4 ou se for 0.0.0.0.
resolver_endereco() {
  local endereco="${PMS_ADMIN_BIND:-}"
  if [[ -z "$endereco" ]] && command -v ip >/dev/null 2>&1; then
    endereco="$(ip -4 route get 1.1.1.1 2>/dev/null |
      awk '{for (i = 1; i < NF; i++) if ($i == "src") {print $(i + 1); exit}}')" || true
  fi
  [[ -n "$endereco" ]] ||
    erro "não achei o endereço IPv4 da máquina; defina PMS_ADMIN_BIND com o endereço interno"
  [[ "$endereco" =~ ^[0-9]{1,3}(\.[0-9]{1,3}){3}$ ]] ||
    erro "PMS_ADMIN_BIND inválido: '${endereco}' (esperado um endereço IPv4)"
  [[ "$endereco" != 0.0.0.0 ]] ||
    erro "PMS_ADMIN_BIND não pode ser 0.0.0.0: a interface não tem TLS"
  printf '%s\n' "$endereco"
}

# Cria o arquivo .env em $1 com modo 600, para a versão $2, o endereço $3 e o e-mail $4,
# gerando a senha do banco, a chave mestra, a senha do administrador e o token da
# instância. Grava só esse arquivo; encerra com erro se ele já existir.
criar_env() {
  local arquivo="$1" versao="$2" endereco="$3" email="$4"
  [[ ! -e "$arquivo" ]] || erro "$arquivo já existe"
  (
    umask 077
    cat >"$arquivo" <<EOF
PMS_TAG=${versao}
PMS_ADMIN_BIND=${endereco}
POSTGRES_PASSWORD=$(openssl rand -hex 24)
PMS_MASTER_KEY=$(openssl rand -base64 32)
PMS_BOOTSTRAP_ADMIN_EMAIL=${email}
PMS_BOOTSTRAP_ADMIN_PASSWORD=$(openssl rand -hex 16)
PMS_EDGE_TOKEN=$(openssl rand -hex 32)
PMS_ACME_DIRECTORY_URL=
EOF
  )
  chmod 600 "$arquivo"
}

# Lê de $1 o valor da variável $2 e o imprime em stdout; vazio quando a linha não existe.
# Não altera o sistema.
valor_do_env() {
  sed -n "s/^$2=//p" "$1" | head -n 1
}

# Baixa o compose da versão, cria ou atualiza o .env e sobe os serviços.
#
# Grava em PMS_DIR o compose.yaml (o anterior, se diferente, vira compose.yaml.anterior) e
# o .env (criado com segredos novos, ou só com PMS_TAG trocada quando já existe); baixa as
# imagens e cria ou recria os contêineres e volumes do projeto pms. Encerra com erro,
# antes de gravar qualquer coisa, sem root ou sem docker, o plugin compose, curl ou
# openssl. Se a subida falhar, os arquivos já gravados permanecem.
main() {
  [[ "$(id -u)" -eq 0 ]] || erro "execute como root (por exemplo: curl ... | sudo bash)"
  local ferramenta
  for ferramenta in curl openssl docker; do
    command -v "$ferramenta" >/dev/null 2>&1 || erro "$ferramenta não encontrado no PATH"
  done
  docker compose version >/dev/null 2>&1 ||
    erro "o plugin Compose do Docker não está instalado (docker compose version falhou)"

  local versao dir compose env
  versao="$(resolver_versao)"
  dir="${PMS_DIR:-/opt/pms}"
  compose="$dir/compose.yaml"
  env="$dir/.env"
  install -d -m 0700 "$dir"

  printf 'Baixando o compose do PMS %s\n' "$versao"
  "${CURL[@]}" --output "$compose.novo" "${RAW}/${versao}/deploy/compose.yaml" ||
    erro "falha ao baixar ${RAW}/${versao}/deploy/compose.yaml"
  if [[ -f "$compose" ]] && ! cmp -s "$compose" "$compose.novo"; then
    mv "$compose" "$compose.anterior"
    printf 'O compose.yaml que existia foi guardado em %s.anterior\n' "$compose"
  fi
  mv "$compose.novo" "$compose"

  if [[ -f "$env" ]]; then
    if grep -q '^PMS_TAG=' "$env"; then
      sed -i "s/^PMS_TAG=.*/PMS_TAG=${versao}/" "$env"
    else
      printf 'PMS_TAG=%s\n' "$versao" >>"$env"
    fi
    chmod 600 "$env"
    printf 'Mantido %s; só PMS_TAG mudou para %s.\n' "$env" "$versao"
  else
    criar_env "$env" "$versao" "$(resolver_endereco)" "${PMS_ADMIN_EMAIL:-admin@pms.local}"
    printf 'Criado %s com segredos novos (modo 600).\n' "$env"
  fi

  (cd "$dir" && docker compose pull --quiet && docker compose up -d --wait --wait-timeout 300) ||
    erro "a subida falhou; veja: cd $dir && docker compose ps && docker compose logs"

  cat <<EOF

PMS ${versao} no ar.
  Interface:      http://$(valor_do_env "$env" PMS_ADMIN_BIND):8080
  Administrador:  $(valor_do_env "$env" PMS_BOOTSTRAP_ADMIN_EMAIL)
  Senha:          a da primeira subida; veja com: grep '^PMS_BOOTSTRAP_ADMIN_PASSWORD=' $env
  Arquivos:       $dir (guarde uma cópia de PMS_MASTER_KEY fora desta máquina)
EOF
}

# A chamada fica na última linha: um download interrompido deste script não executa nada.
main "$@"

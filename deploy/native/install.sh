#!/usr/bin/env bash
# Instala ou remove o PMS (servidor de gestão e instância Pingora) sem Docker, a partir do
# pacote da release extraído. Deve ser executado como root, de dentro do pacote.
set -euo pipefail

readonly BIN_DIR=/usr/local/bin
readonly SHARE_DIR=/usr/local/share/pms
readonly UNIT_DIR=/etc/systemd/system
readonly CONF_DIR=/etc/pms
readonly STATE_DIR=/var/lib/pms-edge
readonly PMS_USER=pms

PKG_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
readonly PKG_ROOT

DO_MANAGER=0
DO_EDGE=0
UNINSTALL=0

erro() {
  printf 'erro: %s\n' "$*" >&2
  exit 1
}

aviso() {
  printf 'aviso: %s\n' "$*" >&2
}

info() {
  printf '%s\n' "$*"
}

uso() {
  cat <<'USO'
Uso: sudo ./deploy/native/install.sh [--manager] [--edge] [--uninstall]

Instala o PMS a partir do pacote da release extraído (execute de dentro dele).

Opções:
  --manager    instala só o servidor de gestão (pms-manager)
  --edge       instala só a instância Pingora (pms-edge)
  --uninstall  para e desabilita as unidades e remove binários, unidades e a interface;
               mantém /etc/pms, /var/lib/pms-edge, o usuário pms e o banco de dados
  --help       mostra esta ajuda

Sem --manager nem --edge, as duas partes são tratadas. A instalação não habilita nem
inicia os serviços.
USO
}

# Confere root, Linux x86_64 e systemd; encerra com erro se algum faltar.
verificar_ambiente() {
  [[ "$(id -u)" -eq 0 ]] || erro "execute como root (por exemplo: sudo $0)"
  [[ "$(uname -s)" == Linux ]] || erro "só Linux é suportado (sistema encontrado: $(uname -s))"
  [[ "$(uname -m)" == x86_64 ]] || erro "só x86_64 é suportado (arquitetura encontrada: $(uname -m))"
  [[ -d /run/systemd/system ]] || erro "o systemd não está em execução nesta máquina"
  command -v systemctl >/dev/null 2>&1 || erro "systemctl não encontrado no PATH"
}

# Encerra com erro se um arquivo esperado do pacote não existir.
exigir_arquivo() {
  [[ -f "$PKG_ROOT/$1" ]] || erro "arquivo ausente no pacote: $1 (esperado em $PKG_ROOT)"
}

# Confere o pacote e as ferramentas necessárias antes de alterar o sistema.
verificar_pacote() {
  if ((DO_MANAGER)); then
    exigir_arquivo pms-manager
    exigir_arquivo web/index.html
    exigir_arquivo deploy/native/pms-manager.service
    exigir_arquivo deploy/native/manager.env.example
  fi
  if ((DO_EDGE)); then
    exigir_arquivo pms-edge
    exigir_arquivo deploy/native/pms-edge.service
    exigir_arquivo deploy/native/edge.env.example
    command -v setcap >/dev/null 2>&1 ||
      erro "setcap não encontrado; instale o pacote libcap2-bin (Debian/Ubuntu) ou libcap (Fedora/RHEL) e rode de novo"
  fi
  command -v useradd >/dev/null 2>&1 || erro "useradd não encontrado no PATH"
}

# Cria o usuário de sistema pms (sem home e sem shell) quando ele não existe.
criar_usuario() {
  if id -u "$PMS_USER" >/dev/null 2>&1; then
    info "Usuário $PMS_USER já existe."
  else
    useradd --system --user-group --no-create-home --shell /usr/sbin/nologin "$PMS_USER"
    info "Usuário de sistema $PMS_USER criado."
  fi
}

# Cria /etc/pms (0700 root:root) e, a partir do modelo $1, o arquivo $2 (0600 root:root)
# sem sobrescrever um existente. O systemd lê o arquivo como root; o usuário do serviço
# não precisa de acesso a ele.
criar_ambiente() {
  local modelo="$1" destino="$2"
  install -d -m 0700 -o root -g root "$CONF_DIR"
  if [[ -e "$destino" ]]; then
    info "Mantido $destino (já existe)."
  else
    install -m 0600 -o root -g root "$PKG_ROOT/$modelo" "$destino"
    info "Criado $destino a partir do modelo."
  fi
  chown root:root "$destino"
  chmod 0600 "$destino"
}

instalar_manager() {
  install -d -m 0755 "$BIN_DIR" "$UNIT_DIR"
  install -m 0755 "$PKG_ROOT/pms-manager" "$BIN_DIR/pms-manager"
  rm -rf "${SHARE_DIR:?}/web"
  install -d -m 0755 "$SHARE_DIR"
  cp -a "$PKG_ROOT/web" "$SHARE_DIR/web"
  chmod -R u=rwX,go=rX "$SHARE_DIR/web"
  install -m 0644 "$PKG_ROOT/deploy/native/pms-manager.service" "$UNIT_DIR/pms-manager.service"
  criar_ambiente deploy/native/manager.env.example "$CONF_DIR/manager.env"
  info "Servidor de gestão instalado."
}

instalar_edge() {
  install -d -m 0755 "$BIN_DIR" "$UNIT_DIR"
  install -m 0755 "$PKG_ROOT/pms-edge" "$BIN_DIR/pms-edge"
  setcap cap_net_bind_service=+ep "$BIN_DIR/pms-edge"
  install -m 0644 "$PKG_ROOT/deploy/native/pms-edge.service" "$UNIT_DIR/pms-edge.service"
  criar_ambiente deploy/native/edge.env.example "$CONF_DIR/edge.env"
  install -d -m 0700 -o "$PMS_USER" -g "$PMS_USER" "$STATE_DIR"
  chown "$PMS_USER:$PMS_USER" "$STATE_DIR"
  chmod 0700 "$STATE_DIR"
  info "Instância instalada."
}

# Avisa (sem falhar) sobre dependências externas que o script não instala.
avisar_dependencias() {
  if ((DO_EDGE)) && ! command -v cloudflared >/dev/null 2>&1; then
    aviso "cloudflared não está no PATH; os hosts de túnel da Cloudflare só funcionam com ele instalado (ou PMS_CLOUDFLARED_BIN apontando para o binário)."
  fi
  if ((DO_MANAGER)) && ! command -v psql >/dev/null 2>&1 &&
    [[ ! -d /usr/lib/postgresql ]] && [[ ! -d /usr/pgsql ]]; then
    aviso "PostgreSQL não encontrado nesta máquina; o servidor de gestão precisa de um banco acessível por DATABASE_URL (local ou remoto)."
  fi
}

proximos_passos() {
  local units=()
  ((DO_MANAGER)) && units+=(pms-manager)
  ((DO_EDGE)) && units+=(pms-edge)
  info ""
  info "Próximos passos:"
  local n=1
  if ((DO_MANAGER)); then
    info "  $n. Crie o banco e o usuário no PostgreSQL e edite $CONF_DIR/manager.env (DATABASE_URL e PMS_MASTER_KEY são obrigatórias)."
    n=$((n + 1))
  fi
  if ((DO_EDGE)); then
    info "  $n. Edite $CONF_DIR/edge.env (PMS_MANAGER_URL e PMS_EDGE_TOKEN são obrigatórias; o token é o mesmo de PMS_BOOTSTRAP_EDGES no manager.env)."
    n=$((n + 1))
  fi
  info "  $n. Habilite e inicie: systemctl enable --now ${units[*]}"
  info "Os serviços não foram habilitados nem iniciados."
}

desinstalar() {
  local unit
  local -a units=()
  ((DO_MANAGER)) && units+=(pms-manager)
  ((DO_EDGE)) && units+=(pms-edge)
  for unit in "${units[@]}"; do
    systemctl disable --now "$unit.service" >/dev/null 2>&1 || true
    rm -f "$UNIT_DIR/$unit.service" "$BIN_DIR/$unit"
    info "Removidos $unit (binário e unidade)."
  done
  if ((DO_MANAGER)); then
    rm -rf "${SHARE_DIR:?}/web"
    rmdir "$SHARE_DIR" 2>/dev/null || true
    info "Removida a interface em $SHARE_DIR/web."
  fi
  systemctl daemon-reload
  info ""
  info "Mantidos: $CONF_DIR (arquivos de ambiente), $STATE_DIR (estado da instância), o usuário $PMS_USER e o banco de dados."
  info "Para remover tudo à mão: rm -rf $CONF_DIR $STATE_DIR; userdel $PMS_USER; e apague o banco no PostgreSQL."
}

main() {
  while (($#)); do
    case "$1" in
    --manager) DO_MANAGER=1 ;;
    --edge) DO_EDGE=1 ;;
    --uninstall) UNINSTALL=1 ;;
    --help | -h)
      uso
      exit 0
      ;;
    *)
      uso >&2
      erro "opção desconhecida: $1"
      ;;
    esac
    shift
  done
  if ((!DO_MANAGER && !DO_EDGE)); then
    DO_MANAGER=1
    DO_EDGE=1
  fi

  verificar_ambiente

  if ((UNINSTALL)); then
    desinstalar
    return
  fi

  verificar_pacote
  criar_usuario
  if ((DO_MANAGER)); then instalar_manager; fi
  if ((DO_EDGE)); then instalar_edge; fi
  systemctl daemon-reload
  avisar_dependencias
  proximos_passos
}

main "$@"

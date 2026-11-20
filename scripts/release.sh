#!/usr/bin/env bash
# Gera os artefatos de uma versão: pacote para Linux x86_64, SHA256SUMS e as imagens
# do manager e da instância. Não envia nada para fora da máquina.
#
# Uso: scripts/release.sh <versão>
#
# Variáveis de ambiente:
#   BUILD_JOBS               número de tarefas paralelas das compilações (vazio: todos
#                            os núcleos).
#   PMS_RELEASE_ALLOW_DIRTY  1 desliga a recusa de árvore git suja.
#   SOURCE_DATE_EPOCH        data dos arquivos do pacote; padrão: data do commit HEAD.
#
# Saída: dist/pms-<versão>-linux-x86_64.tar.gz, dist/SHA256SUMS, THIRD-PARTY-LICENSES
# (na raiz, fora do controle de versão) e as imagens
# ghcr.io/lluiseduardo-silva/pms-{manager,edge}:<versão> e :latest.
#
# Os binários são compilados em Debian 12 (glibc 2.36) para rodarem em sistemas com
# glibc igual ou mais nova. As compilações escrevem apenas em volumes nomeados do Docker
# e em dist/; a árvore do repositório é montada somente para leitura.

set -euo pipefail

REGISTRO="ghcr.io/lluiseduardo-silva"
# Versões fixas das ferramentas de licença.
CARGO_ABOUT_VERSAO="0.9.3"
LICENSE_CHECKER_VERSAO="5.0.1"

raiz="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$raiz"

# Imprime uma mensagem de erro e encerra com status 1.
falha() {
    echo "erro: $*" >&2
    exit 1
}

if [ "$#" -ne 1 ] || [ -z "$1" ]; then
    echo "uso: scripts/release.sh <versão>" >&2
    exit 2
fi
versao="$1"
[[ "$versao" =~ ^[0-9]+\.[0-9]+\.[0-9]+([-+][0-9A-Za-z.-]+)?$ ]] || falha "versão inválida: $versao"

# Árvore git suja: só checada dentro de um checkout git.
if [ "${PMS_RELEASE_ALLOW_DIRTY:-0}" != "1" ] && [ -e .git ]; then
    if [ -n "$(git status --porcelain)" ]; then
        falha "árvore git suja; faça commit ou defina PMS_RELEASE_ALLOW_DIRTY=1"
    fi
fi

# Versão do workspace e da interface precisam ser a pedida.
versao_cargo="$(awk '/^\[workspace\.package\]/{s=1;next} /^\[/{s=0} s && /^version[[:space:]]*=/{print;exit}' Cargo.toml | sed 's/^[^"]*"\([^"]*\)".*/\1/')"
[ "$versao_cargo" = "$versao" ] || falha "Cargo.toml está na versão '$versao_cargo', não '$versao'"
versao_web="$(sed -n 's/^  "version": "\(.*\)",$/\1/p' web/package.json | head -n1)"
[ "$versao_web" = "$versao" ] || falha "web/package.json está na versão '$versao_web', não '$versao'"

command -v docker >/dev/null || falha "docker não encontrado"

# Valores lidos dos arquivos do projeto, para não repetir o que já está escrito neles.
rust_versao="$(sed -n 's/^channel *= *"\(.*\)"/\1/p' rust-toolchain.toml)"
pingora_rev="$(sed -n 's/^pingora = .*rev = "\([0-9a-f]\{40\}\)".*/\1/p' Cargo.toml)"
cloudflared_versao="$(sed -n 's#.*cloudflare/cloudflared:\([0-9][0-9.]*\)@sha256.*#\1#p' docker/edge.Dockerfile | head -n1)"
[ -n "$rust_versao" ] || falha "não achei o canal do Rust em rust-toolchain.toml"
[ -n "$pingora_rev" ] || falha "não achei o commit do Pingora em Cargo.toml"
[ -n "$cloudflared_versao" ] || falha "não achei a versão do cloudflared em docker/edge.Dockerfile"

if [ -n "${SOURCE_DATE_EPOCH:-}" ]; then
    data_epoch="$SOURCE_DATE_EPOCH"
elif [ -e .git ] && git rev-parse --verify -q HEAD >/dev/null; then
    data_epoch="$(git log -1 --format=%ct)"
else
    data_epoch="$(date +%s)"
fi

jobs_arg=()
if [ -n "${BUILD_JOBS:-}" ]; then
    [[ "$BUILD_JOBS" =~ ^[1-9][0-9]*$ ]] || falha "BUILD_JOBS inválido: $BUILD_JOBS"
    jobs_arg=(--jobs "$BUILD_JOBS")
fi

uid="$(id -u)"
gid="$(id -g)"
rm -rf dist
mkdir -p dist/saida dist/pacote
saida="$raiz/dist/saida"

# Imagem de build: rust:<versão>-bookworm mais o que o BoringSSL precisa compilar
# (os mesmos pacotes de docker/dev.Dockerfile).
builder="pms-release-builder:${rust_versao}"
echo "==> Imagem de build ${builder}"
docker build -q -t "$builder" - <<EOF >/dev/null
FROM rust:${rust_versao}-bookworm
RUN apt-get update \\
 && apt-get install -y --no-install-recommends cmake clang libclang-dev pkg-config \\
 && rm -rf /var/lib/apt/lists/*
EOF

# Volumes nomeados: caches do cargo, diretório de destino da compilação e ferramentas
# instaladas (cargo-about).
echo "==> Compilando pms-manager e pms-edge em ${builder}"
docker run --rm -i \
    -v "$raiz":/work:ro \
    -v "$saida":/saida \
    -v pms-release-cargo-registry:/usr/local/cargo/registry \
    -v pms-release-cargo-git:/usr/local/cargo/git \
    -v pms-release-target:/cache/target \
    -v pms-release-tools:/cache/tools \
    -e RUSTUP_TOOLCHAIN="$rust_versao" \
    -e CARGO_TARGET_DIR=/cache/target \
    -e CARGO_ABOUT_VERSAO="$CARGO_ABOUT_VERSAO" \
    -e DONO="$uid:$gid" \
    -w /work \
    "$builder" bash -s -- "${jobs_arg[@]}" <<'EOF'
set -euo pipefail
cargo build --release --locked -p pms-manager -p pms-edge "$@"
install -m 0755 /cache/target/release/pms-manager /cache/target/release/pms-edge /saida/

# cargo-about fica no volume de ferramentas e só é compilado quando a versão muda.
if [ "$(/cache/tools/bin/cargo-about --version 2>/dev/null || true)" != "cargo-about ${CARGO_ABOUT_VERSAO}" ]; then
    cargo install --locked cargo-about --features cli --version "=${CARGO_ABOUT_VERSAO}" --root /cache/tools "$@"
fi
# Falha se alguma dependência tiver licença fora de about.toml ou sem licença identificada.
/cache/tools/bin/cargo-about generate --locked --fail -c about.toml -o /saida/licencas-rust.txt about.hbs

# Textos que o Cargo.lock não traz sozinho: o BoringSSL empacotado pelo crate boring-sys.
boringssl="$(find /usr/local/cargo/registry/src -path '*boring-sys*/deps/boringssl/LICENSE' | sort | head -n1)"
if [ -z "$boringssl" ]; then
    echo "erro: LICENSE do BoringSSL não encontrada no crate boring-sys" >&2
    exit 1
fi
cp "$boringssl" /saida/licenca-boringssl.txt
chown -R "$DONO" /saida
EOF

echo "==> Compilando a interface em node:22"
docker run --rm -i \
    -v "$raiz/web":/web-src:ro \
    -v "$saida":/saida \
    -v pms-release-npm:/root/.npm \
    -e LICENSE_CHECKER_VERSAO="$LICENSE_CHECKER_VERSAO" \
    -e DONO="$uid:$gid" \
    node:22 bash -s <<'EOF'
set -euo pipefail
mkdir /web
tar -C /web-src --exclude=./node_modules --exclude=./dist -cf - . | tar -C /web -xf -
cd /web
npm ci
npm run build
cp -r dist /saida/web

# Licenças das dependências de produção. O pacote raiz (privado) fica de fora e uma
# dependência sem licença identificada faz a geração falhar.
npx --yes "license-checker-rseidelsohn@${LICENSE_CHECKER_VERSAO}" \
    --production --excludePrivatePackages --json --out /tmp/licencas-npm.json
node --input-type=module -e '
import fs from "node:fs";
const dados = JSON.parse(fs.readFileSync("/tmp/licencas-npm.json", "utf8"));
const out = [
  "Dependências JavaScript (web/package-lock.json) incluídas na interface",
  "================================================================================",
  "",
];
const problemas = [];
for (const [pacote, info] of Object.entries(dados).sort(([a], [b]) => a.localeCompare(b))) {
  const lic = String(info.licenses ?? "");
  if (!lic || /UNKNOWN|UNLICENSED/i.test(lic)) problemas.push(pacote + ": " + (lic || "sem licença"));
  out.push("--------------------------------------------------------------------------------");
  out.push(pacote + " - " + lic + (info.repository ? " (" + info.repository + ")" : ""));
  out.push("--------------------------------------------------------------------------------");
  const arq = info.licenseFile;
  if (arq && /(licen[cs]e|copying)/i.test(arq.split("/").pop()) && fs.existsSync(arq)) {
    out.push(fs.readFileSync(arq, "utf8").trim());
  } else {
    out.push("(o pacote não distribui arquivo de licença; licença declarada: " + lic + ")");
  }
  out.push("");
}
if (problemas.length) {
  console.error("erro: dependências sem licença identificada:\n" + problemas.join("\n"));
  process.exit(1);
}
fs.writeFileSync("/saida/licencas-npm.txt", out.join("\n") + "\n");
'
chown -R "$DONO" /saida
EOF

# THIRD-PARTY-LICENSES: Rust, JavaScript e os componentes que não vêm de lockfile.
echo "==> Gerando THIRD-PARTY-LICENSES"
{
    cat <<EOF
Licenças de terceiros do Pingora Management Server ${versao}
================================================================================

Este arquivo reúne as licenças dos componentes de terceiros distribuídos no pacote
da release e nas imagens: as dependências Rust do Cargo.lock, as dependências de
produção JavaScript do web/package-lock.json, o Pingora, o BoringSSL e o cloudflared.
O texto do projeto está em LICENSE e NOTICE.

================================================================================
Pingora (Cloudflare)
================================================================================
Licença: Apache License 2.0 (texto integral ao final desta seção)
Origem: https://github.com/cloudflare/pingora, commit ${pingora_rev}, usado sem
alterações como dependência git (crates pingora e pingora-prometheus e seus
subcrates, listados na seção de dependências Rust).

$(cat LICENSE)

================================================================================
BoringSSL
================================================================================
Origem: https://boringssl.googlesource.com/boringssl, empacotado pelo crate
boring-sys, que o compila para dentro do pms-edge. Licença distribuída com o crate:

$(cat "$saida/licenca-boringssl.txt")

================================================================================
cloudflared ${cloudflared_versao} (Cloudflare)
================================================================================
Licença: Apache License 2.0 (mesmo texto da seção do Pingora acima)
Origem: https://github.com/cloudflare/cloudflared, versão ${cloudflared_versao}.
Está incluído apenas na imagem da instância, copiado sem alterações da imagem
oficial cloudflare/cloudflared; o pacote da release não o contém.

EOF
    cat "$saida/licencas-rust.txt"
    echo
    cat "$saida/licencas-npm.txt"
} >THIRD-PARTY-LICENSES

# Confere que os componentes explícitos e as dependências de cada lockfile aparecem.
for termo in "Pingora (Cloudflare)" "BoringSSL" "cloudflared ${cloudflared_versao}" "Dependências Rust" "Dependências JavaScript"; do
    grep -qF "$termo" THIRD-PARTY-LICENSES || falha "THIRD-PARTY-LICENSES sem '$termo'"
done
grep -q "BoringSSL" "$saida/licenca-boringssl.txt" || grep -qi "openssl\|ssleay\|ISC" "$saida/licenca-boringssl.txt" \
    || falha "texto do BoringSSL inesperado"

# Pacote: diretório raiz pms-<versão>/.
echo "==> Montando o pacote"
nome="pms-${versao}"
pacote="dist/pacote/$nome"
mkdir -p "$pacote/deploy"
install -m 0755 "$saida/pms-manager" "$saida/pms-edge" "$pacote/"
cp -r "$saida/web" "$pacote/web"
cp -r deploy/native "$pacote/deploy/native"
cp LICENSE NOTICE README.md THIRD-PARTY-LICENSES "$pacote/"
find "$pacote" -type d -exec chmod 0755 {} +
find "$pacote" -type f ! -name 'pms-manager' ! -name 'pms-edge' ! -name 'install.sh' -exec chmod 0644 {} +
chmod 0755 "$pacote/deploy/native/install.sh"

arquivo="pms-${versao}-linux-x86_64.tar.gz"
tar -C dist/pacote --sort=name --owner=0 --group=0 --numeric-owner \
    --mtime="@${data_epoch}" --format=gnu -cf - "$nome" | gzip -n -9 >"dist/$arquivo"
(cd dist && sha256sum "$arquivo" >SHA256SUMS)
rm -rf dist/pacote dist/saida

# Imagens. O contexto é a raiz do repositório, com THIRD-PARTY-LICENSES já gerado.
for componente in manager edge; do
    echo "==> Imagem pms-${componente}"
    docker build \
        -f "docker/${componente}.Dockerfile" \
        --build-arg VERSION="$versao" \
        --build-arg BUILD_JOBS="${BUILD_JOBS:-}" \
        -t "${REGISTRO}/pms-${componente}:${versao}" \
        -t "${REGISTRO}/pms-${componente}:latest" \
        .
done

echo
echo "Artefatos em dist/:"
ls -l dist/
echo "Licenças de terceiros: $raiz/THIRD-PARTY-LICENSES"
echo "Imagens:"
for componente in manager edge; do
    echo "  ${REGISTRO}/pms-${componente}:${versao}"
    echo "  ${REGISTRO}/pms-${componente}:latest"
done

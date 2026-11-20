# syntax=docker/dockerfile:1
# Imagem da instância Pingora (pms-edge). Contexto de build: a raiz do repositório.

# O estágio de build repete a base e os pacotes de docker/dev.Dockerfile, que compilam o
# BoringSSL.
FROM rust:1.99.1 AS build
RUN rustup component add rustfmt clippy
RUN apt-get update \
 && apt-get install -y --no-install-recommends cmake clang libclang-dev pkg-config \
 && rm -rf /var/lib/apt/lists/*
ENV CARGO_TARGET_DIR=/target
WORKDIR /work
COPY . .
# Número de tarefas paralelas da compilação; vazio deixa o cargo usar todos os núcleos.
ARG BUILD_JOBS=
# /target é um cache do BuildKit e não entra na camada: o binário é copiado para fora dele.
# Os caches do cargo são compartilhados com os outros Dockerfiles deste diretório e a
# trava do cargo fica fora deles; sharing=locked impede dois builds simultâneos de
# gravarem no mesmo cache.
RUN --mount=type=cache,target=/usr/local/cargo/registry,sharing=locked \
    --mount=type=cache,target=/usr/local/cargo/git,sharing=locked \
    --mount=type=cache,target=/target \
    cargo build --release --locked -p pms-edge ${BUILD_JOBS:+--jobs "$BUILD_JOBS"} \
 && cp /target/release/pms-edge /usr/local/bin/pms-edge

FROM debian:stable-slim
ARG VERSION=dev
LABEL org.opencontainers.image.source="https://github.com/lluiseduardo-silva/pms" \
      org.opencontainers.image.version="$VERSION" \
      org.opencontainers.image.licenses="Apache-2.0" \
      org.opencontainers.image.description="Instância Pingora do Pingora Management Server, que aplica a configuração publicada pelo servidor de gestão."
RUN apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates libcap2-bin \
 && rm -rf /var/lib/apt/lists/* \
 && useradd --system --no-create-home --shell /usr/sbin/nologin pms \
 && install -d -o pms -g pms -m 0700 /var/lib/pms-edge
# THIRD-PARTY-LICENSES é gerado por scripts/release.sh e não é versionado. O curinga
# faz a cópia aceitar a ausência dele (LICENSE e NOTICE sempre existem), de modo que o
# build de desenvolvimento continua funcionando; a imagem da release o inclui.
COPY LICENSE NOTICE THIRD-PARTY-LICENSES* /usr/share/doc/pms/
COPY --from=build /usr/local/bin/pms-edge /usr/local/bin/pms-edge
# Conector que a instância executa para publicar os hosts de túnel da Cloudflare.
COPY --from=cloudflare/cloudflared:2026.11.1@sha256:e613aadbc2d9511785d2e67a86b0c8ac18dd63a3f9af0d06faf04cbfdcb35f2d /usr/local/bin/cloudflared /usr/local/bin/cloudflared
# Permite ao usuário sem privilégio abrir as portas 80 e 443.
RUN setcap cap_net_bind_service=+ep /usr/local/bin/pms-edge
USER pms
ENV HOME=/var/lib/pms-edge
VOLUME /var/lib/pms-edge
ENTRYPOINT ["pms-edge"]

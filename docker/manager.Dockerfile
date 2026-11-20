# syntax=docker/dockerfile:1
# Imagem do servidor de gestão (pms-manager) com a SPA. Contexto de build: a raiz do
# repositório.

FROM node:22 AS web
WORKDIR /web
COPY web/package.json web/package-lock.json ./
RUN npm ci
COPY web/ ./
RUN npm run build

FROM rust:1.99.1 AS build
RUN rustup component add rustfmt clippy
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
    cargo build --release --locked -p pms-manager ${BUILD_JOBS:+--jobs "$BUILD_JOBS"} \
 && cp /target/release/pms-manager /usr/local/bin/pms-manager

FROM debian:stable-slim
ARG VERSION=dev
LABEL org.opencontainers.image.source="https://github.com/lluiseduardo-silva/pms" \
      org.opencontainers.image.version="$VERSION" \
      org.opencontainers.image.licenses="Apache-2.0" \
      org.opencontainers.image.description="Servidor de gestão do Pingora Management Server, com a interface web."
RUN apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates \
 && rm -rf /var/lib/apt/lists/* \
 && useradd --system --no-create-home --shell /usr/sbin/nologin pms
# THIRD-PARTY-LICENSES é gerado por scripts/release.sh e não é versionado. O curinga
# faz a cópia aceitar a ausência dele (LICENSE e NOTICE sempre existem), de modo que o
# build de desenvolvimento continua funcionando; a imagem da release o inclui.
COPY LICENSE NOTICE THIRD-PARTY-LICENSES* /usr/share/doc/pms/
COPY --from=build /usr/local/bin/pms-manager /usr/local/bin/pms-manager
COPY --from=web /web/dist /srv/web
ENV PMS_WEB_DIR=/srv/web
EXPOSE 8080
USER pms
ENTRYPOINT ["pms-manager"]

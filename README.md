# Pingora Management Server (pms)

Painel de gestão para proxies reversos baseados no [Pingora](https://github.com/cloudflare/pingora),
o framework de proxy da Cloudflare. O administrador cadastra hosts, destinos, certificados e
listas de acesso numa interface web; uma ou mais instâncias Pingora buscam essa configuração
no servidor de gestão e passam a atendê-la, sem reiniciar o processo.

## Componentes

- **Servidor de gestão (`pms-manager`)**: API e interface web. Guarda a configuração, os
  usuários e os segredos cifrados no PostgreSQL 18, emite certificados ACME e publica a
  configuração para as instâncias.
- **Instância (`pms-edge`)**: o proxy, construído sobre o Pingora. Recebe a configuração do
  servidor de gestão, atende nas portas 80 e 443 e nas portas dos streams, e grava a última
  configuração em disco para continuar atendendo se a gestão ficar fora do ar.
- **Interface web**: aplicação React servida pelo próprio `pms-manager`.

## Recursos

- Hosts HTTP e HTTPS com proxy para um pool de destinos ou redirecionamento (301, 302, 307
  ou 308), com opção de forçar HTTPS (308) e de enviar HSTS.
- Regras por caminho (igual ou prefixo) avaliadas antes da ação do host.
- Pools com balanceamento por rodízio, sorteio ou hash do IP do cliente, e verificação de
  saúde por TCP ou HTTP.
- HTTP/2 sem TLS (conhecimento prévio) entre a instância e os destinos.
- Streams TCP: uma porta da instância encaminhada a um pool.
- Certificados ACME com desafio HTTP-01 e DNS-01, inclusive curinga (`*.exemplo.com`, só com
  DNS-01), com credenciais de DNS da Cloudflare ou do Route 53.
- Listas de acesso por IP (permitir ou negar por CIDR) e por usuário e senha (autenticação
  básica), combinadas com "todas" ou "qualquer uma".
- Proxies confiáveis: redes cujo cabeçalho `X-Forwarded-For` ou `CF-Connecting-IP` define o
  IP real do cliente.
- Painel de tráfego, com janelas de tráfego enviadas pelas instâncias, e métricas
  Prometheus na porta `PMS_METRICS_LISTEN`.
- Registro de auditoria das alterações.
- Túneis da Cloudflare: a instância executa o `cloudflared` para publicar hosts sem abrir
  portas na rede.

## De onde vem o Pingora

O Pingora é usado sem modificação, como dependência git da Cloudflare fixada no commit
`3f87e92c982ee27c714506e16ae362776faea4aa`, no `Cargo.toml`. O Cargo o baixa na
compilação; nada do código do Pingora é copiado para este repositório.

## Subida com Docker

Requer Docker com o plugin Compose. O arquivo `deploy/compose.yaml` sobe o PostgreSQL 18, o
servidor de gestão e uma instância, usando as imagens
`ghcr.io/lluiseduardo-silva/pms-manager` e `ghcr.io/lluiseduardo-silva/pms-edge`.

Um comando faz tudo numa máquina com Docker: baixa o `compose.yaml` da release mais
recente para `/opt/pms`, cria o `.env` com segredos gerados (permissão 600) e sobe os
serviços. Ao fim ele mostra o endereço da interface e onde ler a senha do administrador.

```sh
curl -fsSL https://raw.githubusercontent.com/lluiseduardo-silva/pms/main/install-docker.sh | sudo bash
```

As variáveis `PMS_VERSION`, `PMS_DIR`, `PMS_ADMIN_BIND` e `PMS_ADMIN_EMAIL`, passadas antes
de `bash`, escolhem a versão, a pasta, o endereço da interface e o e-mail do administrador.
Rodar o comando de novo atualiza a instalação: o `.env` é mantido e só `PMS_TAG` muda.

Para subir à mão, a partir de uma cópia do repositório:

```sh
cd deploy
cp .env.example .env
chmod 600 .env
# edite o .env: PMS_TAG (a versão, por exemplo 1.0.0), PMS_ADMIN_BIND, as senhas e os tokens
docker compose up -d
```

O `.env.example` explica cada valor e como gerar os segredos (`openssl rand`). Pontos de
atenção:

- `PMS_ADMIN_BIND` é o endereço IPv4 interno em que a interface de gestão escuta (porta
  8080, sem TLS). A porta é publicada só nesse endereço; não use `0.0.0.0`.
- `POSTGRES_PASSWORD` entra na URL do banco sem escape: use só letras e dígitos.
- `PMS_MASTER_KEY` cifra no banco as chaves privadas dos certificados e as credenciais DNS.
  Perdê-la torna esses dados ilegíveis; guarde uma cópia.
- A interface é servida em HTTP; o compose define `PMS_COOKIE_SECURE=false` para o login
  funcionar. Para expor a interface, coloque-a atrás de um proxy com TLS e use `true`.
- A instância roda com `network_mode: host`. Assim ela enxerga o endereço real dos clientes
  (as listas de acesso por IP dependem dele) e abre direto as portas 80, 443 e as dos streams
  criados pela interface, sem publicar cada uma no compose. Consequência: essas portas devem
  estar livres na máquina.
- O primeiro administrador é criado na primeira subida a partir de
  `PMS_BOOTSTRAP_ADMIN_EMAIL` e `PMS_BOOTSTRAP_ADMIN_PASSWORD`. A instância `edge-1` é criada
  com o token `PMS_EDGE_TOKEN`.

Depois de subir, abra `http://<PMS_ADMIN_BIND>:8080` e entre com o administrador.

## Instalação sem Docker

Numa máquina Linux x86_64 com systemd, um comando baixa a release mais recente, confere a
soma SHA-256 e instala o servidor de gestão e a instância:

```sh
curl -fsSL https://raw.githubusercontent.com/lluiseduardo-silva/pms/main/install.sh | sudo bash
```

Para instalar só uma das partes, ou uma versão específica:

```sh
curl -fsSL https://raw.githubusercontent.com/lluiseduardo-silva/pms/main/install.sh | sudo bash -s -- --edge
curl -fsSL https://raw.githubusercontent.com/lluiseduardo-silva/pms/main/install.sh | sudo PMS_VERSION=1.0.0 bash
```

O comando aceita os mesmos argumentos do script do pacote, descritos abaixo, e exige `curl`,
`tar` e `sha256sum`.

Para instalar à mão, baixe da página da release o pacote
`pms-<versão>-linux-x86_64.tar.gz`, que traz os binários `pms-manager` e `pms-edge`, a
interface compilada e o script `deploy/native/install.sh`. Extraia o pacote e rode o script
como root:

```sh
sudo ./deploy/native/install.sh              # manager e instância
sudo ./deploy/native/install.sh --manager    # só o servidor de gestão
sudo ./deploy/native/install.sh --edge       # só a instância
sudo ./deploy/native/install.sh --uninstall  # remove binários e unidades
```

O script exige Linux x86_64, systemd e root. O PostgreSQL 18 e o `cloudflared` não são
instalados por ele; o PostgreSQL precisa existir antes de iniciar o manager, e o script avisa
se o `cloudflared` não está no `PATH`. Ele cria o usuário de sistema `pms`, instala os
binários em `/usr/local/bin`, a interface em `/usr/local/share/pms/web`, as unidades em
`/etc/systemd/system` e os modelos `/etc/pms/manager.env` e `/etc/pms/edge.env` (permissão
600, sem sobrescrever arquivos existentes), aplica `cap_net_bind_service` à instância e cria
`/var/lib/pms-edge`. Não inicia os serviços: preencha os dois arquivos de ambiente e inicie
as unidades com os comandos que o script mostra. `--uninstall` mantém `/etc/pms` e os dados.

## Variáveis de ambiente

Valor vazio conta como ausente.

### Servidor de gestão

| Variável | Padrão | Significado |
|---|---|---|
| `DATABASE_URL` | obrigatória | URL de conexão do PostgreSQL. |
| `PMS_MASTER_KEY` | obrigatória | Chave de 32 bytes em base64 que cifra os segredos gravados no banco. |
| `PMS_LISTEN` | `0.0.0.0:8080` | Endereço `ip:porta` da API e da interface. |
| `PMS_DB_MAX_CONNECTIONS` | `20` | Máximo de conexões do pool do banco; inteiro maior que zero. |
| `PMS_COOKIE_SECURE` | `true` | Marca o cookie de sessão como `Secure`; aceita `true`, `false`, `1` ou `0`. Com `true`, o login só se mantém em HTTPS. |
| `PMS_WEB_DIR` | vazio | Diretório da interface compilada; vazio não serve arquivos estáticos. |
| `PMS_BOOTSTRAP_ADMIN_EMAIL` | vazio | E-mail do primeiro administrador; exige `PMS_BOOTSTRAP_ADMIN_PASSWORD`. |
| `PMS_BOOTSTRAP_ADMIN_PASSWORD` | vazio | Senha do primeiro administrador; exige `PMS_BOOTSTRAP_ADMIN_EMAIL`. |
| `PMS_BOOTSTRAP_EDGES` | vazio | Instâncias criadas na subida quando ainda não existem, no formato `nome=token,nome2=token2`; cada token tem 32 caracteres ou mais. |
| `PMS_RESERVED_PORTS` | `80,443` | Portas, separadas por vírgula, que a interface recusa para streams. |
| `PMS_ACME_DIRECTORY_URL` | Let's Encrypt (produção) | Diretório ACME alternativo, por exemplo o de testes. |
| `PMS_ACME_ROOT_CA_FILE` | vazio | Arquivo PEM com a raiz de confiança do diretório ACME. |
| `PMS_CLOUDFLARE_API_URL` | API da Cloudflare | URL base da API da Cloudflare usada pelos túneis, sem barra final. |
| `PMS_TUNNEL_SWITCH_GRACE_SECS` | `120` | Carência, em segundos (0 a 3600), entre a troca do DNS de um nome de túnel e a mudança de quem o atende. |

### Instância

| Variável | Padrão | Significado |
|---|---|---|
| `PMS_MANAGER_URL` | obrigatória | Base da API de gestão, começando com `http://` ou `https://`. |
| `PMS_EDGE_TOKEN` | obrigatória | Token que identifica a instância na gestão. |
| `PMS_STATE_DIR` | `/var/lib/pms-edge` | Diretório onde a instância grava `snapshot.json`. |
| `PMS_HTTP_LISTEN` | `0.0.0.0:80` | Endereço `ip:porta` do proxy HTTP. |
| `PMS_HTTPS_LISTEN` | `0.0.0.0:443` | Endereço `ip:porta` do proxy HTTPS. |
| `PMS_ADMIN_LISTEN` | `127.0.0.1:9900` | Endereço de `/healthz` e `/status`. |
| `PMS_METRICS_LISTEN` | `127.0.0.1:9901` | Endereço de `/metrics`. |
| `PMS_EDGE_THREADS` | núcleos disponíveis | Threads de cada serviço do Pingora, de 1 a 1024. |
| `PMS_EDGE_TRAFFIC_WINDOW_SECS` | `60` | Duração, em segundos (1 a 3600), de cada janela de tráfego enviada à gestão. |
| `PMS_EDGE_SHUTDOWN_GRACE_SECS` | `10` | Carência, em segundos (0 a 300), entre o SIGTERM e o encerramento. Nela as portas não aceitam conexões novas e as requisições em andamento podem terminar; o processo sai com código 0 em até a carência + 5 s. Acima de 20, aumente `TimeoutStopSec` (systemd) ou `stop_grace_period` (Docker), que valem 30 s. |
| `PMS_CLOUDFLARED_BIN` | `cloudflared` | Binário do `cloudflared`; um nome sem barra é procurado no `PATH`. |

Um reinício da instância deixa as portas fechadas durante a carência inteira. Conexões
longas (WebSocket, streams TCP) que durem mais que a carência são cortadas no encerramento.

A variável `RUST_LOG` define o nível dos registros dos dois processos (o compose usa `info`
na instância).

## Túnel da Cloudflare

Um host associado a um túnel é publicado pela Cloudflare: a instância executa o
`cloudflared`, que a alcança em `127.0.0.1:443`. Por isso a instância precisa escutar a porta
TLS 443. A imagem Docker da instância já inclui o `cloudflared`; numa instalação sem Docker ele precisa estar no `PATH` ou em
`PMS_CLOUDFLARED_BIN`.

- **Token da Cloudflare.** Cadastre em "Credenciais DNS" um token de API com a permissão
  Zona → DNS → Editar e, para túneis, também Conta → Cloudflare Tunnel → Editar.
- **Carência.** `PMS_TUNNEL_SWITCH_GRACE_SECS` (padrão 120 s) é o intervalo entre a troca do
  DNS de um nome e a mudança de quem o atende. Um nome publicado no túnel só passa a ser
  atendido apenas por ele depois da carência, e um nome que sai continua na lista de nomes do
  túnel por esse tempo depois da restauração do DNS.
- **Forçar HTTPS.** Num host publicado por túnel, "forçar HTTPS" não redireciona: o
  redirecionamento da instância só vale para conexões sem TLS,
  e a conexão do `cloudflared` chega à instância pela porta TLS. Para redirecionar HTTP para
  HTTPS nesses hosts, ative "Always Use HTTPS" na zona, no painel da Cloudflare.

## Desenvolvimento e testes

Requisitos: Rust (versão em `rust-toolchain.toml`), Node.js 22, Docker. A instância compila
o BoringSSL e precisa de `cmake`, `clang`, `libclang-dev` e `pkg-config`; o contêiner de
desenvolvimento (`docker/compose.dev.yaml`) já os traz.

Os testes do servidor de gestão usam o Docker (Testcontainers) para subir um PostgreSQL 18
de verdade; com `PMS_REQUIRE_DOCKER=1` a ausência do Docker faz a execução falhar em vez de
pular os testes.

```sh
# contrato e servidor de gestão
PMS_REQUIRE_DOCKER=1 cargo test -p pms-contract -p pms-manager -- --test-threads=1

# formatação, lints e testes da instância, no contêiner de desenvolvimento
docker compose -f docker/compose.dev.yaml run --rm -e CARGO_BUILD_JOBS=4 -e CARGO_TARGET_DIR=/target/integracao dev \
  bash -c 'cargo fmt --all -- --check && cargo clippy --workspace --all-targets -- -D warnings && cargo test -p pms-edge'

# interface web
npm --prefix web ci && npm --prefix web test -- --run && npm --prefix web run build

# pilha local completa e teste ponta a ponta (usa o compose.yaml da raiz, com segredos de desenvolvimento)
docker compose up -d --build --wait
node e2e/smoke.mjs
docker compose down -v
```

`CARGO_BUILD_JOBS` limita as tarefas paralelas de compilação.

## Licença

Apache License 2.0. Veja os arquivos `LICENSE` e `NOTICE`.

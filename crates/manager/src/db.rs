//! Acesso ao PostgreSQL: construção do pool, migrações, caminho único de escrita de
//! configuração e paginação por cursor.

use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde::{Deserialize, Serialize};
use sqlx::migrate::MigrateError;
use sqlx::postgres::PgPoolOptions;
use sqlx::{Executor, PgConnection, PgPool, Postgres, Transaction};

use crate::audit::{self, Actor, AuditEntry};
use crate::error::ApiError;

/// Tamanho de página quando `limit` não é informado.
pub const DEFAULT_PAGE_LIMIT: u32 = 50;
/// Maior tamanho de página aceito; valores acima são reduzidos a ele.
pub const MAX_PAGE_LIMIT: u32 = 200;

/// Cria o pool de conexões da aplicação.
///
/// Abre a primeira conexão para validar a URL. Toda conexão do pool é configurada, ao
/// abrir, com `lock_timeout = 5s`, `statement_timeout = 30s` e
/// `idle_in_transaction_session_timeout = 60s`; a espera por uma conexão livre é limitada
/// a 5 s. Não altera dados do banco.
///
/// # Arguments
/// * `url` - URL do PostgreSQL.
/// * `max_connections` - Máximo de conexões abertas ao mesmo tempo; maior que zero.
///
/// # Returns
/// O pool pronto para uso.
///
/// # Errors
/// Erro do `sqlx` se a URL for inválida ou a primeira conexão falhar.
pub async fn connect(url: &str, max_connections: u32) -> Result<PgPool, sqlx::Error> {
    PgPoolOptions::new()
        .max_connections(max_connections)
        .acquire_timeout(Duration::from_secs(5))
        .after_connect(|conn, _meta| {
            Box::pin(async move {
                conn.execute(
                    "SET lock_timeout = '5s'; \
                     SET statement_timeout = '30s'; \
                     SET idle_in_transaction_session_timeout = '60s'",
                )
                .await?;
                Ok(())
            })
        })
        .connect(url)
        .await
}

/// Aplica as migrações pendentes, embutidas no binário a partir de
/// `crates/manager/migrations`.
///
/// Cria ou altera o esquema do banco e registra cada migração em `_sqlx_migrations`. Um
/// bloqueio consultivo do banco serializa execuções simultâneas de processos diferentes.
/// Cada migração roda em transação própria: se uma falhar, as anteriores permanecem.
/// Migração registrada no banco que o binário não conhece (aplicada por uma versão mais
/// nova do servidor) é ignorada, de modo que uma versão anterior sobe num banco já
/// migrado por uma mais nova.
///
/// # Arguments
/// * `pool` - Pool do banco a migrar.
///
/// # Errors
/// [`MigrateError`] se uma migração falhar ou se o conteúdo de uma migração conhecida
/// divergir do registrado no banco.
pub async fn migrate(pool: &PgPool) -> Result<(), MigrateError> {
    let mut migrator = sqlx::migrate!("./migrations");
    migrator.set_ignore_missing(true);
    migrator.run(pool).await
}

/// Canal de `NOTIFY` em que cada commit de configuração publica a versão produzida.
pub const CONFIG_CHANNEL: &str = "config_changed";

/// Transação de escrita de configuração: o único caminho pelo qual o conteúdo do snapshot
/// muda.
///
/// Ao abrir, incrementa `config_state.version`; essa linha é sempre o primeiro bloqueio
/// tomado, o que põe os escritores em fila e impede espera em ciclo. Depois dela a ordem
/// é: linha da entidade, linhas filhas, `audit_log`. Soltar o valor sem chamar
/// [`ConfigTx::commit`] desfaz tudo, e a versão não avança. Toda versão publicada tem ao
/// menos um evento de auditoria: o commit sem evento acumulado com [`ConfigTx::audit`]
/// falha e desfaz a transação.
pub struct ConfigTx {
    tx: Transaction<'static, Postgres>,
    version: i64,
    actor: Actor,
    entries: Vec<AuditEntry>,
}

impl ConfigTx {
    /// Abre a transação e reserva a próxima versão de configuração.
    ///
    /// Inicia uma transação `READ COMMITTED` e incrementa `config_state.version`, ficando
    /// com o bloqueio dessa linha até o fim; espera, por até `lock_timeout`, outro
    /// escritor que esteja com ele. Não modifica os argumentos.
    ///
    /// # Arguments
    /// * `pool` - Pool do banco.
    /// * `actor` - Autor gravado nos eventos de auditoria da transação.
    ///
    /// # Returns
    /// A transação aberta, com a versão que o commit publicará.
    ///
    /// # Errors
    /// Erro do banco, inclusive `55P03` quando o bloqueio não é obtido a tempo; nada fica
    /// alterado.
    pub async fn begin(pool: &PgPool, actor: &Actor) -> Result<Self, sqlx::Error> {
        let mut tx = pool.begin().await?;
        let version: i64 =
            sqlx::query_scalar("UPDATE config_state SET version = version + 1 RETURNING version")
                .fetch_one(&mut *tx)
                .await?;
        Ok(Self {
            tx,
            version,
            actor: actor.clone(),
            entries: Vec::new(),
        })
    }

    /// Versão de configuração que o commit publicará. Não modifica a instância.
    ///
    /// # Returns
    /// O valor de `config_state.version` dentro desta transação.
    pub fn version(&self) -> i64 {
        self.version
    }

    /// Conexão da transação, para executar as escritas e leituras da mutação.
    ///
    /// Não altera dados por si; o que for executado nela faz parte da transação.
    ///
    /// # Returns
    /// A conexão, emprestada enquanto a referência viver.
    pub fn conn(&mut self) -> &mut PgConnection {
        &mut self.tx
    }

    /// Acumula um evento de auditoria, gravado no commit com a versão desta transação.
    ///
    /// Modifica só a instância; nada vai ao banco antes do commit.
    ///
    /// # Arguments
    /// * `entry` - Evento a gravar.
    pub fn audit(&mut self, entry: AuditEntry) {
        self.entries.push(entry);
    }

    /// Grava a auditoria, notifica as cópias da gestão e efetiva a transação. Toda versão
    /// publicada tem ao menos um evento.
    ///
    /// Insere os eventos acumulados em `audit_log` com a versão da transação, emite
    /// `pg_notify` em [`CONFIG_CHANNEL`] com a versão (entregue pelo banco só se o commit
    /// acontecer) e faz o commit. Consome a instância.
    ///
    /// # Returns
    /// A versão de configuração publicada.
    ///
    /// # Errors
    /// [`sqlx::Error::Protocol`] quando nenhum evento foi acumulado com
    /// [`ConfigTx::audit`]; a transação é desfeita e a versão não avança. Erro do banco;
    /// a transação inteira é desfeita e a versão não avança.
    pub async fn commit(mut self) -> Result<i64, sqlx::Error> {
        if self.entries.is_empty() {
            return Err(sqlx::Error::Protocol(
                "transação de configuração sem evento de auditoria".to_owned(),
            ));
        }
        audit::record(&mut self.tx, &self.actor, Some(self.version), &self.entries).await?;
        sqlx::query("SELECT pg_notify($1, $2)")
            .bind(CONFIG_CHANNEL)
            .bind(self.version.to_string())
            .execute(&mut *self.tx)
            .await?;
        self.tx.commit().await?;
        Ok(self.version)
    }
}

/// Parâmetros de paginação como chegam na query string.
#[derive(Debug, Default, Deserialize)]
pub struct PageQuery {
    /// Tamanho da página; ausente usa [`DEFAULT_PAGE_LIMIT`].
    pub limit: Option<u32>,
    /// Cursor devolvido em `next_cursor` pela página anterior; ausente começa do início.
    pub cursor: Option<String>,
}

/// Parâmetros de paginação validados.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PageParams {
    /// Tamanho da página, de 1 a [`MAX_PAGE_LIMIT`].
    pub limit: i64,
    /// Chave de ordenação do último item da página anterior; `None` na primeira página.
    pub after: Option<String>,
}

impl PageQuery {
    /// Valida os parâmetros e decodifica o cursor.
    ///
    /// Não modifica a instância.
    ///
    /// # Returns
    /// Os parâmetros com `limit` entre 1 e [`MAX_PAGE_LIMIT`].
    ///
    /// # Errors
    /// [`ApiError::Validation`] no campo `cursor` se ele não foi emitido por [`Page`].
    pub fn resolve(&self) -> Result<PageParams, ApiError> {
        let limit = self
            .limit
            .unwrap_or(DEFAULT_PAGE_LIMIT)
            .clamp(1, MAX_PAGE_LIMIT);
        let after = match &self.cursor {
            None => None,
            Some(cursor) => Some(
                URL_SAFE_NO_PAD
                    .decode(cursor)
                    .ok()
                    .and_then(|bytes| String::from_utf8(bytes).ok())
                    .ok_or_else(|| ApiError::field("cursor", "cursor inválido"))?,
            ),
        };
        Ok(PageParams {
            limit: i64::from(limit),
            after,
        })
    }
}

impl PageParams {
    /// Quantidade de linhas a pedir ao banco: uma a mais que a página, para saber se há
    /// próxima. Não modifica a instância.
    ///
    /// # Returns
    /// `limit + 1`.
    pub fn fetch_limit(&self) -> i64 {
        self.limit + 1
    }
}

/// Uma página de uma listagem.
#[derive(Debug, Serialize)]
pub struct Page<T> {
    /// Itens da página, na ordem da listagem.
    pub items: Vec<T>,
    /// Cursor da próxima página; `None` quando esta é a última.
    pub next_cursor: Option<String>,
}

impl<T> Page<T> {
    /// Monta a página a partir das linhas lidas com [`PageParams::fetch_limit`].
    ///
    /// Consome `rows`; não modifica `params`.
    ///
    /// # Arguments
    /// * `rows` - Linhas na ordem da listagem, no máximo `limit + 1`.
    /// * `params` - Parâmetros usados na consulta.
    /// * `key` - Extrai de um item a chave de ordenação usada como cursor.
    ///
    /// # Returns
    /// Os primeiros `limit` itens; `next_cursor` presente quando veio a linha extra.
    pub fn from_rows(mut rows: Vec<T>, params: &PageParams, key: impl Fn(&T) -> String) -> Self {
        let limit = usize::try_from(params.limit).unwrap_or(usize::MAX);
        let has_more = rows.len() > limit;
        rows.truncate(limit);
        let next_cursor = if has_more {
            rows.last().map(|last| URL_SAFE_NO_PAD.encode(key(last)))
        } else {
            None
        };
        Self {
            items: rows,
            next_cursor,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn limit_defaults_and_is_clamped() {
        assert_eq!(PageQuery::default().resolve().unwrap().limit, 50);
        let big = PageQuery {
            limit: Some(9999),
            cursor: None,
        };
        assert_eq!(big.resolve().unwrap().limit, 200);
        let zero = PageQuery {
            limit: Some(0),
            cursor: None,
        };
        assert_eq!(zero.resolve().unwrap().limit, 1);
    }

    #[test]
    fn cursor_round_trips_and_garbage_is_rejected() {
        let params = PageParams {
            limit: 2,
            after: None,
        };
        let page = Page::from_rows(vec!["a", "b", "c"], &params, |s| (*s).to_owned());
        assert_eq!(page.items, vec!["a", "b"]);
        let query = PageQuery {
            limit: Some(2),
            cursor: page.next_cursor,
        };
        assert_eq!(query.resolve().unwrap().after.as_deref(), Some("b"));

        let last = Page::from_rows(vec!["c"], &params, |s| (*s).to_owned());
        assert!(last.next_cursor.is_none());

        let bad = PageQuery {
            limit: None,
            cursor: Some("***".to_owned()),
        };
        assert_eq!(bad.resolve().unwrap_err().code(), "validation");
    }
}

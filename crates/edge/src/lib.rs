//! Instância Pingora do servidor de gestão: aplica o snapshot de configuração publicado
//! pela gestão e reporta o próprio estado.

pub mod access;
pub mod admin;
pub mod config;
pub mod discovery;
pub mod metrics;
pub mod pools;
pub mod proxy;
pub mod state;
pub mod streams;
pub mod sync;
pub mod tls;
pub mod traffic;
pub mod tunnels;

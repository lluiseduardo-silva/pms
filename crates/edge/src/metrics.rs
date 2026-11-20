//! Métricas da instância, expostas em `/metrics`.

use prometheus::{IntCounter, IntCounterVec, IntGauge, Opts, Registry};

/// Rótulo de `host` usado quando a requisição não casa com nenhum host cadastrado.
pub const UNKNOWN_HOST: &str = "_desconhecido";

/// Métricas da instância.
///
/// Clonar devolve outra referência às mesmas séries.
#[derive(Clone)]
pub struct Metrics {
    requests: IntCounterVec,
    config_version: IntGauge,
    apply_errors: IntGauge,
    stream_bind_errors: IntGauge,
    snapshots_rejected: IntCounter,
    tls_fallback: IntCounter,
}

impl Metrics {
    /// Cria as métricas e as registra.
    ///
    /// Modifica `registry`: acrescenta `pms_edge_requests_total{host,class}`,
    /// `pms_edge_config_version`, `pms_edge_apply_errors`,
    /// `pms_edge_stream_bind_errors`, `pms_edge_snapshots_rejected_total` e
    /// `pms_edge_tls_fallback_total`. Se um registro falhar, os anteriores permanecem.
    ///
    /// # Arguments
    /// * `registry` - Registro que o endpoint `/metrics` expõe.
    ///
    /// # Errors
    /// [`prometheus::Error`] se alguma das métricas já estiver registrada em `registry`.
    pub fn register(registry: &Registry) -> prometheus::Result<Self> {
        let requests = IntCounterVec::new(
            Opts::new(
                "pms_edge_requests_total",
                "Requisições HTTP atendidas, por host e classe de status",
            ),
            &["host", "class"],
        )?;
        let config_version = IntGauge::new(
            "pms_edge_config_version",
            "Versão do snapshot de configuração em uso",
        )?;
        let apply_errors = IntGauge::new(
            "pms_edge_apply_errors",
            "Problemas ao aplicar o snapshot de configuração em uso",
        )?;
        let stream_bind_errors = IntGauge::new(
            "pms_edge_stream_bind_errors",
            "Streams cuja porta não pôde ser aberta",
        )?;
        let snapshots_rejected = IntCounter::new(
            "pms_edge_snapshots_rejected_total",
            "Snapshots recusados por formato não suportado",
        )?;
        let tls_fallback = IntCounter::new(
            "pms_edge_tls_fallback_total",
            "Handshakes atendidos com o certificado padrão",
        )?;
        registry.register(Box::new(requests.clone()))?;
        registry.register(Box::new(config_version.clone()))?;
        registry.register(Box::new(apply_errors.clone()))?;
        registry.register(Box::new(stream_bind_errors.clone()))?;
        registry.register(Box::new(snapshots_rejected.clone()))?;
        registry.register(Box::new(tls_fallback.clone()))?;
        Ok(Metrics {
            requests,
            config_version,
            apply_errors,
            stream_bind_errors,
            snapshots_rejected,
            tls_fallback,
        })
    }

    /// Conta uma requisição HTTP encerrada.
    ///
    /// Modifica o contador `pms_edge_requests_total`.
    ///
    /// # Arguments
    /// * `host` - Rótulo do host: o primeiro domínio do host cadastrado ou
    ///   [`UNKNOWN_HOST`].
    /// * `status` - Código de status enviado ao cliente; `None` quando a requisição
    ///   terminou sem resposta.
    pub fn observe_request(&self, host: &str, status: Option<u16>) {
        let class = match status {
            Some(100..=199) => "1xx",
            Some(200..=299) => "2xx",
            Some(300..=399) => "3xx",
            Some(400..=499) => "4xx",
            Some(_) => "5xx",
            None => "sem_resposta",
        };
        self.requests.with_label_values(&[host, class]).inc();
    }

    /// Registra a versão de configuração em uso e quantos problemas ela tem.
    ///
    /// Modifica `pms_edge_config_version` e `pms_edge_apply_errors`.
    ///
    /// # Arguments
    /// * `version` - Versão do snapshot em uso.
    /// * `apply_errors` - Tamanho de `apply_errors` do relatório de estado.
    pub fn set_config(&self, version: i64, apply_errors: usize) {
        self.config_version.set(version);
        self.apply_errors
            .set(i64::try_from(apply_errors).unwrap_or(i64::MAX));
    }

    /// Registra quantos streams estão com a porta fechada por erro.
    ///
    /// Modifica `pms_edge_stream_bind_errors`.
    ///
    /// # Arguments
    /// * `count` - Número de streams cuja porta não abriu.
    pub fn set_stream_bind_errors(&self, count: usize) {
        self.stream_bind_errors
            .set(i64::try_from(count).unwrap_or(i64::MAX));
    }

    /// Conta um snapshot recusado por ter formato mais novo do que a instância entende.
    ///
    /// Modifica o contador `pms_edge_snapshots_rejected_total`.
    pub fn inc_snapshot_rejected(&self) {
        self.snapshots_rejected.inc();
    }

    /// Conta um handshake TLS atendido com o certificado padrão da instância.
    ///
    /// Modifica o contador `pms_edge_tls_fallback_total`.
    pub fn inc_tls_fallback(&self) {
        self.tls_fallback.inc();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Devolve o texto de exposição de tudo o que está em `registry`.
    ///
    /// Não modifica `registry`.
    fn exposition(registry: &Registry) -> String {
        prometheus::TextEncoder::new()
            .encode_to_string(&registry.gather())
            .unwrap()
    }

    #[test]
    fn contadores_novos_somam_um_por_chamada() {
        let registry = Registry::new();
        let metrics = Metrics::register(&registry).unwrap();
        metrics.inc_snapshot_rejected();
        metrics.inc_tls_fallback();
        let text = exposition(&registry);
        let lines: Vec<&str> = text.lines().collect();
        assert!(
            lines.contains(&"pms_edge_snapshots_rejected_total 1"),
            "{text}"
        );
        assert!(lines.contains(&"pms_edge_tls_fallback_total 1"), "{text}");
    }
}

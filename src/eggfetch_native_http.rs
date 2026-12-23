//! Native NSE HTTP execution via eggfetch-core (eggstack transport alignment).

use std::collections::HashMap;
use std::sync::Mutex;

use eggfetch_core::{Client, ClientBuilder, Timeout};
use http::Method;
use tokio::runtime::Handle;

use crate::providers::{NseHttpError, NseHttpMethod, NseHttpRequest, NseHttpResponse};

/// Eggfetch-backed native HTTP (replaces reqwest in the allow-listed provider zone).
pub struct EggfetchNativeHttp {
    clients: Mutex<HashMap<(bool, u64, u64), Client>>,
}

impl EggfetchNativeHttp {
    pub fn new() -> Self {
        Self {
            clients: Mutex::new(HashMap::new()),
        }
    }

    pub fn request(&self, req: &NseHttpRequest) -> Result<NseHttpResponse, NseHttpError> {
        let client = self.client_for(req)?;
        let req = req.clone();
        tokio::task::block_in_place(|| {
            Handle::current()
                .block_on(async move { execute_with_client(&client, &req).await })
        })
    }

    fn client_for(&self, req: &NseHttpRequest) -> Result<Client, NseHttpError> {
        let key = (
            req.insecure_tls,
            req.timeout.as_secs(),
            req.connect_timeout.as_secs(),
        );
        let mut clients = self
            .clients
            .lock()
            .map_err(|e| NseHttpError::Request(format!("HTTP client cache lock failed: {e}")))?;
        if let Some(client) = clients.get(&key) {
            return Ok(client.clone());
        }
        crate::install_tls_provider();
        let mut builder = ClientBuilder::new();
        let total = Timeout::total(req.timeout.max(std::time::Duration::from_secs(1)));
        builder = builder.timeout(total);
        if req.insecure_tls {
            let tls = eggfetch_core::tls::TlsConfig::builder()
                .danger_accept_invalid_certs(true)
                .build();
            builder = builder.tls_config(tls);
        }
        let client = builder
            .build()
            .map_err(|e| NseHttpError::Request(format!("eggfetch client build failed: {e}")))?;
        clients.insert(key, client.clone());
        Ok(client)
    }
}

impl Default for EggfetchNativeHttp {
    fn default() -> Self {
        Self::new()
    }
}

async fn execute_with_client(
    client: &Client,
    req: &NseHttpRequest,
) -> Result<NseHttpResponse, NseHttpError> {
    let method = http_method(req.method)?;
    let mut builder = client
        .request(method, &req.url)
        .map_err(|e| NseHttpError::Request(e.to_string()))?;
    for (name, value) in &req.headers {
        builder = builder.header(name, value);
    }
    if !req.body.is_empty() {
        builder = builder.bytes(req.body.clone());
    }
    let resp = builder
        .send()
        .await
        .map_err(map_eggfetch_error)?;
    let status = resp.status().as_u16();
    let version = format!("{:?}", resp.version());
    let final_url = resp.url().to_string();
    let headers: Vec<(String, String)> = resp
        .headers()
        .iter()
        .filter_map(|(k, v)| {
            v.to_str()
                .ok()
                .map(|s| (k.as_str().to_string(), s.to_string()))
        })
        .collect();
    let body = resp
        .bytes()
        .await
        .map_err(map_eggfetch_error)?;
    Ok(NseHttpResponse {
        status,
        version,
        final_url,
        headers,
        body: body.to_vec(),
    })
}

fn http_method(method: NseHttpMethod) -> Result<Method, NseHttpError> {
    Method::from_bytes(method.as_str().as_bytes())
        .map_err(|_| NseHttpError::Request(format!("invalid method {}", method.as_str())))
}

fn map_eggfetch_error(e: eggfetch_core::Error) -> NseHttpError {
    let msg = e.to_string();
    if msg.to_ascii_lowercase().contains("timeout") {
        NseHttpError::Timeout
    } else if msg.to_ascii_lowercase().contains("connect") {
        NseHttpError::Connection(msg)
    } else {
        NseHttpError::Request(msg)
    }
}
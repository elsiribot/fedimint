//! A record of every request the embedded client sends to the guardians and
//! of what each guardian answered.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Instant;

use fedimint_api_client::api::global_api::with_request_hook::{
    ApiRequestHook, DynIRawFederationApi,
};
use fedimint_api_client::api::{DynModuleApi, IModuleFederationApi, IRawFederationApi};
use fedimint_connectors::{DynGuaridianConnection, PeerStatus, ServerResult};
use fedimint_core::core::ModuleInstanceId;
use fedimint_core::module::ApiRequestErased;
use fedimint_core::{PeerId, apply, async_trait_maybe_send};
use futures::stream::BoxStream;
use serde::Serialize;
use serde_json::Value;

/// How many requests are kept before the oldest are dropped.
const MAX_ENTRIES: usize = 4000;

/// Responses larger than this are cut off, since a session outcome can run
/// into megabytes.
const MAX_RESPONSE_CHARS: usize = 60_000;

/// What made the client send a request.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Source {
    /// The page reading state, which it does every few seconds.
    Page,
    /// Something the user did: joining, withdrawing.
    Action,
    /// The client's own background work: scanning for deposits, claiming
    /// them, driving its state machines.
    Client,
}

tokio::task_local! {
    /// Set while serving one of our own HTTP requests, so that the requests
    /// the client sends on its behalf can be told apart from the client's
    /// background work.
    pub static SOURCE: Source;
}

#[derive(Clone, Debug, Serialize)]
pub struct ApiLogEntry {
    pub seq: u64,
    pub source: Source,
    /// Milliseconds since the unix epoch at which the request was sent.
    pub time_ms: u64,
    /// The module instance the request is addressed to, or `None` for the
    /// federation's core API.
    pub module: Option<ModuleInstanceId>,
    pub method: String,
    pub peer: PeerId,
    pub params: Value,
    pub duration_ms: u64,
    pub response: Option<Value>,
    /// Size of the JSON encoded response.
    pub response_chars: usize,
    /// Whether the response shown was cut off.
    pub truncated: bool,
    pub error: Option<String>,
}

#[derive(Debug, Default)]
pub struct ApiLog {
    entries: Mutex<VecDeque<ApiLogEntry>>,
    next_seq: AtomicU64,
}

impl ApiLog {
    fn record(&self, mut entry: ApiLogEntry) {
        entry.seq = self.next_seq.fetch_add(1, Ordering::Relaxed);

        let mut entries = self.entries.lock().expect("Lock is not poisoned");

        if entries.len() == MAX_ENTRIES {
            entries.pop_front();
        }

        entries.push_back(entry);
    }

    /// The entries recorded after the given sequence number, oldest first,
    /// along with the sequence number the next entry will get.
    pub fn since(&self, after: Option<u64>, limit: usize) -> (Vec<ApiLogEntry>, u64) {
        let entries = self.entries.lock().expect("Lock is not poisoned");

        let mut selected = entries
            .iter()
            .rev()
            .take_while(|entry| after.is_none_or(|after| after < entry.seq))
            .take(limit)
            .cloned()
            .collect::<Vec<ApiLogEntry>>();

        selected.reverse();

        (selected, self.next_seq.load(Ordering::Relaxed))
    }

    /// A hook wrapping the client's federation API such that every request
    /// is recorded.
    pub fn hook(self: &Arc<Self>) -> ApiRequestHook {
        let log = self.clone();

        Arc::new(move |inner| {
            Box::new(LoggingApi {
                inner: Inner::Global(inner),
                module: None,
                log: log.clone(),
            })
        })
    }
}

#[derive(Debug)]
enum Inner {
    Global(DynIRawFederationApi),
    Module(DynModuleApi),
}

#[derive(Debug)]
struct LoggingApi {
    inner: Inner,
    module: Option<ModuleInstanceId>,
    log: Arc<ApiLog>,
}

impl LoggingApi {
    fn api(&self) -> &dyn IRawFederationApi {
        match &self.inner {
            Inner::Global(api) => api.as_ref(),
            Inner::Module(api) => {
                let api: &dyn IModuleFederationApi = &**api;

                api
            }
        }
    }
}

impl IModuleFederationApi for LoggingApi {}

#[apply(async_trait_maybe_send!)]
impl IRawFederationApi for LoggingApi {
    fn all_peers(&self) -> &BTreeSet<PeerId> {
        self.api().all_peers()
    }

    fn self_peer(&self) -> Option<PeerId> {
        self.api().self_peer()
    }

    fn with_module(&self, id: ModuleInstanceId) -> DynModuleApi {
        LoggingApi {
            inner: Inner::Module(self.api().with_module(id)),
            module: Some(id),
            log: self.log.clone(),
        }
        .into()
    }

    async fn request_raw(
        &self,
        peer_id: PeerId,
        method: &str,
        params: &ApiRequestErased,
    ) -> ServerResult<Value> {
        let time_ms = u64::try_from(fedimint_core::time::duration_since_epoch().as_millis())
            .unwrap_or(u64::MAX);

        let started = Instant::now();

        let result = self.api().request_raw(peer_id, method, params).await;

        let (response, response_chars, truncated, error) = match &result {
            Ok(response) => {
                let encoded = response.to_string();

                if encoded.len() <= MAX_RESPONSE_CHARS {
                    (Some(response.clone()), encoded.len(), false, None)
                } else {
                    let head = encoded.chars().take(MAX_RESPONSE_CHARS).collect::<String>();

                    (Some(Value::String(head)), encoded.len(), true, None)
                }
            }
            Err(error) => (None, 0, false, Some(error.to_string())),
        };

        self.log.record(ApiLogEntry {
            seq: 0,
            source: SOURCE.try_with(|source| *source).unwrap_or(Source::Client),
            time_ms,
            module: self.module,
            method: method.to_owned(),
            peer: peer_id,
            params: params.params.clone(),
            duration_ms: u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
            response,
            response_chars,
            truncated,
            error,
        });

        result
    }

    fn connection_status_stream(&self) -> BoxStream<'static, BTreeMap<PeerId, PeerStatus>> {
        self.api().connection_status_stream()
    }

    async fn wait_for_initialized_connections(&self) {
        self.api().wait_for_initialized_connections().await;
    }

    async fn get_peer_connection(&self, peer_id: PeerId) -> ServerResult<DynGuaridianConnection> {
        self.api().get_peer_connection(peer_id).await
    }
}

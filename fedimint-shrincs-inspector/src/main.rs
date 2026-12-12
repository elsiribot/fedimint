//! A local web wallet and federation inspector for federations whose
//! walletv2 module is secured by SHRINCS hash-based signatures.
//!
//! The server embeds a regular fedimint client and exposes it, along with a
//! read-only view of the federation's wallet state, as a small JSON API that
//! a static page renders. It is meant for protocol developers: every step of
//! a deposit or withdrawal shows what is sent to the guardians and what
//! comes back.
//!
//! The API is unauthenticated and controls the embedded wallet, so the
//! server binds to the loopback interface by default and refuses requests
//! that a web page from another origin could have triggered.

mod api_log;
mod bitcoind;
mod client;
mod inspect;
mod script;
mod sessions;
mod wallet;

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;

use axum::extract::{Request, State};
use axum::http::{StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::{Html, IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use bitcoin::Txid;
use clap::Parser;
use fedimint_client::ClientHandleArc;
use fedimint_core::core::OperationId;
use fedimint_core::util::SafeUrl;
use fedimint_logging::TracingSetup;
use fedimint_walletv2_common::shrincs::ShrincsTxInfo;
use serde_json::json;
use tokio::net::TcpListener;
use tokio::sync::{Mutex, RwLock};
use tracing::{info, warn};

use crate::api_log::{ApiLog, SOURCE, Source};
use crate::bitcoind::Bitcoind;
use crate::sessions::SessionIndex;

const LOG_INSPECTOR: &str = "fm::shrincs_inspector";

#[derive(Debug, Parser)]
struct Opts {
    /// Address to serve the UI on. The API is unauthenticated and controls
    /// the embedded wallet, so keep this on the loopback interface.
    #[arg(long, env = "FM_INSPECTOR_BIND", default_value = "127.0.0.1:8480")]
    bind: SocketAddr,

    /// Directory holding the embedded client's database.
    #[arg(long, env = "FM_INSPECTOR_DATA_DIR")]
    data_dir: PathBuf,

    /// Join this federation on startup unless the client has already joined
    /// one.
    #[arg(long, env = "FM_INSPECTOR_INVITE_CODE")]
    invite_code: Option<String>,

    /// RPC URL of a regtest bitcoind with a loaded wallet. Enables the dev
    /// panel that mines blocks and funds deposit addresses.
    #[arg(long, env = "FM_INSPECTOR_BITCOIND_URL")]
    bitcoind_url: Option<SafeUrl>,
}

pub struct AppState {
    data_dir: PathBuf,
    bind: SocketAddr,
    client: RwLock<Option<ClientHandleArc>>,
    api_log: Arc<ApiLog>,
    bitcoind: Option<Bitcoind>,
    sessions: Mutex<SessionIndex>,
    /// Federation transactions that are final and will not change anymore.
    final_txs: Mutex<BTreeMap<Txid, ShrincsTxInfo>>,
    /// Final states of wallet operations, which never change either.
    final_operations: Mutex<BTreeMap<OperationId, serde_json::Value>>,
}

impl AppState {
    pub async fn client(&self) -> Result<ClientHandleArc, AppError> {
        self.client
            .read()
            .await
            .clone()
            .ok_or_else(|| AppError::new(StatusCode::CONFLICT, "Not joined to a federation yet"))
    }
}

/// An error rendered as a JSON object with an `error` field.
#[derive(Debug)]
pub struct AppError {
    status: StatusCode,
    message: String,
}

impl AppError {
    pub fn new(status: StatusCode, message: impl Into<String>) -> Self {
        Self {
            status,
            message: message.into(),
        }
    }

    pub fn bad_request(message: impl Into<String>) -> Self {
        Self::new(StatusCode::BAD_REQUEST, message)
    }
}

impl<E: Into<anyhow::Error>> From<E> for AppError {
    fn from(error: E) -> Self {
        Self::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("{:#}", error.into()),
        )
    }
}

impl IntoResponse for AppError {
    fn into_response(self) -> Response {
        (self.status, Json(json!({ "error": self.message }))).into_response()
    }
}

pub type AppResult = Result<Json<serde_json::Value>, AppError>;

/// Whether a `Host` or `Origin` authority names this server on the loopback
/// interface or on the address it is bound to.
fn is_own_authority(authority: &str, bind: SocketAddr) -> bool {
    let host = authority
        .rsplit_once(':')
        .filter(|(_, port)| port.chars().all(|c| c.is_ascii_digit()))
        .map_or(authority, |(host, _)| host);

    let host = host.trim_start_matches('[').trim_end_matches(']');

    host == "localhost"
        || host
            .parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.is_loopback() || ip == bind.ip())
}

/// The API has no authentication, so a page from any other origin must not
/// be able to drive it through the user's browser. Requests naming a foreign
/// origin are refused, and so are requests for a host name that is not ours,
/// which is what a DNS rebinding attack would send.
async fn same_origin_only(
    State(state): State<Arc<AppState>>,
    request: Request,
    next: Next,
) -> Response {
    let host_ok = header_authority(&request, &header::HOST)
        .is_some_and(|host| is_own_authority(&host, state.bind));

    let origin_ok = header_authority(&request, &header::ORIGIN)
        .is_none_or(|origin| is_own_authority(&origin, state.bind));

    if !host_ok || !origin_ok {
        return AppError::new(StatusCode::FORBIDDEN, "Cross-origin requests are refused")
            .into_response();
    }

    // Reads are the page polling, everything else is the user acting.
    let source = if request.method() == axum::http::Method::GET {
        Source::Page
    } else {
        Source::Action
    };

    SOURCE.scope(source, next.run(request)).await
}

fn header_authority(request: &Request, name: &header::HeaderName) -> Option<String> {
    let value = request.headers().get(name)?.to_str().ok()?;

    Some(
        value
            .trim_start_matches("http://")
            .trim_start_matches("https://")
            .to_owned(),
    )
}

async fn index() -> Html<&'static str> {
    Html(include_str!("../static/index.html"))
}

async fn script() -> impl IntoResponse {
    (
        [(header::CONTENT_TYPE, "text/javascript; charset=utf-8")],
        include_str!("../static/app.js"),
    )
}

async fn style() -> impl IntoResponse {
    (
        [(header::CONTENT_TYPE, "text/css; charset=utf-8")],
        include_str!("../static/style.css"),
    )
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    TracingSetup::default().init()?;

    let opts = Opts::parse();

    if !opts.bind.ip().is_loopback() {
        warn!(
            target: LOG_INSPECTOR,
            bind = %opts.bind,
            "The inspector's API is unauthenticated and controls its wallet, do not expose it"
        );
    }

    tokio::fs::create_dir_all(&opts.data_dir).await?;

    let state = Arc::new(AppState {
        data_dir: opts.data_dir,
        bind: opts.bind,
        client: RwLock::new(None),
        api_log: Arc::new(ApiLog::default()),
        bitcoind: opts.bitcoind_url.map(Bitcoind::new),
        sessions: Mutex::new(SessionIndex::default()),
        final_txs: Mutex::new(BTreeMap::new()),
        final_operations: Mutex::new(BTreeMap::new()),
    });

    client::open_or_join(&state, opts.invite_code.as_deref()).await?;

    let app = Router::new()
        .route("/", get(index))
        .route("/app.js", get(script))
        .route("/style.css", get(style))
        .route("/api/status", get(wallet::status))
        .route("/api/join", post(wallet::join))
        .route("/api/addresses", get(wallet::addresses))
        .route("/api/deposits", get(wallet::deposits))
        .route("/api/operations", get(wallet::operations))
        .route("/api/withdraw/quote", post(wallet::withdraw_quote))
        .route("/api/withdraw", post(wallet::withdraw))
        .route("/api/dev/info", get(wallet::dev_info))
        .route("/api/dev/mine", post(wallet::dev_mine))
        .route("/api/dev/send", post(wallet::dev_send))
        .route("/api/config", get(inspect::config))
        .route("/api/epochs", get(inspect::epochs))
        .route("/api/txs", get(inspect::txs))
        .route("/api/tx/{txid}", get(inspect::tx))
        .route("/api/log", get(inspect::log))
        .route("/api/sessions", get(sessions::sessions))
        .route("/api/fedimint_tx/{txid}", get(sessions::fedimint_tx))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            same_origin_only,
        ))
        .with_state(state);

    info!(target: LOG_INSPECTOR, bind = %opts.bind, "Serving the inspector");

    let listener = TcpListener::bind(opts.bind).await?;

    axum::serve(listener, app).await?;

    Ok(())
}

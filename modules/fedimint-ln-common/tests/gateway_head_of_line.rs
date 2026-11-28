//! A gateway answers the requests of one iroh connection one after another.
//! These tests pin down that a long-running request must therefore not share
//! the pooled connection with quick ones.

use std::net::{Ipv4Addr, SocketAddrV4};
use std::time::Duration;

use fedimint_connectors::ConnectorRegistry;
use fedimint_core::envs::FM_GW_IROH_CONNECT_OVERRIDES_PLAIN_ENV;
use fedimint_core::module::{FEDIMINT_GATEWAY_ALPN, IrohGatewayRequest, IrohGatewayResponse};
use fedimint_core::util::SafeUrl;
use fedimint_ln_common::client::GatewayApi;
use iroh::endpoint::Incoming;
use iroh::{Endpoint, RelayMode};
use reqwest::Method;
use serde_json::{Value, json};

const SLOW: &str = "/slow";
const FAST: &str = "/fast";

/// Mirrors the gateway's request loop: the next request of a connection is
/// only accepted once the previous one was answered.
async fn serve_connection(incoming: Incoming) -> anyhow::Result<()> {
    let connection = incoming.accept()?.await?;
    while let Ok((mut send, mut recv)) = connection.accept_bi().await {
        let request = recv.read_to_end(100_000).await?;
        let request = serde_json::from_slice::<IrohGatewayRequest>(&request)?;

        if request.route == SLOW {
            std::future::pending::<()>().await;
        }

        let response = serde_json::to_vec(&IrohGatewayResponse {
            status: 200,
            body: json!("ok"),
        })?;
        send.write_all(&response).await?;
        send.finish()?;
    }
    Ok(())
}

async fn fast_request(api: &GatewayApi, url: &SafeUrl) -> Option<Value> {
    tokio::time::timeout(
        Duration::from_secs(5),
        api.request::<(), Value>(url, Method::POST, FAST, None),
    )
    .await
    .ok()
    .map(|response| response.expect("fast request succeeds"))
}

#[tokio::test(flavor = "multi_thread")]
async fn dedicated_request_does_not_block_the_pooled_connection() {
    let gateway = Endpoint::builder()
        .alpns(vec![FEDIMINT_GATEWAY_ALPN.to_vec()])
        .relay_mode(RelayMode::Disabled)
        .bind_addr_v4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0))
        .bind()
        .await
        .expect("gateway endpoint binds");
    let node_id = gateway.node_id();
    let (address, _) = gateway.bound_sockets();

    tokio::spawn(async move {
        while let Some(incoming) = gateway.accept().await {
            tokio::spawn(serve_connection(incoming));
        }
    });

    // SAFETY: this is the only test in this binary, and no other thread reads
    // the environment before the connectors are bound below.
    unsafe {
        std::env::set_var(
            FM_GW_IROH_CONNECT_OVERRIDES_PLAIN_ENV,
            format!("{node_id}={address}"),
        );
    }
    let url = SafeUrl::parse(&format!("iroh://{node_id}")).expect("valid gateway url");

    // A long-running request on its own connection leaves the pooled one free.
    let api = GatewayApi::new(
        None,
        ConnectorRegistry::build_from_testing_defaults()
            .bind()
            .await,
    );
    let slow_api = api.clone();
    let slow_url = url.clone();
    tokio::spawn(async move {
        slow_api
            .request_dedicated::<(), Value>(&slow_url, Method::POST, SLOW, None)
            .await
    });
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(fast_request(&api, &url).await, Some(json!("ok")));

    // The same request over the pooled connection starves the quick one.
    let slow_api = api.clone();
    let slow_url = url.clone();
    tokio::spawn(async move {
        slow_api
            .request::<(), Value>(&slow_url, Method::POST, SLOW, None)
            .await
    });
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(fast_request(&api, &url).await, None);
}

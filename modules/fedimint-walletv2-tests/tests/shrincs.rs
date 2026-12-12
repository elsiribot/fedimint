//! Tests of a federation wallet secured by SHRINCS hash-based signatures.
//!
//! The guardians use trees of only sixteen one-time keys, so that the tests
//! run into key rotation and exhaust a key epoch within a few transactions.

use std::sync::Arc;
use std::time::Duration;

use bitcoin::{Address, Amount};
use fedimint_client::ClientHandleArc;
use fedimint_core::core::Account;
use fedimint_core::task::sleep_in_test;
use fedimint_dummy_client::DummyClientInit;
use fedimint_dummy_server::DummyInit;
use fedimint_testing::btc::BitcoinTest;
use fedimint_testing::fixtures::Fixtures;
use fedimint_walletv2_client::{FinalSendOperationState, WalletClientInit, WalletClientModule};
use fedimint_walletv2_common::config::WalletDescriptor;
use fedimint_walletv2_common::shrincs::{STATELESS_SIGNATURE_SIZE, is_p2mr};
use fedimint_walletv2_server::envs::FM_WALLETV2_SHRINCS_TREE_DEPTH_ENV;
use fedimint_walletv2_server::{BLOCK_COUNT_VOTE_DELAY, CONFIRMATION_FINALITY_DELAY, WalletInit};
use tracing::info;

/// Every guardian key can issue sixteen compact signatures.
const TREE_DEPTH: u8 = 4;

/// The federation moves on to the next key epoch after eight signatures.
const ROTATION_THRESHOLD: u64 = 8;

fn fixtures() -> Fixtures {
    // SAFETY: Every test in this binary sets the variable to the same value
    // before anything reads it.
    unsafe {
        std::env::set_var(FM_WALLETV2_SHRINCS_TREE_DEPTH_ENV, TREE_DEPTH.to_string());
    }

    Fixtures::new_primary(DummyClientInit, DummyInit).with_module(WalletClientInit, WalletInit)
}

fn wallet(client: &ClientHandleArc) -> anyhow::Result<WalletClientModule> {
    let module = client.get_first_module::<WalletClientModule>()?;

    Ok(WalletClientModule::clone(&module))
}

async fn await_consensus_block_count(
    client: &ClientHandleArc,
    block_count: u64,
) -> anyhow::Result<()> {
    while wallet(client)?.block_count().await? < block_count {
        sleep_in_test(
            format!("Waiting for consensus to reach block count {block_count}"),
            Duration::from_secs(1),
        )
        .await;
    }

    Ok(())
}

/// Mine enough blocks for everything broadcast so far to become final in the
/// eyes of the federation.
async fn await_finality_delay(
    client: &ClientHandleArc,
    bitcoin: &Arc<dyn BitcoinTest>,
) -> anyhow::Result<()> {
    let current_consensus = wallet(client)?.block_count().await?;

    bitcoin.mine_blocks(BLOCK_COUNT_VOTE_DELAY).await;

    await_consensus_block_count(client, current_consensus + CONFIRMATION_FINALITY_DELAY).await
}

async fn await_pending_txs_confirmed(
    client: &ClientHandleArc,
    bitcoin: &Arc<dyn BitcoinTest>,
) -> anyhow::Result<()> {
    while !wallet(client)?.pending_tx_chain().await?.is_empty() {
        await_finality_delay(client, bitcoin).await?;
    }

    Ok(())
}

/// Deposit one bitcoin to the address and wait until the federation has
/// claimed it.
async fn deposit(
    client: &ClientHandleArc,
    bitcoin: &Arc<dyn BitcoinTest>,
    address: &Address,
) -> anyhow::Result<()> {
    let total_value = wallet(client)?.total_value().await?;

    bitcoin
        .send_and_mine_block(address, Amount::from_int_btc(1))
        .await;

    await_finality_delay(client, bitcoin).await?;

    while wallet(client)?.total_value().await? < total_value + Amount::from_sat(99_000_000) {
        sleep_in_test(
            "Waiting for the deposit to be claimed",
            Duration::from_secs(1),
        )
        .await;
    }

    await_pending_txs_confirmed(client, bitcoin).await
}

async fn send(client: &ClientHandleArc, bitcoin: &Arc<dyn BitcoinTest>) -> anyhow::Result<()> {
    let operation = wallet(client)?
        .send(
            Account::Primary,
            bitcoin.get_new_address().await.as_unchecked().clone(),
            Amount::from_sat(100_000),
            None,
            serde_json::Value::Null,
        )
        .await?;

    let state = wallet(client)?
        .await_final_send_operation_state(operation)
        .await?;

    assert!(matches!(state, FinalSendOperationState::Success(_)));

    await_pending_txs_confirmed(client, bitcoin).await
}

async fn await_active_epoch(client: &ClientHandleArc, epoch: u64) -> anyhow::Result<()> {
    while wallet(client)?.shrincs_key_sets().await?.active_epoch < epoch {
        sleep_in_test(
            format!("Waiting for the federation to rotate to key epoch {epoch}"),
            Duration::from_secs(1),
        )
        .await;
    }

    Ok(())
}

/// Wait for the client to hand out an address committing to the keys of
/// the given epoch, which it does once it has learned that the federation
/// rotated to it.
async fn await_address_of_epoch(client: &ClientHandleArc, epoch: u64) -> anyhow::Result<Address> {
    loop {
        let address = wallet(client)?.receive(Account::Primary).await?;

        if wallet(client)?.address_key_epoch(&address).await == Some(epoch) {
            return Ok(address);
        }

        sleep_in_test(
            format!("Waiting for the client to use key epoch {epoch}"),
            Duration::from_secs(1),
        )
        .await;
    }
}

/// The number of bitcoin transactions the federation has created so far.
async fn federation_tx_count(client: &ClientHandleArc) -> anyhow::Result<usize> {
    Ok(wallet(client)?.tx_chain().await?.len())
}

#[tokio::test(flavor = "multi_thread")]
async fn federation_rotates_keys_and_falls_back_to_stateless_signatures() -> anyhow::Result<()> {
    let fixtures = fixtures();

    if Fixtures::is_real_test() {
        // A stock bitcoin node does not relay spends of witness version two
        // outputs. This needs a node implementing the draft opcodes.
        return Ok(());
    }

    let fed = fixtures.new_fed_not_degraded().await;

    let client = fed.new_client().await;

    let bitcoin = fixtures.bitcoin();

    bitcoin.mine_blocks(1 + BLOCK_COUNT_VOTE_DELAY).await;

    await_consensus_block_count(&client, 1).await?;

    let config = wallet(&client)?.config().clone();

    let WalletDescriptor::Shrincs(shrincs) = &config.descriptor else {
        panic!("The federation wallet is not secured by SHRINCS");
    };

    assert_eq!(shrincs.tree_depth, TREE_DEPTH);
    assert_eq!(shrincs.rotation_threshold(), ROTATION_THRESHOLD);
    assert_eq!(shrincs.key_sets.len(), 2);

    info!("The first deposit becomes the federation's output without a transaction...");

    let address_epoch_0 = wallet(&client)?.receive(Account::Primary).await?;

    assert!(is_p2mr(&address_epoch_0.script_pubkey()));

    assert_eq!(
        wallet(&client)?.address_key_epoch(&address_epoch_0).await,
        Some(0)
    );

    deposit(&client, &bitcoin, &address_epoch_0).await?;

    assert_eq!(federation_tx_count(&client).await?, 0);

    assert_eq!(wallet(&client)?.shrincs_key_sets().await?.active_epoch, 0);

    info!("Every send uses one of the sixteen one-time keys of the first epoch...");

    for _ in 0..ROTATION_THRESHOLD {
        send(&client, &bitcoin).await?;
    }

    info!("With half of them used the federation rotates to the second epoch...");

    await_active_epoch(&client, 1).await?;

    // The guardians publish their keys for the third epoch right away, so
    // that clients know them long before they are needed.
    while !wallet(&client)?
        .shrincs_key_sets()
        .await?
        .key_sets
        .contains_key(&2)
    {
        sleep_in_test(
            "Waiting for the guardians to publish the next key epoch",
            Duration::from_secs(1),
        )
        .await;
    }

    let address_epoch_1 = await_address_of_epoch(&client, 1).await?;

    assert_ne!(address_epoch_0, address_epoch_1);

    info!("Deposits to addresses of both epochs are claimed...");

    deposit(&client, &bitcoin, &address_epoch_1).await?;

    // One-time keys used so far: nine of the first epoch for the sends and the
    // federation's old output, one of the second epoch for the deposit.
    let stateful_receive_fee = wallet(&client)?
        .shrincs_receive_fee(0)
        .await?
        .expect("A feerate is available");

    // Each of these deposits uses one of the first epoch's seven remaining
    // one-time keys, and one of the second epoch's for the federation's output.
    for _ in 0..7 {
        deposit(&client, &bitcoin, &address_epoch_0).await?;
    }

    info!("The second epoch is half used as well, so the federation rotates again...");

    await_active_epoch(&client, 2).await?;

    let address_epoch_2 = await_address_of_epoch(&client, 2).await?;

    info!("The first epoch is exhausted, deposits to it are claimed statelessly...");

    let stateless_receive_fee = wallet(&client)?
        .shrincs_receive_fee(0)
        .await?
        .expect("A feerate is available");

    assert!(
        stateful_receive_fee < stateless_receive_fee,
        "Claiming a deposit to an exhausted epoch has to pay for a stateless signature"
    );

    let tx_count = federation_tx_count(&client).await?;

    deposit(&client, &bitcoin, &address_epoch_0).await?;

    let tx_chain = wallet(&client)?.tx_chain().await?;

    assert_eq!(tx_chain.len(), tx_count + 1);

    let stateless_claim = tx_chain.last().expect("We just claimed a deposit");

    // A threshold of three guardians signs the deposit input statelessly.
    assert!(
        config.receive_tx_vbytes + 3 * (STATELESS_SIGNATURE_SIZE as u64) / 4 / 2
            < stateless_claim.vbytes
    );

    info!("The inspection endpoints expose how the claim was signed...");

    let claim = wallet(&client)?
        .shrincs_tx_info(stateless_claim.txid)
        .await?
        .expect("The federation created this transaction");

    assert_eq!(claim.tx.compute_txid(), stateless_claim.txid);
    assert_eq!(claim.vbytes, stateless_claim.vbytes);
    assert_eq!(claim.inputs.len(), 2);

    // The federation's output is signed with a one-time key, the deposit to
    // the exhausted epoch is not.
    assert!(claim.inputs[0].leaf.is_some());
    assert_eq!(claim.inputs[1].epoch, 0);
    assert_eq!(claim.inputs[1].leaf, None);

    for input in &claim.inputs {
        assert_eq!(input.signatures.len(), 3);
    }

    assert!(
        claim.inputs[1]
            .signatures
            .values()
            .all(|signature| signature.0.len() == STATELESS_SIGNATURE_SIZE)
    );

    let usage = wallet(&client)?.shrincs_leaf_usage().await?;

    assert_eq!(usage.assigned.get(&0), Some(&(2 * ROTATION_THRESHOLD)));
    assert_eq!(usage.active_epoch, 2);

    info!("The federation keeps working with the keys of the third epoch...");

    deposit(&client, &bitcoin, &address_epoch_2).await?;

    send(&client, &bitcoin).await?;

    Ok(())
}

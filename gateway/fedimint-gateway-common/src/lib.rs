use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::num::NonZeroUsize;
use std::str::FromStr;
use std::time::{Duration, SystemTime};

use bitcoin::address::NetworkUnchecked;
use bitcoin::hashes::sha256;
use bitcoin::secp256k1::PublicKey;
use bitcoin::{Address, Network, OutPoint};
use clap::{Args, Subcommand};
use envs::{
    FM_LDK_ALIAS_ENV, FM_LDK_ANNOUNCE_ADDRESSES_ENV, FM_LDK_DEFAULT_CHANNEL_FEES_ENV,
    FM_LDK_PROBE_MAX_ROUTES_ENV,
    FM_LDK_PROBE_RECENT_DESTINATIONS_ENV, FM_LDK_PROBE_TARGETS_ENV, FM_LDK_ROUTE_HINT_CHANNELS_ENV,
    FM_LDK_SCORER_BASE_PENALTY_AMOUNT_MULTIPLIER_MSAT_ENV, FM_LDK_SCORER_BASE_PENALTY_MSAT_ENV,
    FM_LDK_SCORER_HISTORICAL_LIQUIDITY_PENALTY_AMOUNT_MULTIPLIER_MSAT_ENV,
    FM_LDK_SCORER_HISTORICAL_LIQUIDITY_PENALTY_MULTIPLIER_MSAT_ENV,
    FM_LDK_SCORER_HISTORICAL_NO_UPDATES_HALF_LIFE_SECS_ENV,
    FM_LDK_SCORER_LIQUIDITY_OFFSET_HALF_LIFE_SECS_ENV,
    FM_LDK_SCORER_LIQUIDITY_PENALTY_AMOUNT_MULTIPLIER_MSAT_ENV,
    FM_LDK_SCORER_LIQUIDITY_PENALTY_MULTIPLIER_MSAT_ENV, FM_LND_MACAROON_ENV,
    FM_LND_PAYMENT_TIMEOUT_SECS_ENV, FM_LND_RPC_ADDR_ENV, FM_LND_TIME_PREF_ENV,
    FM_LND_TLS_CERT_ENV, FM_PORT_LDK,
};
use fedimint_core::config::{FederationId, JsonClientConfig};
use fedimint_core::encoding::{Decodable, Encodable};
use fedimint_core::invite_code::InviteCode;
use fedimint_core::util::{SafeUrl, get_average, get_median};
use fedimint_core::{Amount, BitcoinAmountOrAll, secp256k1};
use fedimint_eventlog::{EventKind, EventLogId, PersistedLogEntry, StructuredPaymentEvents};
use fedimint_lnv2_common::gateway_api::PaymentFee;
use fedimint_wallet_client::PegOutFees;
use lightning::ln::msgs::SocketAddress;
use lightning_invoice::Bolt11Invoice;
use serde::de::Error as _;
use serde::{Deserialize, Deserializer, Serialize, Serializer};

pub mod envs;
pub mod federation_status;

pub use federation_status::*;

pub const V1_API_ENDPOINT: &str = "v1";

pub const ADDRESS_ENDPOINT: &str = "/address";
pub const ADDRESS_RECHECK_ENDPOINT: &str = "/address_recheck";
pub const BACKUP_ENDPOINT: &str = "/backup";
pub const CONFIGURATION_ENDPOINT: &str = "/config";
pub const CONNECT_FED_ENDPOINT: &str = "/connect_fed";
pub const CREATE_BOLT11_INVOICE_FOR_OPERATOR_ENDPOINT: &str = "/create_bolt11_invoice_for_operator";
pub const CREATE_BOLT12_OFFER_FOR_OPERATOR_ENDPOINT: &str = "/create_bolt12_offer_for_operator";
pub const FEDERATION_STATUS_ENDPOINT: &str = "/federation_status";
pub const GATEWAY_INFO_ENDPOINT: &str = "/info";
pub const INVITE_CODES_ENDPOINT: &str = "/invite_codes";
pub const GET_BALANCES_ENDPOINT: &str = "/balances";
pub const GET_INVOICE_ENDPOINT: &str = "/get_invoice";
pub const GET_LN_ONCHAIN_ADDRESS_ENDPOINT: &str = "/get_ln_onchain_address";
pub const LEAVE_FED_ENDPOINT: &str = "/leave_fed";
pub const LIST_CHANNELS_ENDPOINT: &str = "/list_channels";
pub const LIST_TRANSACTIONS_ENDPOINT: &str = "/list_transactions";
pub const MNEMONIC_ENDPOINT: &str = "/mnemonic";
pub const CONNECT_PEER_ENDPOINT: &str = "/connect_peer";
pub const OPEN_CHANNEL_ENDPOINT: &str = "/open_channel";
pub const OPEN_CHANNEL_WITH_PUSH_ENDPOINT: &str = "/open_channel_with_push";
pub const CLOSE_CHANNELS_WITH_PEER_ENDPOINT: &str = "/close_channels_with_peer";
pub const PAY_INVOICE_FOR_OPERATOR_ENDPOINT: &str = "/pay_invoice_for_operator";
pub const PAY_OFFER_FOR_OPERATOR_ENDPOINT: &str = "/pay_offer_for_operator";
pub const PAYMENT_LOG_ENDPOINT: &str = "/payment_log";
pub const PAYMENT_SUMMARY_ENDPOINT: &str = "/payment_summary";
pub const PEGIN_FROM_ONCHAIN_ENDPOINT: &str = "/pegin_from_onchain";
pub const REBALANCE_CHANNEL_ENDPOINT: &str = "/rebalance_channel";
pub const RECEIVE_ECASH_ENDPOINT: &str = "/receive_ecash";
pub const SET_CHANNEL_FEES_ENDPOINT: &str = "/set_channel_fees";
pub const SET_FEES_ENDPOINT: &str = "/set_fees";
pub const SET_PAYMENT_POLICY_ENDPOINT: &str = "/set_payment_policy";
pub const STOP_ENDPOINT: &str = "/stop";
pub const SEND_ONCHAIN_ENDPOINT: &str = "/send_onchain";
pub const SPEND_ECASH_ENDPOINT: &str = "/spend_ecash";
pub const WITHDRAW_ENDPOINT: &str = "/withdraw";
pub const WITHDRAW_TO_ONCHAIN_ENDPOINT: &str = "/withdraw_to_onchain";

pub const DEFAULT_LIGHTNING_PORT: u16 = 9735;

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct ConnectFedPayload {
    pub invite_code: String,
    pub use_tor: Option<bool>,
    pub recover: Option<bool>,
}

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct LeaveFedPayload {
    pub federation_id: FederationId,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct InfoPayload;

#[derive(Debug, Serialize, Deserialize)]
pub struct BackupPayload {
    pub federation_id: FederationId,
}

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct ConfigPayload {
    pub federation_id: Option<FederationId>,
}

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct DepositAddressPayload {
    pub federation_id: FederationId,
}

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct PeginFromOnchainPayload {
    pub federation_id: FederationId,
    pub amount: BitcoinAmountOrAll,
    pub fee_rate_sats_per_vbyte: u64,
}

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct DepositAddressRecheckPayload {
    pub address: Address<NetworkUnchecked>,
    pub federation_id: FederationId,
}

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct WithdrawPayload {
    pub federation_id: FederationId,
    pub amount: BitcoinAmountOrAll,
    pub address: Address<NetworkUnchecked>,
    /// When provided (from UI preview flow), uses these quoted fees.
    /// When None, fetches current fees from the wallet.
    #[serde(default)]
    pub quoted_fees: Option<PegOutFees>,
}

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct WithdrawToOnchainPayload {
    pub federation_id: FederationId,
    pub amount: BitcoinAmountOrAll,
}

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct WithdrawResponse {
    pub txid: bitcoin::Txid,
    pub fees: PegOutFees,
}

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct WithdrawPreviewPayload {
    pub federation_id: FederationId,
    pub amount: BitcoinAmountOrAll,
    pub address: Address<NetworkUnchecked>,
}

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct WithdrawPreviewResponse {
    pub withdraw_amount: Amount,
    pub address: String,
    pub peg_out_fees: PegOutFees,
    pub total_cost: Amount,
    /// Estimated mint fees when withdrawing all. None for partial withdrawals.
    #[serde(default)]
    pub mint_fees: Option<Amount>,
}

/// Deprecated, unused, doesn't do anything
///
/// Only here for backward-compat reasons.
#[allow(deprecated)]
#[derive(Debug, Clone, Eq, PartialEq, Encodable, Decodable, Serialize, Deserialize)]
pub enum ConnectorType {
    Tcp,
    Tor,
}

#[derive(Debug, Clone, Eq, PartialEq, Encodable, Decodable, Serialize, Deserialize)]
pub struct FederationConfig {
    pub invite_code: InviteCode,
    // Unique integer identifier per-federation that is assigned when the gateways joins a
    // federation.
    #[serde(alias = "mint_channel_id")]
    pub federation_index: u64,
    pub lightning_fee: PaymentFee,
    pub transaction_fee: PaymentFee,
    /// Restrictions on the payments the gateway performs on behalf of this
    /// federation's clients. Empty means every kind of payment is performed.
    /// Changed with `set_payment_policy`.
    ///
    /// Gateways that predate this field do not send it and perform every kind
    /// of payment, so it defaults to no restrictions when absent.
    #[serde(default)]
    pub payment_policies: BTreeSet<PaymentPolicy>,
    #[allow(deprecated)] // only here for decoding backward-compat
    pub _connector: ConnectorType,
}

impl FederationConfig {
    /// Whether the gateway accepts incoming Lightning payments on behalf of
    /// this federation's clients.
    pub fn receive_enabled(&self) -> bool {
        !self
            .payment_policies
            .contains(&PaymentPolicy::ReceivesDisabled)
    }
}

/// A restriction on the payments the gateway performs on behalf of a
/// federation's clients.
#[derive(
    Debug,
    Clone,
    Copy,
    Eq,
    PartialEq,
    Ord,
    PartialOrd,
    Hash,
    Encodable,
    Decodable,
    Serialize,
    Deserialize,
)]
pub enum PaymentPolicy {
    /// Do not accept incoming Lightning payments: refuse to create invoices
    /// and fail back the payments of invoices that were already issued.
    ReceivesDisabled,
}

/// Information about one of the feds we are connected to
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct FederationInfo {
    pub federation_id: FederationId,
    pub federation_name: Option<String>,
    pub balance_msat: Amount,
    pub config: FederationConfig,
    pub last_backup_time: Option<SystemTime>,
}

#[derive(Debug, Serialize, Deserialize, PartialEq)]
pub struct GatewayInfo {
    pub version_hash: String,
    pub federations: Vec<FederationInfo>,
    /// Mapping from short channel id to the federation id that it belongs to.
    // TODO: Remove this alias once it no longer breaks backwards compatibility.
    #[serde(alias = "channels")]
    pub federation_fake_scids: Option<BTreeMap<u64, FederationId>>,
    pub gateway_state: String,
    pub lightning_info: LightningInfo,
    pub lightning_mode: LightningMode,
    pub registrations: BTreeMap<RegisteredProtocol, (SafeUrl, secp256k1::PublicKey)>,
}

#[derive(Debug, Serialize, Deserialize, PartialEq)]
pub struct GatewayFedConfig {
    pub federations: BTreeMap<FederationId, JsonClientConfig>,
}

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct SetFeesPayload {
    pub federation_id: Option<FederationId>,
    pub lightning_base: Option<Amount>,
    pub lightning_parts_per_million: Option<u64>,
    pub transaction_base: Option<Amount>,
    pub transaction_parts_per_million: Option<u64>,
}

/// Changes which payments the gateway performs on behalf of a federation's
/// clients. Like `SetFeesPayload`, every setting is optional and only the ones
/// present change, so further kinds of payments can be added later.
#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct SetPaymentPolicyPayload {
    /// The federation to change, or every connected federation when absent
    pub federation_id: Option<FederationId>,
    /// Whether to accept incoming Lightning payments for the federation's
    /// clients. Turning this off refuses new invoices and fails back the
    /// payments of invoices that were already issued.
    pub receive_enabled: Option<bool>,
}

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct CreateInvoiceForOperatorPayload {
    pub amount_msats: u64,
    pub expiry_secs: Option<u32>,
    pub description: Option<String>,
}

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct PayInvoiceForOperatorPayload {
    pub invoice: Bolt11Invoice,
    /// Pay out of the channel with this funding outpoint only, over a single
    /// path. Unset, the node's router picks any channel, as before.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub first_hop: Option<OutPoint>,
}

/// Moves outbound liquidity from one of the gateway's channels to another
/// with a circular payment: out through `source`, back in through
/// `destination`.
#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct RebalanceChannelRequest {
    /// Funding outpoint of the channel to move outbound liquidity out of.
    pub source: OutPoint,
    /// Funding outpoint of the channel to move outbound liquidity into.
    pub destination: OutPoint,
    /// How much arrives back in `destination`.
    pub amount_sats: u64,
    /// Most the whole loop may cost, in parts per million of `amount_sats`.
    /// With `max_fee_sats` too, the lower of the two applies; with neither,
    /// the gateway's default cap does.
    #[serde(default)]
    pub max_fee_ppm: Option<u64>,
    /// Most the whole loop may cost, in sats.
    #[serde(default)]
    pub max_fee_sats: Option<u64>,
}

/// One hop of a rebalance route: the node the hop reaches and the channel it
/// takes there.
#[derive(Debug, Serialize, Deserialize, Clone, PartialEq, Eq)]
pub struct RouteHopSummary {
    pub node_id: PublicKey,
    pub short_channel_id: u64,
}

#[derive(Debug, Serialize, Deserialize, Clone, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum RebalanceStatus {
    /// The loop was paid: `amount_sats` moved, `fee_msat` spent.
    Succeeded,
    /// Every route tried failed; nothing moved and nothing is in flight.
    Failed,
    /// No route within the fee cap, or a channel cannot carry the amount.
    NoRoute,
    /// The last route did not settle in time and may still complete; check
    /// the channel balances before trying again.
    Timeout,
}

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct RebalanceChannelResponse {
    pub status: RebalanceStatus,
    pub amount_sats: u64,
    /// What the loop cost, once it succeeded.
    pub fee_msat: Option<u64>,
    /// Routes sent.
    pub attempts: u32,
    /// The last route sent (or found), source peer first, ending with us.
    pub route: Vec<RouteHopSummary>,
    /// Channels earlier routes failed at.
    pub failed_channels: Vec<u64>,
    /// Why it did not succeed.
    pub error: Option<String>,
}

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct SpendEcashPayload {
    /// Federation id of the e-cash to spend
    pub federation_id: FederationId,
    /// The amount of e-cash to spend
    pub amount: Amount,
}

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct SpendEcashResponse {
    /// OOBNotes.to_string() for v1, base32::encode_prefixed() for v2
    pub notes: String,
}

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct ReceiveEcashPayload {
    /// Can be OOBNotes (v1) or ECash (v2)
    pub notes: String,
}

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct ReceiveEcashResponse {
    pub amount: Amount,
}

#[derive(serde::Serialize, serde::Deserialize, Clone)]
pub struct GatewayBalances {
    pub onchain_balance_sats: u64,
    pub lightning_balance_msats: u64,
    pub ecash_balances: Vec<FederationBalanceInfo>,
    pub inbound_lightning_liquidity_msats: u64,
}

#[derive(serde::Serialize, serde::Deserialize, Clone)]
pub struct FederationBalanceInfo {
    pub federation_id: FederationId,
    pub ecash_balance_msats: Amount,
}

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct MnemonicResponse {
    pub mnemonic: Vec<String>,

    // Legacy federations are federations that the gateway joined prior to v0.5.0
    // and do not derive their secrets from the gateway's mnemonic. They also use
    // a separate database from the gateway's db.
    pub legacy_federations: Vec<FederationId>,
}

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct PaymentLogPayload {
    // The position in the log to stop querying. No events will be returned from after
    // this `EventLogId`. If it is `None`, the last `EventLogId` is used.
    pub end_position: Option<EventLogId>,

    // The number of events to return
    pub pagination_size: usize,

    pub federation_id: FederationId,

    /// Filter to only return events of these kinds. If empty, defaults to
    /// `ALL_GATEWAY_EVENTS` (gateway payment-related events only, not all
    /// events in the log).
    ///
    /// Note: returned event IDs may be non-contiguous because other internal
    /// events (e.g. `tx-created`, `NoteCreated`) share the same ID space but
    /// are filtered out.
    pub event_kinds: Vec<EventKind>,
}

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct PaymentLogResponse(pub Vec<PersistedLogEntry>);

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct PaymentSummaryResponse {
    pub outgoing: PaymentStats,
    pub incoming: PaymentStats,
}

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct PaymentStats {
    pub average_latency: Option<Duration>,
    pub median_latency: Option<Duration>,
    pub total_fees: Amount,
    pub total_success: usize,
    pub total_failure: usize,
}

impl PaymentStats {
    /// Computes the payment statistics for the given structured payment events.
    pub fn compute(events: &StructuredPaymentEvents) -> Self {
        PaymentStats {
            average_latency: get_average(&events.latencies_usecs).map(Duration::from_micros),
            median_latency: get_median(&events.latencies_usecs).map(Duration::from_micros),
            total_fees: Amount::from_msats(events.fees.iter().map(|a| a.msats).sum()),
            total_success: events.latencies_usecs.len(),
            total_failure: events.latencies_failure.len(),
        }
    }
}

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct PaymentSummaryPayload {
    pub start_millis: u64,
    pub end_millis: u64,
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct ChannelInfo {
    pub remote_pubkey: secp256k1::PublicKey,
    pub channel_size_sats: u64,
    pub outbound_liquidity_sats: u64,
    pub inbound_liquidity_sats: u64,
    pub is_active: bool,
    pub funding_outpoint: Option<OutPoint>,
    pub remote_node_alias: Option<String>,
    #[serde(default)]
    pub remote_address: Option<String>,
    /// The local-side base routing fee (msat) currently advertised for this
    /// channel. `None` if the backend could not report a fee policy.
    #[serde(default)]
    pub base_fee_msat: Option<u64>,
    /// The local-side proportional routing fee (parts per million) currently
    /// advertised for this channel. `None` if the backend could not report a
    /// fee policy.
    #[serde(default)]
    pub parts_per_million: Option<u64>,
}

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct OpenChannelRequest {
    pub pubkey: secp256k1::PublicKey,
    pub host: String,
    pub channel_size_sats: u64,
    pub push_amount_sats: u64,
    /// Feerate (sat/vB) for the channel-opening on-chain transaction. If
    /// `None`, the Lightning backend picks a feerate. Not honored by all
    /// backends (e.g. LDK manages its own fee estimation).
    #[serde(default, deserialize_with = "empty_string_as_none")]
    pub fee_rate_sats_per_vbyte: Option<u64>,
    /// Base routing fee (msat) advertised for the opened channel. If `None`,
    /// the backend's default policy is used.
    #[serde(default, deserialize_with = "empty_string_as_none")]
    pub base_fee_msat: Option<u64>,
    /// Proportional routing fee (parts per million) advertised for the opened
    /// channel. If `None`, the backend's default policy is used.
    #[serde(default, deserialize_with = "empty_string_as_none")]
    pub parts_per_million: Option<u64>,
}

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct ConnectPeerRequest {
    pub node_address: NodeAddress,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NodeAddress {
    pub pubkey: secp256k1::PublicKey,
    pub address: SocketAddress,
}

impl NodeAddress {
    pub fn host_with_port(&self) -> String {
        self.address.to_string()
    }
}

impl FromStr for NodeAddress {
    type Err = String;

    fn from_str(input: &str) -> Result<Self, Self::Err> {
        let (pubkey, address) = input
            .trim()
            .split_once('@')
            .ok_or_else(|| "Expected node address in pubkey@host[:port] format".to_string())?;
        let pubkey = pubkey
            .parse()
            .map_err(|err| format!("Invalid peer public key: {err}"))?;
        let address = address.trim();
        if address.is_empty() {
            return Err("Peer host must not be empty".to_string());
        }
        let address = if has_explicit_port(address) {
            address.to_string()
        } else {
            format!("{address}:{DEFAULT_LIGHTNING_PORT}")
        };
        let address = SocketAddress::from_str(&address)
            .map_err(|err| format!("Invalid peer address: {err}"))?;

        Ok(NodeAddress { pubkey, address })
    }
}

impl fmt::Display for NodeAddress {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let address = self.address.to_string();
        if address.ends_with(&format!(":{DEFAULT_LIGHTNING_PORT}")) {
            write!(
                f,
                "{}@{}",
                self.pubkey,
                &address[..address.len() - format!(":{DEFAULT_LIGHTNING_PORT}").len()]
            )
        } else {
            write!(f, "{}@{}", self.pubkey, address)
        }
    }
}

fn has_explicit_port(address: &str) -> bool {
    if address.starts_with('[') {
        return address.contains("]:");
    }

    address.contains(':')
}

impl Serialize for NodeAddress {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(&self.to_string())
    }
}

impl<'de> Deserialize<'de> for NodeAddress {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        String::deserialize(deserializer)?
            .parse()
            .map_err(D::Error::custom)
    }
}

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct SetChannelFeesRequest {
    /// Funding outpoint identifying the channel whose advertised routing fees
    /// should be updated.
    pub funding_outpoint: OutPoint,
    /// New base routing fee in millisatoshis.
    pub base_fee_msat: u64,
    /// New proportional routing fee in parts per million.
    pub parts_per_million: u64,
}

/// Helper for serde: deserializes missing values and empty form strings as
/// `None`. Lets the same struct be used for JSON payloads and HTMX form
/// submissions where numeric inputs may be left blank.
fn empty_string_as_none<'de, D, T>(deserializer: D) -> Result<Option<T>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: std::str::FromStr + Deserialize<'de>,
    T::Err: std::fmt::Display,
{
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum StringOrT<T> {
        String(String),
        T(T),
    }

    match Option::<StringOrT<T>>::deserialize(deserializer)? {
        None => Ok(None),
        Some(StringOrT::T(value)) => Ok(Some(value)),
        Some(StringOrT::String(s)) if s.trim().is_empty() => Ok(None),
        Some(StringOrT::String(s)) => s
            .trim()
            .parse::<T>()
            .map(Some)
            .map_err(serde::de::Error::custom),
    }
}

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct SendOnchainRequest {
    pub address: Address<NetworkUnchecked>,
    pub amount: BitcoinAmountOrAll,
    pub fee_rate_sats_per_vbyte: u64,
}

impl fmt::Display for SendOnchainRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "SendOnchainRequest {{ address: {}, amount: {}, fee_rate_sats_per_vbyte: {} }}",
            self.address.assume_checked_ref(),
            self.amount,
            self.fee_rate_sats_per_vbyte
        )
    }
}

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct CloseChannelsWithPeerRequest {
    pub pubkey: secp256k1::PublicKey,
    #[serde(default)]
    pub force: bool,
    pub sats_per_vbyte: Option<u64>,
    /// Close only the channel funded by this outpoint instead of every channel
    /// with the peer
    #[serde(default)]
    pub funding_outpoint: Option<OutPoint>,
}

impl fmt::Display for CloseChannelsWithPeerRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "CloseChannelsWithPeerRequest {{ pubkey: {}, force: {}, sats_per_vbyte: {}, funding_outpoint: {} }}",
            self.pubkey,
            self.force,
            match self.sats_per_vbyte {
                Some(sats) => sats.to_string(),
                None => "None".to_string(),
            },
            match self.funding_outpoint {
                Some(outpoint) => outpoint.to_string(),
                None => "None".to_string(),
            }
        )
    }
}

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct CloseChannelsWithPeerResponse {
    pub num_channels_closed: u32,
}

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct GetInvoiceRequest {
    pub payment_hash: sha256::Hash,
}

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct GetInvoiceResponse {
    pub preimage: Option<String>,
    pub payment_hash: Option<sha256::Hash>,
    pub amount: Amount,
    pub created_at: SystemTime,
    pub status: PaymentStatus,
}

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct ListTransactionsPayload {
    pub start_secs: u64,
    pub end_secs: u64,
}

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct ListTransactionsResponse {
    pub transactions: Vec<PaymentDetails>,
}

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct PaymentDetails {
    pub payment_hash: Option<sha256::Hash>,
    pub preimage: Option<String>,
    pub payment_kind: PaymentKind,
    pub amount: Amount,
    pub direction: PaymentDirection,
    pub status: PaymentStatus,
    pub timestamp_secs: u64,
}

#[derive(Debug, Serialize, Deserialize, Clone, Eq, PartialEq)]
pub enum PaymentKind {
    Bolt11,
    Bolt12Offer,
    Bolt12Refund,
    Onchain,
}

#[derive(Debug, Serialize, Deserialize, Clone, Eq, PartialEq)]
pub enum PaymentDirection {
    Outbound,
    Inbound,
}

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct CreateOfferPayload {
    pub amount: Option<Amount>,
    pub description: Option<String>,
    pub expiry_secs: Option<u32>,
    pub quantity: Option<u64>,
}

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct CreateOfferResponse {
    pub offer: String,
}

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct PayOfferPayload {
    pub offer: String,
    pub amount: Option<Amount>,
    pub quantity: Option<u64>,
    pub payer_note: Option<String>,
}

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct PayOfferResponse {
    pub preimage: String,
}

#[derive(Debug, Serialize, Deserialize, Clone, Eq, PartialEq)]
pub enum PaymentStatus {
    Pending,
    Succeeded,
    Failed,
}

/// Default value for LND's `SendPaymentRequest::time_pref`. LND interprets this
/// as a value in [`LND_TIME_PREF_MIN`, `LND_TIME_PREF_MAX`], where -1 optimizes
/// purely for fees and 1 optimizes purely for reliability. We default to 0.5 to
/// favor reliability while still considering fees.
pub const LND_DEFAULT_TIME_PREF: f64 = 0.5;
pub const LND_TIME_PREF_MIN: f64 = -1.0;
pub const LND_TIME_PREF_MAX: f64 = 1.0;

fn parse_lnd_time_pref(s: &str) -> Result<f64, String> {
    let parsed: f64 = s.parse().map_err(|e| format!("invalid f64: {e}"))?;
    if !parsed.is_finite() || !(LND_TIME_PREF_MIN..=LND_TIME_PREF_MAX).contains(&parsed) {
        return Err(format!(
            "must be a finite value in [{LND_TIME_PREF_MIN}, {LND_TIME_PREF_MAX}]"
        ));
    }
    Ok(parsed)
}

/// Default value for LND's `SendPaymentRequest::timeout_seconds`, i.e. how long
/// LND keeps trying to route an outgoing payment before giving up. This does
/// not cancel an HTLC that is already in flight; it bounds pathfinding/retry.
pub const LND_DEFAULT_PAYMENT_TIMEOUT_SECS: i32 = 180;
pub const LND_PAYMENT_TIMEOUT_SECS_MIN: i32 = 1;
pub const LND_PAYMENT_TIMEOUT_SECS_MAX: i32 = 600;

fn parse_lnd_payment_timeout_secs(s: &str) -> Result<i32, String> {
    let parsed: i32 = s.parse().map_err(|e| format!("invalid i32: {e}"))?;
    if !(LND_PAYMENT_TIMEOUT_SECS_MIN..=LND_PAYMENT_TIMEOUT_SECS_MAX).contains(&parsed) {
        return Err(format!(
            "must be an integer in [{LND_PAYMENT_TIMEOUT_SECS_MIN}, {LND_PAYMENT_TIMEOUT_SECS_MAX}]"
        ));
    }
    Ok(parsed)
}

#[derive(Debug, Clone, Subcommand, Serialize, Deserialize, PartialEq)]
pub enum LightningMode {
    #[clap(name = "lnd")]
    Lnd {
        /// LND RPC address
        #[arg(long = "lnd-rpc-host", env = FM_LND_RPC_ADDR_ENV)]
        lnd_rpc_addr: String,

        /// LND TLS cert file path
        #[arg(long = "lnd-tls-cert", env = FM_LND_TLS_CERT_ENV)]
        lnd_tls_cert: String,

        /// LND macaroon file path
        #[arg(long = "lnd-macaroon", env = FM_LND_MACAROON_ENV)]
        lnd_macaroon: String,

        /// `time_pref` passed to LND `SendPaymentRequest`. -1.0 optimizes
        /// purely for fees, 1.0 optimizes purely for reliability.
        #[arg(
            long = "lnd-time-pref",
            env = FM_LND_TIME_PREF_ENV,
            default_value_t = LND_DEFAULT_TIME_PREF,
            value_parser = parse_lnd_time_pref,
        )]
        lnd_time_pref: f64,

        /// How long (in seconds) LND keeps trying to route an outgoing payment
        /// before giving up. Passed as `timeout_seconds` to LND
        /// `SendPaymentRequest`. Must be in [1, 600].
        #[arg(
            long = "lnd-payment-timeout",
            env = FM_LND_PAYMENT_TIMEOUT_SECS_ENV,
            default_value_t = LND_DEFAULT_PAYMENT_TIMEOUT_SECS,
            value_parser = parse_lnd_payment_timeout_secs,
        )]
        lnd_payment_timeout_secs: i32,
    },
    #[clap(name = "ldk")]
    Ldk {
        /// LDK lightning server port
        #[arg(long = "ldk-lightning-port", env = FM_PORT_LDK)]
        lightning_port: u16,

        /// LDK's Alias
        #[arg(long = "ldk-alias", env = FM_LDK_ALIAS_ENV)]
        alias: String,

        /// How many channels every invoice hints: the usable ones with the
        /// most inbound capacity at the time, one per peer. 0 adds no
        /// hints. LDK omits route hints once any channel is announced,
        /// which leaves senders with an incomplete graph unable to reach us.
        #[arg(
            long = "ldk-route-hint-channels",
            env = FM_LDK_ROUTE_HINT_CHANNELS_ENV,
            default_value_t = 0
        )]
        #[serde(default)]
        route_hint_channels: usize,

        /// Addresses to announce to the network, e.g. `203.0.113.1:9735`.
        /// Without them LDK announces its listening address, `0.0.0.0`,
        /// which no peer can connect to.
        #[arg(
            long = "ldk-announce-addresses",
            env = FM_LDK_ANNOUNCE_ADDRESSES_ENV,
            value_delimiter = ','
        )]
        #[serde(default)]
        announce_addresses: Vec<String>,

        /// Nodes to probe in the background. LDK penalizes a failed channel
        /// only after a payment used it, so without probes a payment can
        /// spend its whole retry window on drained channels towards its
        /// destination. Probe a private payee's LSP, not the payee.
        #[arg(
            long = "ldk-probe-targets",
            env = FM_LDK_PROBE_TARGETS_ENV,
            value_delimiter = ','
        )]
        #[serde(default)]
        probe_targets: Vec<PublicKey>,

        /// Also probe this many of the destinations paid most often in the
        /// last 30 days: a public payee itself, a private one's LSP from the
        /// invoice's route hints. Unset probes only `--ldk-probe-targets`.
        #[arg(
            long = "ldk-probe-recent-destinations",
            env = FM_LDK_PROBE_RECENT_DESTINATIONS_ENV
        )]
        #[serde(default)]
        probe_recent_destinations: Option<NonZeroUsize>,

        /// Routes one probe attempt tries: after a failed one it re-routes
        /// around what failed, as a payment's retry would, and stops at the
        /// first that reaches the target. Unset tries 3.
        #[arg(long = "ldk-probe-max-routes", env = FM_LDK_PROBE_MAX_ROUTES_ENV)]
        #[serde(default)]
        probe_max_routes: Option<NonZeroUsize>,

        /// Forwarding fees, `<base msat>,<ppm>`, every new channel starts
        /// with: channels peers open to us, and ours opened without fees.
        /// Unset keeps LDK's 1000 msat and 0 ppm, which makes an announced
        /// channel a near-free hop for anyone routing towards its peer.
        #[arg(long = "ldk-default-channel-fees", env = FM_LDK_DEFAULT_CHANNEL_FEES_ENV)]
        #[serde(default)]
        default_channel_fees: Option<PaymentFee>,

        #[command(flatten)]
        #[serde(default)]
        scorer: LdkScorerOptions,
    },
}

/// Overrides for the LDK Node's scorer. Each one unset keeps LDK's default,
/// so setting none changes nothing.
#[derive(Debug, Clone, Default, Args, Serialize, Deserialize, PartialEq, Eq)]
pub struct LdkScorerOptions {
    /// Half-life of the liquidity bounds one probe or payment taught, seconds.
    #[arg(
        long = "ldk-scorer-liquidity-offset-half-life-secs",
        env = FM_LDK_SCORER_LIQUIDITY_OFFSET_HALF_LIFE_SECS_ENV
    )]
    #[serde(default)]
    pub liquidity_offset_half_life_secs: Option<u64>,

    /// Half-life of a channel's liquidity history while nothing updates it,
    /// seconds.
    #[arg(
        long = "ldk-scorer-historical-no-updates-half-life-secs",
        env = FM_LDK_SCORER_HISTORICAL_NO_UPDATES_HALF_LIFE_SECS_ENV
    )]
    #[serde(default)]
    pub historical_no_updates_half_life_secs: Option<u64>,

    /// Fixed penalty per hop, msat.
    #[arg(
        long = "ldk-scorer-base-penalty-msat",
        env = FM_LDK_SCORER_BASE_PENALTY_MSAT_ENV
    )]
    #[serde(default)]
    pub base_penalty_msat: Option<u64>,

    /// Per-hop penalty per 2^30 msat sent.
    #[arg(
        long = "ldk-scorer-base-penalty-amount-multiplier-msat",
        env = FM_LDK_SCORER_BASE_PENALTY_AMOUNT_MULTIPLIER_MSAT_ENV
    )]
    #[serde(default)]
    pub base_penalty_amount_multiplier_msat: Option<u64>,

    /// Penalty per -log10 of the success probability from the latest
    /// liquidity bounds, msat.
    #[arg(
        long = "ldk-scorer-liquidity-penalty-multiplier-msat",
        env = FM_LDK_SCORER_LIQUIDITY_PENALTY_MULTIPLIER_MSAT_ENV
    )]
    #[serde(default)]
    pub liquidity_penalty_multiplier_msat: Option<u64>,

    /// Same, per 2^20 msat sent.
    #[arg(
        long = "ldk-scorer-liquidity-penalty-amount-multiplier-msat",
        env = FM_LDK_SCORER_LIQUIDITY_PENALTY_AMOUNT_MULTIPLIER_MSAT_ENV
    )]
    #[serde(default)]
    pub liquidity_penalty_amount_multiplier_msat: Option<u64>,

    /// Penalty per -log10 of the success probability from the liquidity
    /// history, msat.
    #[arg(
        long = "ldk-scorer-historical-liquidity-penalty-multiplier-msat",
        env = FM_LDK_SCORER_HISTORICAL_LIQUIDITY_PENALTY_MULTIPLIER_MSAT_ENV
    )]
    #[serde(default)]
    pub historical_liquidity_penalty_multiplier_msat: Option<u64>,

    /// Same, per 2^20 msat sent.
    #[arg(
        long = "ldk-scorer-historical-liquidity-penalty-amount-multiplier-msat",
        env = FM_LDK_SCORER_HISTORICAL_LIQUIDITY_PENALTY_AMOUNT_MULTIPLIER_MSAT_ENV
    )]
    #[serde(default)]
    pub historical_liquidity_penalty_amount_multiplier_msat: Option<u64>,
}

#[derive(Clone)]
pub enum ChainSource {
    Bitcoind {
        username: String,
        password: String,
        server_url: SafeUrl,
    },
    Esplora {
        server_url: SafeUrl,
    },
}

impl fmt::Display for ChainSource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ChainSource::Bitcoind {
                username: _,
                password: _,
                server_url,
            } => {
                write!(f, "Bitcoind source with URL: {server_url}")
            }
            ChainSource::Esplora { server_url } => {
                write!(f, "Esplora source with URL: {server_url}")
            }
        }
    }
}

#[derive(Debug, Serialize, Deserialize, Clone, PartialEq)]
#[serde(rename_all = "snake_case")]
pub enum LightningInfo {
    Connected {
        public_key: PublicKey,
        alias: String,
        network: Network,
        block_height: u64,
        synced_to_chain: bool,
    },
    NotConnected,
}

#[derive(
    Debug, Clone, Eq, PartialEq, Ord, PartialOrd, Encodable, Decodable, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum RegisteredProtocol {
    Http,
    Iroh,
}

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct SetMnemonicPayload {
    pub words: Option<String>,
}

#[cfg(test)]
mod tests;

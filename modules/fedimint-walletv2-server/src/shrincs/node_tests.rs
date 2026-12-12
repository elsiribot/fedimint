//! A minimal wallet built from our production script, sighash, witness, key
//! generation and signing functions, run against a bitcoin node enforcing
//! `HashCover` to check that it accepts the transactions we create.
//!
//! The tests are ignored by default since they need such a node on regtest
//! with `-acceptnonstdtxn=0`, such that its relay policy matches a public
//! network. They read its RPC endpoint from the environment:
//!
//! ```text
//! FM_TEST_HASHCOVER_RPC_URL=http://127.0.0.1:18943 \
//! FM_TEST_HASHCOVER_RPC_USER=fm FM_TEST_HASHCOVER_RPC_PASS=fm \
//! cargo test -p fedimint-walletv2-server shrincs::node_tests -- \
//!     --ignored --nocapture --test-threads 1
//! ```

use bitcoin::absolute::LockTime;
use bitcoin::consensus::encode::serialize_hex;
use bitcoin::hashes::{Hash, sha256};
use bitcoin::sighash::{Prevouts, SighashCache, TapSighashType};
use bitcoin::taproot::LeafVersion;
use bitcoin::transaction::Version;
use bitcoin::{
    Address, Amount, Network, OutPoint, ScriptBuf, Sequence, TapLeafHash, Transaction, TxIn, TxOut,
    Witness,
};
use bitcoincore_rpc::jsonrpc::serde_json::{Value, json};
use bitcoincore_rpc::{Auth, Client, RpcApi};
use fedimint_core::{NumPeersExt, PeerId};
use fedimint_walletv2_common::shrincs::{
    KeySet, STATELESS_SIGNATURE_SIZE, ShrincsSeed, address, leaf_script, script_pubkey, sighash,
    stateful_signature_size, tx_vbytes, witness,
};

use super::{ShrincsInput, Signer, signer, verify_signature};

const RPC_URL_ENV: &str = "FM_TEST_HASHCOVER_RPC_URL";
const RPC_USER_ENV: &str = "FM_TEST_HASHCOVER_RPC_USER";
const RPC_PASS_ENV: &str = "FM_TEST_HASHCOVER_RPC_PASS";

const WALLET: &str = "fm-shrincs-test";

const GUARDIANS: u8 = 4;

const DEPOSIT: Amount = Amount::from_sat(1_000_000);

const WITHDRAWAL: Amount = Amount::from_sat(100_000);

/// The node and its wallet, which funds our outputs and mines blocks.
struct Node {
    client: Client,
}

impl Node {
    fn connect() -> Self {
        let url = std::env::var(RPC_URL_ENV).expect("The node's RPC URL is not set");

        let auth = Auth::UserPass(
            std::env::var(RPC_USER_ENV).expect("The node's RPC user is not set"),
            std::env::var(RPC_PASS_ENV).expect("The node's RPC password is not set"),
        );

        let node = Client::new(&url, auth.clone()).expect("Failed to create RPC client");

        // Either the wallet exists and is loaded, has to be loaded or created.
        node.call::<Value>("createwallet", &[json!(WALLET)]).ok();
        node.call::<Value>("loadwallet", &[json!(WALLET)]).ok();

        let node = Self {
            client: Client::new(&format!("{url}/wallet/{WALLET}"), auth)
                .expect("Failed to create RPC client"),
        };

        let info = node.call("getdeploymentinfo", &[]);

        for deployment in ["p2mr", "hashcover"] {
            assert_eq!(
                info["deployments"][deployment]["active"],
                json!(true),
                "The deployment {deployment} is not active"
            );
        }

        assert_eq!(
            node.call("getblockchaininfo", &[])["chain"],
            json!("regtest"),
            "These tests only ever run against a local regtest node"
        );

        let balance = node.call("getbalance", &[]);

        if balance.as_f64().expect("Balance is a number") < 1.0 {
            node.mine(101);
        }

        node
    }

    fn call(&self, method: &str, params: &[Value]) -> Value {
        self.client
            .call(method, params)
            .unwrap_or_else(|err| panic!("RPC {method} failed: {err}"))
    }

    fn wallet_address(&self) -> Address {
        self.call("getnewaddress", &[])
            .as_str()
            .expect("Address is a string")
            .parse::<Address<_>>()
            .expect("Node returns a valid address")
            .require_network(Network::Regtest)
            .expect("Node runs on regtest")
    }

    /// Mine blocks and return the transaction ids of the last one.
    fn mine(&self, blocks: u64) -> Vec<String> {
        let hashes = self.call(
            "generatetoaddress",
            &[json!(blocks), json!(self.wallet_address().to_string())],
        );

        let hash = hashes
            .as_array()
            .expect("Hashes are an array")
            .last()
            .expect("We mined a block")
            .clone();

        self.call("getblock", &[hash])["tx"]
            .as_array()
            .expect("Transactions are an array")
            .iter()
            .map(|txid| txid.as_str().expect("Txid is a string").to_owned())
            .collect()
    }

    fn is_unspent(&self, outpoint: OutPoint) -> bool {
        !self
            .call(
                "gettxout",
                &[json!(outpoint.txid.to_string()), json!(outpoint.vout)],
            )
            .is_null()
    }

    fn test_mempool_accept(&self, tx: &Transaction) -> Value {
        self.call("testmempoolaccept", &[json!([serialize_hex(tx)])])[0].clone()
    }

    /// Have the node's wallet pay to our address and confirm the payment.
    fn fund(&self, federation: &Federation, tweak: sha256::Hash) -> Coin {
        let address = address(&federation.pks, &tweak, Network::Regtest);

        let txid = self
            .client
            .send_to_address(&address, DEPOSIT, None, None, None, None, None, None)
            .expect("The node's wallet failed to pay to a P2MR address");

        let tx = self
            .client
            .get_raw_transaction(&txid, None)
            .expect("The funding transaction is in the mempool");

        let vout = tx
            .output
            .iter()
            .position(|output| output.script_pubkey == address.script_pubkey())
            .expect("The funding transaction pays to our address");

        assert!(self.mine(1).contains(&txid.to_string()));

        let coin = Coin {
            outpoint: OutPoint::new(txid, vout as u32),
            value: DEPOSIT,
            tweak,
        };

        assert!(self.is_unspent(coin.outpoint));

        println!("fund: {address} funded by the node's wallet and confirmed in {txid}");

        coin
    }

    /// The transaction has to pass the node's mempool policy, get mined and
    /// spend its inputs.
    fn accept(&self, scenario: &str, tx: &Transaction, coins: &[Coin], estimate: u64) {
        let result = self.test_mempool_accept(tx);

        assert_eq!(result["allowed"], json!(true), "{scenario}: {result}");

        let vsize = result["vsize"].as_u64().expect("Vsize is a number");

        let fee = coins.iter().map(|coin| coin.value).sum::<Amount>()
            - tx.output.iter().map(|output| output.value).sum::<Amount>();

        println!(
            "{scenario}: ACCEPTED node_vsize={vsize} tx_vbytes={estimate} fee={}sat \
             feerate={}sat/kvB txid={}",
            fee.to_sat(),
            fee.to_sat() * 1000 / vsize,
            tx.compute_txid(),
        );

        assert_eq!(vsize, tx.vsize() as u64);

        // The fee is the estimate at one sat per vbyte, so the estimate must
        // never be smaller than the actual size.
        assert!(vsize <= estimate, "{scenario}: fee estimate is too low");

        self.client
            .send_raw_transaction(tx)
            .expect("Failed to broadcast transaction");

        assert!(self.mine(1).contains(&tx.compute_txid().to_string()));

        for coin in coins {
            assert!(!self.is_unspent(coin.outpoint));
        }

        assert!(self.is_unspent(OutPoint::new(tx.compute_txid(), 0)));
    }

    fn reject(&self, scenario: &str, tx: &Transaction) {
        let result = self.test_mempool_accept(tx);

        assert_eq!(result["allowed"], json!(false), "{scenario}: {result}");

        println!(
            "{scenario}: REJECTED reason={} details={}",
            result["reject-reason"], result["reject-details"]
        );
    }
}

/// An output locked by the federation's keys.
#[derive(Clone)]
struct Coin {
    outpoint: OutPoint,
    value: Amount,
    tweak: sha256::Hash,
}

#[derive(Clone, Copy)]
struct Signing {
    /// The first guardians sign, the others contribute an empty element.
    signers: usize,
    stateless: bool,
    /// Sign the stock BIP 342 message instead of ours.
    stock_sighash: bool,
}

impl Signing {
    fn stateful() -> Self {
        Self {
            signers: 3,
            stateless: false,
            stock_sighash: false,
        }
    }
}

struct Federation {
    tree_depth: u8,
    signers: Vec<Signer>,
    pks: KeySet,
    /// Mirrors the leaf counter consensus keeps for the key epoch.
    next_leaf: u64,
}

impl Federation {
    fn new(seed: u8, tree_depth: u8) -> Self {
        let signers = (0..GUARDIANS)
            .map(|peer| signer(&ShrincsSeed([seed + peer; 32]), 0, tree_depth))
            .collect::<Vec<Signer>>();

        Self {
            tree_depth,
            pks: signers
                .iter()
                .enumerate()
                .map(|(peer, signer)| (PeerId::from(peer as u16), signer.public_key()))
                .collect(),
            signers,
            next_leaf: 0,
        }
    }

    fn output(&self, tweak: sha256::Hash, value: Amount) -> TxOut {
        TxOut {
            value,
            script_pubkey: script_pubkey(&self.pks, &tweak),
        }
    }

    /// The fee of a transaction at one sat per vbyte according to our
    /// estimate, which is what the federation would pay.
    fn vbytes(&self, inputs: usize, outputs: u64, signing: Signing) -> u64 {
        let signature_size = if signing.stateless {
            STATELESS_SIGNATURE_SIZE
        } else {
            stateful_signature_size(self.tree_depth)
        };

        tx_vbytes(&self.pks, &vec![signature_size; inputs], outputs)
    }

    fn spend(&mut self, coins: &[Coin], output: Vec<TxOut>, signing: Signing) -> Transaction {
        let mut tx = Transaction {
            version: Version::TWO,
            lock_time: LockTime::ZERO,
            input: coins
                .iter()
                .map(|coin| TxIn {
                    previous_output: coin.outpoint,
                    script_sig: ScriptBuf::new(),
                    sequence: Sequence::MAX,
                    witness: Witness::new(),
                })
                .collect(),
            output,
        };

        let prevouts = coins
            .iter()
            .map(|coin| self.output(coin.tweak, coin.value))
            .collect::<Vec<TxOut>>();

        for (index, coin) in coins.iter().enumerate() {
            let script = leaf_script(&self.pks, &coin.tweak);

            let message = if signing.stock_sighash {
                SighashCache::new(&tx)
                    .taproot_script_spend_signature_hash(
                        index,
                        &Prevouts::All(&prevouts),
                        TapLeafHash::from_script(&script, LeafVersion::TapScript),
                        TapSighashType::Default,
                    )
                    .expect("We provide a prevout for every input")
                    .to_byte_array()
            } else {
                sighash(&tx, index, &prevouts, &script)
            };

            let leaf = if signing.stateless {
                None
            } else {
                self.next_leaf += 1;

                Some(self.next_leaf - 1)
            };

            let signatures = self
                .signers
                .iter()
                .zip(self.pks.values())
                .enumerate()
                .map(|(peer, (signer, pk))| {
                    if signing.signers <= peer {
                        return None;
                    }

                    let signature = signer.sign(&message, leaf);

                    // The signature is one consensus would accept from a peer.
                    verify_signature(
                        self.tree_depth,
                        &ShrincsInput { epoch: 0, leaf },
                        &message,
                        &signature,
                        pk,
                    )
                    .expect("Our own signature is valid");

                    Some(signature)
                })
                .collect::<Vec<Option<Vec<u8>>>>();

            tx.input[index].witness = witness(&script, &signatures);
        }

        tx
    }
}

fn tweak(byte: u8) -> sha256::Hash {
    sha256::Hash::from_byte_array([byte; 32])
}

/// A send: the federation's output pays a destination and its own change.
fn send(
    node: &Node,
    federation: &mut Federation,
    coin: &Coin,
    change_tweak: sha256::Hash,
    signing: Signing,
) -> (Transaction, u64) {
    let vbytes = federation.vbytes(1, 2, signing);

    let change = coin.value - WITHDRAWAL - Amount::from_sat(vbytes);

    let outputs = vec![
        federation.output(change_tweak, change),
        TxOut {
            value: WITHDRAWAL,
            script_pubkey: node.wallet_address().script_pubkey(),
        },
    ];

    (
        federation.spend(std::slice::from_ref(coin), outputs, signing),
        vbytes,
    )
}

fn change_coin(tx: &Transaction, tweak: sha256::Hash) -> Coin {
    Coin {
        outpoint: OutPoint::new(tx.compute_txid(), 0),
        value: tx.output[0].value,
        tweak,
    }
}

#[test]
#[ignore = "Requires a regtest bitcoin node enforcing HashCover"]
fn node_accepts_send_and_receive_transactions() {
    let node = Node::connect();

    let mut federation = Federation::new(10, 4);

    assert_eq!(federation.pks.to_num_peers().threshold(), 3);

    let coin = node.fund(&federation, tweak(1));

    let (tx, vbytes) = send(&node, &mut federation, &coin, tweak(2), Signing::stateful());

    node.accept("send (1 input, 2 outputs, depth 4)", &tx, &[coin], vbytes);

    // A receive: the federation's output and a deposit to a different tweak
    // are merged into a new federation output.
    let coins = [change_coin(&tx, tweak(2)), node.fund(&federation, tweak(3))];

    let vbytes = federation.vbytes(2, 1, Signing::stateful());

    let value = coins[0].value + coins[1].value - Amount::from_sat(vbytes);

    let tx = federation.spend(
        &coins,
        vec![federation.output(tweak(4), value)],
        Signing::stateful(),
    );

    node.accept("receive (2 inputs, 1 output, depth 4)", &tx, &coins, vbytes);
}

#[test]
#[ignore = "Requires a regtest bitcoin node enforcing HashCover"]
fn node_accepts_stateless_signatures() {
    let node = Node::connect();

    let mut federation = Federation::new(20, 4);

    let signing = Signing {
        stateless: true,
        ..Signing::stateful()
    };

    let coin = node.fund(&federation, tweak(1));

    let (tx, vbytes) = send(&node, &mut federation, &coin, tweak(2), signing);

    assert_eq!(tx.input[0].witness.iter().next().map(<[u8]>::len), Some(0));
    assert_eq!(
        tx.input[0].witness.iter().nth(1).map(<[u8]>::len),
        Some(STATELESS_SIGNATURE_SIZE)
    );

    node.accept("send (stateless)", &tx, &[coin], vbytes);

    // A receive whose inputs are both signed statelessly is the largest
    // transaction the federation ever creates.
    let coins = [change_coin(&tx, tweak(2)), node.fund(&federation, tweak(3))];

    let vbytes = federation.vbytes(2, 1, signing);

    let value = coins[0].value + coins[1].value - Amount::from_sat(vbytes);

    let tx = federation.spend(&coins, vec![federation.output(tweak(4), value)], signing);

    node.accept("receive (stateless)", &tx, &coins, vbytes);
}

#[test]
#[ignore = "Requires a regtest bitcoin node enforcing HashCover"]
fn node_rejects_invalid_spends() {
    let node = Node::connect();

    let mut federation = Federation::new(30, 4);

    let coin = node.fund(&federation, tweak(1));

    let signing = Signing {
        signers: 2,
        ..Signing::stateful()
    };

    let (tx, _) = send(&node, &mut federation, &coin, tweak(2), signing);

    node.reject("send with 2 of 4 signatures", &tx);

    let signing = Signing {
        stock_sighash: true,
        ..Signing::stateful()
    };

    let (tx, _) = send(&node, &mut federation, &coin, tweak(2), signing);

    node.reject("send signed over the stock BIP 342 sighash", &tx);

    // The very same output is spendable with valid signatures.
    let (tx, vbytes) = send(&node, &mut federation, &coin, tweak(2), Signing::stateful());

    node.accept("send (control for the rejections)", &tx, &[coin], vbytes);
}

#[test]
#[ignore = "Requires a regtest bitcoin node enforcing HashCover"]
fn node_accepts_signatures_of_a_deep_tree() {
    let node = Node::connect();

    let mut federation = Federation::new(40, 16);

    assert_eq!(stateful_signature_size(16), 789);

    let coin = node.fund(&federation, tweak(1));

    let (tx, vbytes) = send(&node, &mut federation, &coin, tweak(2), Signing::stateful());

    node.accept("send (depth 16)", &tx, &[coin], vbytes);
}

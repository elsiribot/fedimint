"use strict";

// ================================================================ helpers

const $ = (id) => document.getElementById(id);

const esc = (value) =>
  String(value ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c]);

async function api(path, body) {
  const response = await fetch(path, body === undefined
    ? {}
    : { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) });

  const json = await response.json().catch(() => ({ error: `HTTP ${response.status}` }));

  if (!response.ok) throw new Error(json.error || `HTTP ${response.status}`);

  return json;
}

// Within one refresh every path is fetched once, however many parts of the
// page ask for it.
let cycle = new Map();

function load(path) {
  if (!cycle.has(path)) cycle.set(path, api(path));
  return cycle.get(path);
}

const attempt = (promise) => promise.catch(() => null);

// Only touch the DOM when the markup changed, so that polling neither
// flickers nor destroys a text selection.
const rendered = new Map();

function render(id, html) {
  if (rendered.get(id) === html) return;
  rendered.set(id, html);
  $(id).innerHTML = html;
}

const num = (value) => Number(value).toLocaleString("en-US");
const sats = (value) => (value == null ? "–" : `${num(value)} sat`);
const msats = (value) => (value == null ? "–" : `${num(Math.floor(Number(value) / 1000))} sat`);
const clock = (secs) => new Date(secs * 1000).toLocaleTimeString("en-GB", { hour: "2-digit", minute: "2-digit" });
const brief = (value, head = 8, tail = 6) =>
  value && value.length > head + tail + 1 ? `${value.slice(0, head)}…${tail ? value.slice(-tail) : ""}` : value ?? "";
const plural = (count, word) => `${num(count)} ${word}${count === 1 ? "" : "s"}`;

// What is open (disclosures, expanded values) survives re-rendering.
const open = new Set();

// A protocol value: shortened to its ends, with the full value one click
// away. Never a wall of hex unless asked for.
function hex(value, key) {
  if (value == null || value === "") return `<span class="quiet">–</span>`;

  const text = String(value);
  const copy = `<button class="mini" data-copy="${esc(text)}">copy</button>`;

  if (text.length <= 20) return `<span class="hex">${esc(text)}</span> ${copy}`;

  if (open.has(key)) {
    return `<span class="hex open">${esc(text)}</span><button class="mini" data-toggle="${esc(key)}">shorten</button> ${copy}`;
  }

  return `<span class="hex" title="${text.length} characters">${esc(brief(text, 10, 8))}</span> <button class="mini" data-toggle="${esc(key)}">show</button> ${copy}`;
}

const pill = (text, kind = "") => `<span class="pill ${kind}">${esc(text)}</span>`;
const term = (text) => `<span class="term">${esc(text)}</span>`;

function facts(rows) {
  return `<dl class="facts">${rows
    .filter(Boolean)
    .map(([name, value]) => `<dt>${name}</dt><dd>${value}</dd>`)
    .join("")}</dl>`;
}

// A small "details" link under a step.
function more(key, label, body) {
  return `<details class="more" data-details="${esc(key)}" ${open.has(key) ? "open" : ""}><summary>${esc(label)}</summary><div class="body">${body}</div></details>`;
}

// A collapsed section whose header says what is inside.
function section(key, name, summary, body) {
  return `<details class="section" data-details="${esc(key)}" ${open.has(key) ? "open" : ""}><summary><span class="name">${name}</span><span class="sum">${summary}</span></summary><div class="body">${body}</div></details>`;
}

function steps(list) {
  return `<ol class="steps">${list
    .filter(Boolean)
    .map(
      (s) => `<li class="step ${s.state}"><span class="dot"></span>
        <div class="title">${s.title}</div>
        ${s.note ? `<div class="note">${s.note}</div>` : ""}
        ${s.details ? more(s.details.key, s.details.label ?? "Details", s.details.body) : ""}
      </li>`,
    )
    .join("")}</ol>`;
}

// The one-time keys of a key generation as a strip: used, this one, free.
function keyStrip(capacity, assigned, { highlight = null, rotation = null, big = false } = {}) {
  if (capacity > 256) return `<span class="meter"><i style="width:${(100 * assigned) / capacity}%"></i></span>`;

  let cells = "";

  for (let leaf = 0; leaf < capacity; leaf++) {
    const classes = [leaf === highlight ? "this" : leaf < assigned ? "used" : "", leaf === rotation ? "rotate" : ""].join(" ");
    cells += `<i class="${classes}" title="one-time key ${leaf + 1} (leaf index ${leaf})"></i>`;
  }

  return `<span class="keys ${big ? "big" : ""}">${cells}</span>`;
}

document.addEventListener("click", (event) => {
  const toggle = event.target.closest("[data-toggle]");

  if (toggle) {
    event.preventDefault();
    const key = toggle.dataset.toggle;
    if (open.has(key)) open.delete(key);
    else open.add(key);
    refresh();
    return;
  }

  const copy = event.target.closest("[data-copy]");

  if (copy) {
    event.preventDefault();
    if (navigator.clipboard) navigator.clipboard.writeText(copy.dataset.copy).catch(() => {});
    copy.textContent = "copied";
    return;
  }

  const fund = event.target.closest("[data-fund]");

  if (fund) {
    $("dev").open = true;
    $("dev-address").value = fund.dataset.fund;
    $("dev-amount").focus();
  }
});

document.addEventListener(
  "toggle",
  (event) => {
    const key = event.target.dataset && event.target.dataset.details;

    if (!key) return;
    if (event.target.open) open.add(key);
    else open.delete(key);
  },
  true,
);

// ================================================================ shared data

let status = { joined: false };
let config = null;

async function getConfig() {
  if (!config) config = await api("/api/config");
  return config;
}

const capacity = () => config?.shrincs?.signatures_per_epoch ?? null;
const federationLabel = () => status.federation_name || "Unnamed federation";

// The one-time key consensus picked for an input, in plain words first.
function keyPhrase(input) {
  if (input.leaf == null) {
    return `no one-time key left in key generation ${input.epoch}, large fallback signatures ${term("stateless")}`;
  }

  const of = capacity() ? ` of ${capacity()}` : "";

  return `one-time key ${input.leaf + 1}${of} of key generation ${input.epoch} ${term(`leaf index ${input.leaf}, epoch ${input.epoch}`)}`;
}

// ================================================================ script and address details

function scriptView(elements, keySet) {
  const peers = Object.keys(keySet || {});
  let key = 0;

  const why = (element, index) => {
    if (index === 0) return "tweak: for a deposit the hash of the depositor's claim key, for the federation's coin a hash chaining it to the previous one";
    if (index === 1) return "drop it again; hash-based keys cannot be tweaked, so the tweak is only data";
    if (!element.op && element.len === 48) return `key of guardian ${peers[key++] ?? "?"}`;
    if (element.op === "OP_CHECKSHRINCS") return "1 if the signature is valid, 0 if empty";
    if (element.op === "OP_CHECKSHRINCSADD") return "add 1 if the signature is valid";
    if (element.op && element.op.startsWith("OP_PUSHNUM")) return "signatures required";
    if (element.op === "OP_NUMEQUAL") return "exactly that many must be valid";
    return "";
  };

  return `<div class="script">${elements
    .map((element, index) => {
      const note = why(element, index);
      const code = element.op ? `<span class="op">${esc(element.op)}</span>` : `&lt;${element.len} bytes ${esc(brief(element.data, 8, 6))}&gt;`;

      return `<div>${code}${note ? ` <span class="why">${esc(note)}</span>` : ""}</div>`;
    })
    .join("")}</div>`;
}

function addressDetails(a) {
  const k = `addr-${a.address}`;

  if (!a.key_set) {
    return facts([["Address", hex(a.address, `${k}-a`)], ["Output script", hex(a.script_pubkey, `${k}-spk`)]]);
  }

  const guardians = Object.keys(a.key_set).length;

  return `
    <p class="explain">The address commits to one script: ${a.threshold} of the ${guardians} guardians must sign with their hash-based keys.</p>
    ${facts([
      ["Key generation", `${a.epoch} ${a.epoch === a.active_epoch ? pill("current", "ok") : pill(`retired, current is ${a.active_epoch}`, "wait")} ${term("key epoch")}`],
      ["Your claim key", `${hex(a.claim_public_key, `${k}-cpk`)} ${term("SHRINCS public key, 48 bytes")}<div class="quiet">A hash-based key from your wallet secret. Only it can claim deposits to this address, however often the address is paid.</div>`],
      ["Claim key number", `${num(a.claim_key_number)} ${term(`index ${a.index} = epoch << 40 | claim key << 20 | grind`)}<div class="quiet">Every address has its own claim key.</div>`],
      ["Grind counter", `${num(a.grind)}<div class="quiet">Counted up until the address passes the guardians' deposit filter, so finding an address costs one key generation.</div>`],
      ["Script's first push", `${hex(a.tweak, `${k}-tw`)} ${term("claim tweak = sha256(claim key ‖ grind counter)")}`],
      ["Script hash", `${hex(a.merkle_root, `${k}-mr`)} ${term("TapLeaf hash = Merkle root, single leaf")}`],
      ["Output script", `${hex(a.script_pubkey, `${k}-spk`)} ${term("OP_2 <root>, P2MR, witness v2")}`],
      ["Control block", `${hex(a.control_block, `${k}-cb`)} ${term("0xc0 | 1, no Merkle path")}`],
    ])}
    ${section(`${k}-keys`, "Guardian keys", `${guardians} keys, 48 bytes each`, `<div class="scroll"><table><tr><th>Guardian</th><th>SHRINCS public key</th></tr>${Object.entries(a.key_set)
      .map(([peer, pk]) => `<tr><td>${esc(peer)}</td><td>${hex(pk, `${k}-pk-${peer}`)}</td></tr>`)
      .join("")}</table></div>`)}
    ${section(`${k}-script`, "Script", `${a.leaf_script_size} bytes, leaf version 0x${esc(a.leaf_version)}`, `${scriptView(a.leaf_script_asm, a.key_set)}${facts([["Raw script", hex(a.leaf_script, `${k}-ls`)]])}`)}`;
}

// ================================================================ bitcoin transaction pieces

function sharesSummary(input) {
  const present = (input.signatures || []).filter((s) => s.present);

  if (!present.length) return "none yet";

  const kinds = [...new Set(present.map((s) => s.kind))].join(" and ");
  const sizes = [...new Set(present.map((s) => s.size))].map((size) => `${num(size)} B`).join(" / ");
  const bad = present.some((s) => !s.valid || !s.matches_assignment);

  return `${present.length} of ${input.signatures.length}, ${kinds}, ${sizes} each${bad ? " — CHECK FAILED" : ", all verified"}`;
}

function sharesTable(input, k) {
  const rows = (input.signatures || []).map((s) =>
    s.present
      ? `<tr>
          <td>${esc(s.peer)}</td>
          <td>${s.kind === "stateful" ? "compact" : s.kind === "stateless" ? "fallback" : "malformed"} ${term(s.kind)}</td>
          <td class="num">${s.leaf_index == null ? "–" : s.leaf_index + 1}</td>
          <td class="num">${num(s.size)} B</td>
          <td>${s.valid ? pill("valid", "ok") : pill("invalid", "bad")} ${s.matches_assignment ? pill("right key", "ok") : pill("wrong key", "bad")}</td>
          <td>${hex(s.hex, `${k}-sig-${s.peer}`)}</td>
        </tr>`
      : `<tr><td>${esc(s.peer)}</td><td colspan="5" class="quiet">did not sign</td></tr>`,
  );

  return `<p class="explain">Each signature is verified in this server against the guardian's public key and the message, and checked to use exactly the one-time key consensus assigned.</p>
    <div class="scroll"><table><tr><th>Guardian</th><th>Kind</th><th class="num">One-time key</th><th class="num">Size</th><th>Checked</th><th>Signature</th></tr>${rows.join("")}</table></div>`;
}

function witnessTable(input, k) {
  if (!input.witness) return `<p class="explain">Not assembled yet: waiting for enough signatures.</p>`;

  return `<p class="explain">One slot per key in reverse order (the first key's check pops the top of the stack), then the script and the control block.</p>
    <div class="scroll"><table><tr><th class="num">#</th><th>Item</th><th class="num">Size</th><th>Data</th></tr>${input.witness
      .map((w) => `<tr><td class="num">${w.position}</td><td>${esc(w.role)}</td><td class="num">${num(w.size)} B</td><td>${w.size ? hex(w.hex, `${k}-w-${w.position}`) : `<span class="quiet">empty</span>`}</td></tr>`)
      .join("")}</table></div>`;
}

function inputBody(input, k) {
  const witnessBytes = input.witness ? input.witness.reduce((sum, w) => sum + w.size, 0) : 0;

  return `
    ${facts([
      ["Spends", `${hex(input.previous_output, `${k}-prev`)} ${term("outpoint")}`],
      ["Value", sats(input.value_sat)],
      ["Signing key", keyPhrase(input)],
      ["Message to sign", `${hex(input.sighash, `${k}-sh`)} ${term("sighash, BIP 342 script path, key_version 0x03")}`],
      ["Script's first push", `${hex(input.tweak, `${k}-tweak`)} ${term(input.role === "deposit" ? "claim tweak = sha256(claim key ‖ grind counter)" : "tweak chaining the federation's coins")}`],
      ["Output script", hex(input.script_pubkey, `${k}-spk`)],
      ["Script hash", `${hex(input.leaf_hash, `${k}-lh`)} ${term("TapLeaf hash")}`],
    ])}
    ${section(`${k}-shares`, "Signatures", sharesSummary(input), sharesTable(input, k))}
    ${section(`${k}-witness`, "Witness stack", input.witness ? `${input.witness.length} items, ${num(witnessBytes)} B` : "not assembled yet", witnessTable(input, k))}
    ${section(`${k}-script`, "Script", `${input.leaf_script.length / 2} bytes`, `${scriptView(input.leaf_script_asm, input.key_set)}${facts([["Raw script", hex(input.leaf_script, `${k}-ls`)]])}`)}`;
}

function inputSections(tx, prefix) {
  return tx.inputs
    .map((input) => {
      const what = input.role === "deposit" ? "the deposit" : "the federation's coin";

      return section(`${prefix}-in-${input.index}`, `Input ${input.index}: ${what}`, input.leaf == null ? `fallback signatures, key generation ${input.epoch}` : `one-time key ${input.leaf + 1}, key generation ${input.epoch}`, inputBody(input, `${prefix}-in-${input.index}`));
    })
    .join("");
}

const txStatusPill = (status) =>
  status === "final" ? pill("final", "ok") : status === "signed" ? pill("broadcast", "wait") : status === "unsigned" ? pill("signing", "wait") : pill("unknown");

function nodeLine(tx) {
  if (!tx.node) return null;
  if (tx.node.known) return tx.node.confirmations > 0 ? `${plural(tx.node.confirmations, "confirmation")} on the regtest node.` : "In the regtest node's mempool.";
  if (tx.status === "unsigned") return "Not broadcast yet.";

  return `<span class="bad">The regtest node does not have it.</span>`;
}

function sizeFacts(tx) {
  const signed = tx.status !== "unsigned";

  return [
    ["Fee", `${sats(tx.fee_sat)}, ${tx.estimated_feerate.toFixed(2)} sat/vB`],
    ["Size charged", `${num(tx.estimated_vbytes)} vB ${term("estimated when created, from the signature kinds")}`],
    ["Size on chain", signed ? `${num(tx.actual_vbytes)} vB ${tx.actual_vbytes <= tx.estimated_vbytes ? pill("within estimate", "ok") : pill("over estimate", "bad")} ${term(`${num(tx.actual_weight)} WU, ${num(tx.actual_size)} bytes`)}` : `<span class="quiet">known once signed</span>`],
  ];
}

// ================================================================ landing

function activityRows(operations, deposits) {
  const claimed = new Set(operations.filter((op) => op.kind === "receive").map((op) => op.outpoint));

  const rows = [];

  for (const d of deposits) {
    if (claimed.has(d.outpoint)) continue;

    const p = d.progress;

    rows.push({
      created: Number.MAX_SAFE_INTEGER,
      html: `<a class="row" href="#dep/${esc(d.outpoint)}"><span>Deposit</span><span class="num grow">${sats(p.value_sat)}</span>${pill(p.stage === "mempool" ? "waiting for a block" : `${p.confirmations} of ${p.required} confirmations`, "wait")}</a>`,
    });
  }

  for (const op of operations) {
    const tx = op.bitcoin_txid ? chain.get(op.bitcoin_txid) : null;
    let state;

    if (op.state === "aborted" || op.state === "failure") state = pill("rejected", "bad");
    else if (op.kind === "receive") state = op.state === "success" ? pill("ecash issued", "ok") : pill("claiming", "wait");
    else if (op.state === "pending") state = pill("submitting", "wait");
    else state = tx ? txStatusPill(tx.status) : pill("sent", "ok");

    const href = op.kind === "receive" && op.outpoint ? `#dep/${op.outpoint}` : `#op/${op.operation_id}`;

    rows.push({
      created: op.created,
      html: `<a class="row" href="${esc(href)}"><span>${op.kind === "receive" ? "Deposit" : "Withdrawal"}</span><span class="num grow">${sats(op.value_sat)}</span>${state}<span class="when">${clock(op.created)}</span></a>`,
    });
  }

  return rows.sort((a, b) => b.created - a.created).map((row) => row.html);
}

let chain = new Map();

async function loadChain() {
  const txs = await attempt(load("/api/txs"));

  chain = new Map((txs?.txs ?? []).map((tx) => [tx.txid, tx]));
}

async function refreshWallet() {
  const [operations, deposits] = await Promise.all([load("/api/operations"), load("/api/deposits"), loadChain()]);

  render(
    "wallet-head",
    `<div class="balance"><div class="fed">${esc(federationLabel())} on ${esc(status.network)}</div>
      <div class="amount">${num(Math.floor(status.balance_msat / 1000))} <span class="unit">sat</span></div></div>`,
  );

  const rows = activityRows(operations.operations, deposits.deposits);
  const all = open.has("activity-all");
  const shown = all ? rows : rows.slice(0, 6);

  render(
    "activity",
    rows.length
      ? `<div class="rows">${shown.join("")}</div>${rows.length > 6 ? `<p><a href="#" data-toggle="activity-all">${all ? "Show fewer" : `Show all ${rows.length}`}</a></p>` : ""}`
      : `<div class="rows"><div class="empty">Nothing yet. Deposit bitcoin to get ecash.</div></div>`,
  );
}

// ================================================================ deposit flow

// The wallet input of a claim. On a SHRINCS federation the address's claim
// key signs a delegation to a key that is used for this transaction only.
function claimInput(w, k) {
  if (!w) return "";
  if (w.version !== "V1") return `<pre>${esc(JSON.stringify(w.input, null, 2))}</pre>`;

  const summary = w.signature_summary;
  const kind = summary.kind === "stateless" ? "fallback kind" : summary.kind;

  return `
    <p class="explain">Your claim key signs a message handing this one claim to a one-time key. That one-time elliptic curve key signs only this single transaction, because the fedimint transaction format only knows elliptic curve signatures.</p>
    ${facts([
      ["Input version", `V1 ${term("WalletInputV1")}`],
      ["Claim key", `${hex(w.claim_public_key, `${k}-cpk`)} ${term("SHRINCS public key, 48 bytes")}`],
      ["Grind counter", num(w.grind)],
      ["Must match the script", `${hex(w.claim_tweak, `${k}-ctw`)} ${term("sha256(claim key ‖ grind counter) = the script's first push")}`],
    ])}
    ${section(
      `${k}-message`,
      "Message the claim key signs",
      `deposit number ${num(w.output_index)}, fee ${sats(w.fee_sat)}, the one-time key`,
      facts([
        ["Deposit number", `${num(w.output_index)} ${term("output index in the federation's deposit log")}`],
        ["Bitcoin fee", sats(w.fee_sat)],
        ["One-time transaction key", `${hex(w.auth_key, `${k}-auth`)} ${term("secp256k1 auth_key, random, used once")}`],
        ["Message", `${hex(w.claim_message, `${k}-msg`)} ${term("sha256(output index ‖ fee ‖ auth key)")}`],
        ["Signing context", `<span class="mono">${esc(w.signing_context)}</span>`],
      ]),
    )}
    ${section(
      `${k}-signature`,
      "Claim signature",
      `${num(summary.size)} B, ${kind}, ${w.signature_valid ? "verified here" : "FAILED verification here"}`,
      facts([
        ["Kind", `large signature that needs no state ${term(summary.kind)}<div class="quiet">The claim key never uses its one-time keys, so an address can be claimed any number of times.</div>`],
        ["Size", `${num(summary.size)} bytes`],
        ["Verified here", w.signature_valid ? pill("valid", "ok") : pill("invalid", "bad")],
        ["Signature", hex(w.signature, `${k}-sig`)],
      ]),
    )}`;
}

function depositSteps({ address, pending, op, ftx, btx, deposits }) {
  const k = `dep-${address?.address ?? "x"}-${pending?.outpoint ?? op?.outpoint ?? "new"}`;
  const seen = Boolean(pending || op);
  const p = pending?.progress;
  const mined = p?.stage === "confirming" || Boolean(op);
  const deep = Boolean(op) || (p?.stage === "confirming" && p.confirmations >= p.required);
  const value = op?.value_sat ?? p?.value_sat;
  const failed = op && (op.state === "aborted" || op.state === "failure");
  const claimed = op?.state === "success";

  const list = [];

  list.push({
    state: "done",
    title: "Deposit address created",
    note: address ? `It belongs to key generation ${address.epoch}.` : "",
    details: address && { key: `${k}-address`, label: "How this address is built", body: addressDetails(address) },
  });

  list.push({
    state: mined ? "done" : seen ? "active" : "todo",
    title: seen ? `Payment of ${sats(value)} seen` : "Payment seen on chain",
    note: !seen
      ? "Waiting for a payment to this address."
      : mined
        ? p?.height ? `Mined in block ${num(p.height)}.` : "Mined."
        : "In the guardians' mempool, waiting for a block.",
    details: seen && {
      key: `${k}-seen`,
      body: facts([["Deposit output", `${hex(pending?.outpoint ?? op?.outpoint, `${k}-outpoint`)} ${term("txid:vout")}`], ["Value", sats(value)], deposits && ["Guardians' view of the mempool", `${esc(deposits.mempool_visibility.toLowerCase())} ${term("each guardian reports what its own node sees")}`]]),
    },
  });

  list.push({
    state: deep ? "done" : mined ? "active" : "todo",
    title: "Confirmed deep enough",
    note: deep
      ? "The guardians agree the block is final."
      : mined
        ? `${p.confirmations} of ${p.required} confirmations. The guardians only act on blocks that cannot be reorganised.`
        : "",
  });

  const stateless = btx?.inputs?.some((input) => input.leaf == null);
  const walletInput = ftx?.inputs?.find((input) => input.wallet);

  list.push({
    state: failed ? "fail" : op ? "done" : deep ? "active" : "todo",
    title: "Claim submitted to the guardians",
    note: failed
      ? "The guardians rejected the claim. The wallet retries on its own."
      : op
        ? `You pay ${sats(op.fee_sat)} for the federation's bitcoin transaction${btx ? (stateless ? ", more than usual because it needs large fallback signatures." : ", the price of compact signatures.") : "."}`
        : deep
          ? "The wallet claims on its own, usually within seconds."
          : "",
    details: op && {
      key: `${k}-claim`,
      body: `<p class="explain">The claim is a fedimint transaction: a wallet input naming the deposit and proving you hold the address's claim key, funding ecash outputs.</p>
        ${facts([
          ["Fedimint transaction", `<a href="#ftx/${esc(op.fedimint_txid)}">${esc(brief(op.fedimint_txid))}</a>${ftx ? `, accepted in session ${ftx.session}` : ""}`],
          ["Bitcoin fee offered", sats(op.fee_sat)],
          ["Module fee", msats(op.module_fee_msat)],
        ])}
        ${walletInput ? claimInput(walletInput.wallet, `${k}-claim`) : `<p class="explain">The input shows up here once consensus has ordered the transaction.</p>`}`,
    },
  });

  const first = claimed && !op.bitcoin_txid;
  const signed = btx && btx.status !== "unsigned";
  const depositInput = btx?.inputs?.find((input) => input.role === "deposit");

  list.push({
    state: first || signed ? "done" : btx ? "active" : "todo",
    title: "Guardians sign the bitcoin transaction",
    note: first
      ? "Not needed: this was the first deposit, so its output simply became the federation's coin."
      : btx
        ? `The deposit is merged into the federation's coin. It is signed with ${depositInput ? keyPhrase(depositInput) : "…"}.`
        : "",
    details: btx && {
      key: `${k}-sign`,
      body: `${facts([["Bitcoin transaction", `<a href="#tx/${esc(btx.txid)}">${esc(brief(btx.txid))}</a>`]])}${inputSections(btx, k)}`,
    },
  });

  if (!first) {
    list.push({
      state: btx?.status === "final" ? "done" : signed ? "active" : "todo",
      title: "Bitcoin transaction confirmed",
      note: btx ? [btx.status === "final" ? "Final for the federation." : signed ? "Broadcast, waiting to be buried." : "", nodeLine(btx)].filter(Boolean).join(" ") : "",
      details: btx && signed && {
        key: `${k}-confirm`,
        body: `${facts([["Transaction", hex(btx.txid, `${k}-txid`)], ...sizeFacts(btx), ["Raw transaction", hex(btx.raw, `${k}-raw`)]])}`,
      },
    });
  }

  const issued = op ? op.value_sat * 1000 - op.fee_sat * 1000 - op.module_fee_msat : null;

  list.push({
    state: claimed ? "done" : "todo",
    title: claimed ? `${msats(issued)} of ecash issued` : "Ecash issued",
    note: claimed ? "It is in your balance." : "",
    details: claimed && {
      key: `${k}-issued`,
      body: facts([
        ["Deposit", sats(op.value_sat)],
        ["Bitcoin fee", `− ${sats(op.fee_sat)}`],
        ["Module fee", `− ${msats(op.module_fee_msat)}`],
        ["Ecash", `${msats(issued)} <span class="quiet">before the mint's own per-note fees</span>`],
      ]),
    },
  });

  return steps(list);
}

async function depositData(address, outpoint) {
  const [addresses, deposits, operations] = await Promise.all([load("/api/addresses"), load("/api/deposits"), load("/api/operations")]);

  const op = outpoint ? operations.operations.find((o) => o.kind === "receive" && o.outpoint === outpoint) : null;
  const pending = outpoint ? deposits.deposits.find((d) => d.outpoint === outpoint) : null;
  const addr = address ?? op?.address ?? pending?.address;

  const [ftx, btx] = await Promise.all([
    op ? attempt(load(`/api/fedimint_tx/${op.fedimint_txid}`)) : null,
    op?.bitcoin_txid ? attempt(load(`/api/tx/${op.bitcoin_txid}`)) : null,
  ]);

  return { address: addresses.addresses.find((a) => a.address === addr), pending, op, ftx, btx, addresses, deposits, operations };
}

// The page for making a new deposit: the current address, then the steps
// ahead. Once a payment shows up it becomes that deposit's page.
async function refreshDeposit() {
  const [addresses, deposits, operations] = await Promise.all([load("/api/addresses"), load("/api/deposits"), load("/api/operations")]);

  await getConfig();

  const current = addresses.addresses[0];

  if (!current) {
    render("deposit", `<h1>Deposit</h1><p class="lede">Preparing your first address. This takes a moment: the wallet searches for an address the guardians will notice.</p>`);
    return;
  }

  const claimed = new Set(operations.operations.filter((op) => op.kind === "receive").map((op) => op.outpoint));
  const incoming = deposits.deposits.find((d) => d.address === current.address && !claimed.has(d.outpoint));

  if (incoming) {
    location.replace(`#dep/${incoming.outpoint}`);
    return;
  }

  render(
    "deposit",
    `<h1>Deposit</h1>
    <p class="lede">Send bitcoin to this address. You get ecash once the payment is ${config.block_count_vote_delay + 1} blocks deep.</p>
    <div class="address">${esc(current.address)}</div>
    <p><button class="mini" data-copy="${esc(current.address)}">copy address</button>${status.dev ? ` <button class="mini" data-fund="${esc(current.address)}">pay it from the regtest node</button>` : ""}</p>
    ${depositSteps({ address: current, deposits })}`,
  );
}

async function refreshDepositFlow(outpoint) {
  await getConfig();

  const data = await depositData(null, outpoint);

  if (!data.op && !data.pending) {
    render("flow", `<h1>Deposit</h1><p class="lede">The guardians no longer report this payment and this wallet has not claimed it.</p>`);
    return;
  }

  render(
    "flow",
    `<h1>Deposit of ${sats(data.op?.value_sat ?? data.pending.progress.value_sat)}</h1>
    <p class="lede">To ${hex(data.address?.address ?? data.pending?.address, `flow-addr-${outpoint}`)}</p>
    ${depositSteps(data)}`,
  );
}

// ================================================================ withdrawal

let quote = null;

// The quote comes as the client's debug rendering of per-unit amounts.
function federationFee(text) {
  const match = /(\d+)msat/.exec(text ?? "");

  return match ? `${msats(match[1])} ${term(text)}` : `<span class="mono">${esc(text ?? "–")}</span>`;
}

function renderQuote(error) {
  if (error) {
    render("withdraw-quote", `<p class="bad">${esc(error)}</p>`);
    return;
  }

  if (!quote) {
    render("withdraw-quote", "");
    return;
  }

  const q = quote.result;

  render(
    "withdraw-quote",
    `<h2>Quote</h2>
    ${facts([
      ["Recipient gets", `<b>${sats(q.value_sat)}</b>`],
      ["Bitcoin fee", sats(q.fee_sat)],
      ["Taken from your balance", `${sats(q.value_sat + q.fee_sat)} plus federation fees`],
      ["Your balance", msats(q.balance_msat)],
    ])}
    ${q.federation_fee_error ? `<p class="bad">${esc(q.federation_fee_error)}</p>` : ""}
    ${more(
      "quote-details",
      "What is sent to the guardians",
      `<p class="explain">A wallet output inside a fedimint transaction, funded with your ecash. The fee pays for the federation's bitcoin transaction.</p>
      <pre>${esc(JSON.stringify(q.wallet_output, null, 2))}</pre>
      ${facts([
        ["Encoded", hex(q.wallet_output_hex, "quote-hex")],
        ["Destination script", hex(q.destination_script_pubkey, "quote-spk")],
        ["Federation fees", federationFee(q.federation_fee)],
        ["Smallest withdrawal", sats(q.dust_limit_sat)],
      ])}`,
    )}
    <p class="inline"><button class="primary" id="withdraw-send">Send withdrawal</button><button id="withdraw-cancel">Cancel</button></p>
    <p id="withdraw-result"></p>`,
  );
}

$("withdraw-form").addEventListener("submit", async (event) => {
  event.preventDefault();

  const request = { address: $("withdraw-address").value.trim(), amount_sat: Number($("withdraw-amount").value) };

  if (!request.address || !Number.isInteger(request.amount_sat) || request.amount_sat <= 0) {
    quote = null;
    renderQuote("Enter an address and a whole number of sats.");
    return;
  }

  try {
    quote = { request, result: await api("/api/withdraw/quote", request) };
    renderQuote();
  } catch (error) {
    quote = null;
    renderQuote(error.message);
  }
});

$("withdraw-quote").addEventListener("click", async (event) => {
  if (event.target.id === "withdraw-cancel") {
    quote = null;
    renderQuote();
  }

  if (event.target.id === "withdraw-send" && quote) {
    event.target.disabled = true;

    try {
      const result = await api("/api/withdraw", { ...quote.request, fee_sat: quote.result.fee_sat });

      quote = null;
      renderQuote();
      $("withdraw-address").value = "";
      $("withdraw-amount").value = "";
      location.hash = `#op/${result.operation_id}`;
    } catch (error) {
      $("withdraw-result").innerHTML = `<span class="bad">${esc(error.message)}</span>`;
      event.target.disabled = false;
    }
  }
});

async function refreshWithdrawalFlow(operationId) {
  await getConfig();

  const operations = await load("/api/operations");
  const op = operations.operations.find((o) => o.operation_id === operationId);

  if (!op) {
    render("flow", `<h1>Withdrawal</h1><p class="lede">This wallet has no such operation.</p>`);
    return;
  }

  const [ftx, btx] = await Promise.all([attempt(load(`/api/fedimint_tx/${op.fedimint_txid}`)), op.bitcoin_txid ? attempt(load(`/api/tx/${op.bitcoin_txid}`)) : null]);

  const k = `wd-${operationId}`;
  const failed = op.state === "aborted" || op.state === "failure";
  const accepted = Boolean(ftx) || op.state === "success";
  const signed = btx && btx.status !== "unsigned";
  const input = btx?.inputs?.[0];
  const walletOutput = ftx?.outputs?.find((output) => output.wallet);
  const signers = input ? (input.signatures || []).filter((s) => s.present).length : 0;

  const list = [
    {
      state: "done",
      title: "Withdrawal submitted",
      note: `${sats(op.value_sat)} plus ${sats(op.fee_sat)} bitcoin fee, paid with ecash.`,
      details: {
        key: `${k}-submit`,
        body: `<p class="explain">A fedimint transaction: ecash inputs funding one wallet output that names the destination and the fee.</p>
          ${facts([["Fedimint transaction", `<a href="#ftx/${esc(op.fedimint_txid)}">${esc(brief(op.fedimint_txid))}</a>`], ["Module fee", msats(op.module_fee_msat)]])}
          ${walletOutput ? `<pre>${esc(JSON.stringify(walletOutput.wallet, null, 2))}</pre>` : ""}`,
      },
    },
    {
      state: failed ? "fail" : accepted ? "done" : "active",
      title: "Accepted by the guardians",
      note: failed ? "The guardians rejected the transaction; your ecash is returned." : ftx ? `Ordered by consensus in session ${ftx.session}.` : accepted ? "" : "Waiting for consensus to order it.",
    },
    {
      state: btx ? "done" : accepted && !failed ? "active" : "todo",
      title: "Bitcoin transaction created",
      note: input ? `Consensus assigned ${keyPhrase(input)}.` : "",
      details: btx && {
        key: `${k}-create`,
        body: `${facts([
          ["Bitcoin transaction", `<a href="#tx/${esc(btx.txid)}">${esc(brief(btx.txid))}</a>`],
          ["One-time keys used", capacity() && input.leaf != null ? keyStrip(capacity(), input.leaf, { highlight: input.leaf }) : "none"],
          ["Spends", `${hex(input.previous_output, `${k}-prev`)} ${term("the federation's coin")}`],
          ["Message to sign", `${hex(input.sighash, `${k}-sh`)} ${term("sighash")}`],
        ])}
        <div class="scroll"><table><tr><th class="num">#</th><th>Output</th><th class="num">Value</th><th>Address</th></tr>${btx.outputs
          .map((o) => `<tr><td class="num">${o.index}</td><td>${o.index === 0 ? "federation's new coin" : "your destination"}</td><td class="num">${sats(o.value_sat)}</td><td>${hex(o.address ?? o.script_pubkey, `${k}-o-${o.index}`)}</td></tr>`)
          .join("")}</table></div>`,
      },
    },
    {
      state: signed ? "done" : btx ? "active" : "todo",
      title: "Signed by the guardians",
      note: input ? `${signers} of ${input.signatures.length} guardians signed${signed ? "" : ` so far, ${config.threshold} needed`}.` : "",
      details: input && { key: `${k}-sign`, body: sharesTable(input, k) },
    },
    {
      state: signed ? (btx.node && !btx.node.known ? "fail" : "done") : "todo",
      title: "Broadcast",
      note: signed ? nodeLine(btx) ?? "Handed to the guardians' bitcoin nodes." : "",
      details: signed && {
        key: `${k}-broadcast`,
        body: `${facts([["Transaction", hex(btx.txid, `${k}-txid`)], ...sizeFacts(btx), ["Raw transaction", hex(btx.raw, `${k}-raw`)]])}
          ${section(`${k}-witness`, "Witness stack", `${input.witness.length} items`, witnessTable(input, k))}
          ${btx.node && !btx.node.known ? `<pre>${esc(JSON.stringify(btx.node, null, 2))}</pre>` : ""}`,
      },
    },
    {
      state: btx?.status === "final" ? "done" : signed ? "active" : "todo",
      title: "Final",
      note: btx?.status === "final" ? "Buried deep enough for the federation." : signed ? `Waiting for ${config.confirmation_finality_delay} blocks on top.` : "",
    },
  ];

  render("flow", `<h1>Withdrawal of ${sats(op.value_sat)}</h1><p class="lede">To ${hex(op.address, `${k}-dest`)}</p>${steps(list)}`);
}

// ================================================================ inspector: transactions

async function refreshTxs() {
  await getConfig();

  const { txs } = await load("/api/txs");

  if (!txs.length) {
    render("txs", `<div class="rows"><div class="empty">None yet. The first deposit creates none: its output simply becomes the federation's coin.</div></div>`);
    return;
  }

  const rows = txs
    .slice()
    .reverse()
    .map((tx) => {
      const keys = (tx.inputs ?? []).map((input) => `${input.leaf == null ? "fallback" : `key ${input.leaf + 1}`} of generation ${input.epoch}`).join(" + ");

      return `<a class="row" href="#tx/${esc(tx.txid)}">
        <span class="quiet num">#${tx.index}</span>
        <span class="id">${esc(brief(tx.txid, 8, 4))}</span>
        <span>${tx.kind === "receive" ? "deposit" : tx.kind === "send" ? "withdrawal" : "?"}</span>
        <span class="grow quiet">${esc(keys)}</span>
        <span class="num">${num(tx.vbytes)} vB</span>
        <span class="num">${sats(tx.fee_sat)}</span>
        ${txStatusPill(tx.status)}
      </a>`;
    });

  render("txs", `<div class="rows">${rows.join("")}</div>`);
}

async function refreshTx(txid) {
  await getConfig();

  let tx;

  try {
    tx = await load(`/api/tx/${txid}`);
  } catch (error) {
    render("tx", `<h1>Bitcoin transaction</h1><p class="bad">${esc(error.message)}</p>`);
    return;
  }

  const k = `tx-${txid}`;
  const signed = tx.status !== "unsigned";
  const what = tx.kind === "receive" ? "merges a deposit into the federation's coin" : "pays a withdrawal from the federation's coin";

  render(
    "tx",
    `<h1>Transaction #${tx.index ?? "?"} ${txStatusPill(tx.status)}</h1>
    <p class="lede">It ${what}.</p>
    ${facts([
      ["Transaction", `${hex(tx.txid, `${k}-id`)} ${term("txid")}`],
      ["Signed with", tx.inputs.map((input) => keyPhrase(input)).join("<br>")],
      ...sizeFacts(tx),
      tx.node && ["Regtest node", nodeLine(tx)],
    ])}
    ${inputSections(tx, k)}
    ${section(
      `${k}-outputs`,
      "Outputs",
      tx.outputs.map((o) => sats(o.value_sat)).join(" + "),
      `<div class="scroll"><table><tr><th class="num">#</th><th>Role</th><th class="num">Value</th><th>Address</th><th>Output script</th></tr>${tx.outputs
        .map((o) => `<tr><td class="num">${o.index}</td><td>${o.index === 0 ? "federation's new coin" : "destination"}</td><td class="num">${sats(o.value_sat)}</td><td>${hex(o.address, `${k}-oa-${o.index}`)}</td><td>${hex(o.script_pubkey, `${k}-os-${o.index}`)}</td></tr>`)
        .join("")}</table></div>`,
    )}
    ${section(
      `${k}-raw`,
      "Raw transaction",
      signed ? `${num(tx.actual_size)} bytes` : "unsigned",
      `${facts([
        ["Raw", hex(tx.raw, `${k}-rawhex`)],
        ["wtxid", signed ? hex(tx.wtxid, `${k}-wtxid`) : `<span class="quiet">unsigned</span>`],
        ["Version, locktime", `${tx.version}, ${tx.lock_time}`],
        ["Created at block count", tx.created ?? "–"],
      ])}
      ${tx.node && !tx.node.known && signed ? `<p class="explain">The regtest node's verdict:</p><pre>${esc(JSON.stringify(tx.node, null, 2))}</pre>` : ""}`,
    )}`,
  );
}

async function refreshFtx(txid) {
  let tx;

  try {
    tx = await load(`/api/fedimint_tx/${txid}`);
  } catch (error) {
    render("ftx", `<h1>Fedimint transaction</h1><p class="lede">${hex(txid, `ftx-${txid}`)}</p><p class="wait">${esc(error.message)}</p>`);
    return;
  }

  const k = `ftx-${txid}`;

  const part = (io, index, kind) =>
    `<tr><td class="num">${index}</td><td>${esc(io.kind ?? "?")} ${term(`module ${io.module}`)}</td><td class="wrap">${io.wallet ? (kind === "in" ? claimInput(io.wallet, `${k}-in-${index}`) : `<pre>${esc(JSON.stringify(io.wallet, null, 2))}</pre>`) : `<span class="quiet">${esc(brief(io.display, 60, 0))}</span>`}</td></tr>`;

  render(
    "ftx",
    `<h1>Fedimint transaction</h1>
    <p class="lede">What the wallet submitted to the guardians. A deposit claim is a wallet input funding ecash; a withdrawal is ecash funding a wallet output.</p>
    ${facts([["Transaction", hex(tx.txid, `${k}-id`)], ["Accepted in", `session ${tx.session}`], ["Size", `${num(tx.size)} bytes`]])}
    ${section(`${k}-in`, "Inputs", plural(tx.inputs.length, "input"), `<div class="scroll"><table>${tx.inputs.map((io, i) => part(io, i, "in")).join("")}</table></div>`)}
    ${section(`${k}-out`, "Outputs", plural(tx.outputs.length, "output"), `<div class="scroll"><table>${tx.outputs.map((io, i) => part(io, i, "out")).join("")}</table></div>`)}
    ${section(`${k}-raw`, "Raw transaction", `${num(tx.size)} bytes`, facts([["Encoded", hex(tx.raw, `${k}-rawhex`)], ["Nonce", hex(tx.nonce, `${k}-nonce`)]]))}`,
  );
}

// ================================================================ inspector: signing keys

async function refreshEpochs() {
  const e = await load("/api/epochs");

  const rows = e.epochs
    .slice()
    .reverse()
    .map((epoch) => {
      const role = epoch.role === "active" ? pill("current", "ok") : epoch.role === "next" ? pill("next") : epoch.exhausted ? pill("used up", "bad") : pill("retired", "wait");
      const k = `epoch-${epoch.epoch}`;

      return section(
        k,
        `Key generation ${epoch.epoch} ${role}`,
        `${keyStrip(epoch.capacity, epoch.assigned, { rotation: epoch.rotation_threshold })} ${epoch.assigned} of ${epoch.capacity} used`,
        `${facts([
          ["One-time keys used", `${epoch.assigned} of ${epoch.capacity} ${term("leaves assigned")}`],
          ["Until the federation moves on", epoch.role === "active" ? `${epoch.until_rotation} more ${term(`rotation at ${epoch.rotation_threshold}`)}` : epoch.role === "next" ? "not in use yet" : "already moved on"],
          ["Until used up", epoch.exhausted ? `<span class="bad">used up: deposits to its addresses are signed with large fallback signatures</span> ${term("stateless")}` : `${epoch.until_exhaustion} more`],
          ["Fee to claim a deposit to it", sats(epoch.receive_fee_sat)],
          ["Holds the federation's coin", epoch.holds_federation_utxo ? "yes" : "no"],
          ["Keys published through", epoch.source === "config" ? "the federation's config" : `consensus ${term("ShrincsKey items")}`],
        ])}
        <div class="scroll"><table><tr><th>Guardian</th><th>SHRINCS public key</th></tr>${Object.entries(epoch.key_set)
          .map(([peer, pk]) => `<tr><td>${esc(peer)}</td><td>${hex(pk, `${k}-pk-${peer}`)}</td></tr>`)
          .join("")}</table></div>`,
      );
    });

  render(
    "epochs",
    `${facts([
      ["In use now", `key generation ${e.active_epoch} ${term("active epoch")}`],
      ["Federation's coin is locked to", e.wallet_epoch == null ? "–" : `key generation ${e.wallet_epoch}`],
      ["Fee for a withdrawal now", sats(e.send_fee_sat)],
    ])}${rows.join("")}`,
  );
}

// ================================================================ inspector: configuration

async function refreshConfig() {
  const c = await getConfig();
  const s = c.shrincs;

  render(
    "config",
    `${facts([
      ["Federation", `${esc(c.federation_name ?? "unnamed")} ${hex(c.federation_id, "cfg-id")}`],
      ["Network", esc(c.network)],
      ["Chain state", `block count ${status.consensus_block_count ?? "–"}, feerate ${status.consensus_feerate_sat_per_kvb == null ? "–" : `${status.consensus_feerate_sat_per_kvb / 1000} sat/vB`}, holds ${sats(status.federation_value_sat)}`],
      ["Signers", `${c.threshold} of ${c.guardian_count} guardians ${term("k-of-n")}`],
      ["Lock", s ? `hash-based signatures ${term("SHRINCS, P2MR output OP_2 <root>, one tapscript leaf")}` : `ECDSA multisig ${term("P2WSH sortedmulti")}`],
      s && ["One-time keys per key generation", `${s.signatures_per_epoch} ${term(`tree depth ${s.tree_depth}`)}`],
      s && ["Moves to the next generation after", `${s.rotation_threshold} signatures ${term("rotation threshold")}`],
    ])}
    ${s ? section("cfg-sig", "Signatures and sizes", `${s.stateful_signature_size} B compact, ${num(s.stateless_signature_size)} B fallback`, facts([
      ["Compact signature", `${s.stateful_signature_size} bytes ${term("stateful")}`],
      ["Fallback signature", `${num(s.stateless_signature_size)} bytes ${term("stateless, once a generation is used up")}`],
      ["Withdrawal transaction", `${num(c.send_tx_vbytes)} vB ${term("1 input, 2 outputs, compact")}`],
      ["Deposit transaction", `${num(c.receive_tx_vbytes)} vB ${term("2 inputs, 1 output, compact")}`],
      ["Message", `BIP 342 script path, SIGHASH_DEFAULT ${term(`key_version 0x0${s.sighash_key_version}, context "${s.signing_context}"`)}`],
      ["Opcodes", `${term(`OP_CHECKSHRINCS 0x${s.op_checkshrincs.toString(16)}, OP_CHECKSHRINCSADD 0x${s.op_checkshrincsadd.toString(16)}, provisional`)}`],
      ["Key generations in the config", s.config_key_epochs],
    ])) : ""}
    ${section("cfg-fees", "Fees and limits", `${msats(c.fee_consensus.base)} per operation, ${sats(c.dust_limit_sat)} minimum`, facts([
      ["Module fee", `${msats(c.fee_consensus.base)} + ${c.fee_consensus.parts_per_million} ppm`],
      ["Smallest withdrawal", `${sats(c.dust_limit_sat)} ${term("dust limit")}`],
      ["Minimum feerate", `${c.feerate_base} sat/kvB, doubling per unconfirmed federation transaction`],
      ["Finality", `${c.confirmation_finality_delay} blocks; block count votes trail the tip by ${c.block_count_vote_delay}`],
    ]))}
    ${section("cfg-guardians", "Guardians", plural(c.guardians.length, "guardian"), `<div class="scroll"><table><tr><th>Id</th><th>Name</th><th>API</th></tr>${c.guardians.map((g) => `<tr><td>${esc(g.peer)}</td><td>${esc(g.name)}</td><td class="mono">${esc(g.url)}</td></tr>`).join("")}</table></div>`)}
    ${section("cfg-raw", "Raw module config", "as the client received it", `<pre>${esc(JSON.stringify(c.raw, null, 2))}</pre>`)}`,
  );
}

// ================================================================ inspector: consensus

function sessionItem(entry) {
  const item = entry.item;

  if (item.type === "Transaction") {
    return `transaction <a href="#ftx/${esc(item.txid)}">${esc(brief(item.txid))}</a> <span class="quiet">${plural(item.inputs.length, "input")}, ${plural(item.outputs.length, "output")}</span>`;
  }

  if (item.type === "Module" && item.item) {
    const w = item.item;

    switch (w.type) {
      case "BlockCount":
        return `block count vote ${num(w.count)} ${term("BlockCount")}`;
      case "Feerate":
        return `feerate vote ${w.sat_per_kvb ?? "none"} sat/kvB ${term("Feerate")}`;
      case "ShrincsSignatures":
        return `signatures for <a href="#tx/${esc(w.txid)}">${esc(brief(w.txid))}</a>: ${w.signatures
          .map((s) => `${s.kind === "stateful" ? `key ${s.leaf_index + 1}` : "fallback"}, ${num(s.size)} B`)
          .join(" + ")} ${term("ShrincsSignatures")}`;
      case "ShrincsKey":
        return `public key for key generation ${w.epoch} ${hex(w.public_key, `sk-${w.epoch}-${entry.peer}`)} ${term("ShrincsKey")}`;
      default:
        return esc(JSON.stringify(w));
    }
  }

  if (item.type === "Module") return `<span class="quiet">${esc(item.module ?? "module")}: ${esc(brief(item.display, 80, 0))}</span>`;

  return esc(JSON.stringify(item));
}

function sessionSummary(items) {
  const count = (test) => items.filter(test).length;
  const wallet = (type) => (entry) => entry.item.item?.type === type;

  return [
    [count((e) => e.item.type === "Transaction"), "transaction"],
    [count(wallet("ShrincsSignatures")), "signature item"],
    [count(wallet("ShrincsKey")), "key"],
    [count(wallet("BlockCount")) + count(wallet("Feerate")), "vote"],
  ]
    .filter(([n]) => n)
    .map(([n, word]) => plural(n, word))
    .join(", ");
}

async function refreshSessions() {
  const { sessions } = await load("/api/sessions?limit=40");
  const all = $("sessions-all").checked;

  const html = sessions
    .map((session) => {
      const items = session.items.filter((entry) => all || entry.item.type === "Transaction" || entry.item.item);

      if (!items.length && session.complete) return "";

      return section(
        `session-${session.session}`,
        `Session ${session.session}${session.complete ? "" : ` ${pill("in progress", "wait")}`}`,
        items.length ? sessionSummary(items) || plural(items.length, "item") : "nothing accepted yet",
        `<div class="scroll"><table><tr><th class="num">#</th><th>Guardian</th><th>Item</th></tr>${items.map((entry) => `<tr><td class="num">${entry.index}</td><td>${esc(entry.peer)}</td><td>${sessionItem(entry)}</td></tr>`).join("")}</table></div>`,
      );
    })
    .join("");

  render("sessions", html || `<div class="rows"><div class="empty">Nothing yet.</div></div>`);
}

$("sessions-all").addEventListener("change", () => refresh());

// ================================================================ inspector: api traffic

const traffic = { entries: [], next: undefined };

async function refreshLog() {
  if (!$("log-pause").checked) {
    const result = await api(`/api/log?limit=4000${traffic.next === undefined ? "" : `&after=${traffic.next - 1}`}`);

    traffic.entries.push(...result.entries);
    traffic.next = result.next;

    if (traffic.entries.length > 8000) traffic.entries.splice(0, traffic.entries.length - 8000);
  }

  const filter = $("log-filter").value.trim().toLowerCase();
  const polling = $("log-polling").checked;

  // One call fans out to every guardian: group the per-guardian requests
  // that share method and parameters and were sent together.
  const groups = [];
  const current = new Map();
  let hidden = 0;

  for (const entry of traffic.entries) {
    if (!polling && entry.source === "page") {
      hidden++;
      continue;
    }

    if (filter && !entry.method.toLowerCase().includes(filter)) continue;

    const key = `${entry.source}|${entry.module}|${entry.method}|${JSON.stringify(entry.params)}`;
    let group = current.get(key);

    if (!group || entry.time_ms - group.time_ms > 1500 || group.peers.has(entry.peer)) {
      group = { id: entry.seq, time_ms: entry.time_ms, source: entry.source, module: entry.module, method: entry.method, params: entry.params, peers: new Map() };
      current.set(key, group);
      groups.push(group);
    }

    group.peers.set(entry.peer, entry);
  }

  const who = { page: "page", action: "you", client: "wallet" };

  // The wallet scans for deposits every second. Unless asked otherwise,
  // show each of its repeated background calls once, the newest.
  let shown = groups.slice().reverse();

  if (!$("log-repeats").checked) {
    const seen = new Map();

    shown = shown.filter((group) => {
      if (group.source !== "client") return true;

      const key = `${group.module}|${group.method}|${JSON.stringify(group.params)}`;
      const first = seen.get(key);

      if (first) {
        first.repeats = (first.repeats ?? 1) + 1;
        return false;
      }

      group.repeats = 1;
      seen.set(key, group);
      return true;
    });
  }

  const html = shown
    .slice(0, 150)
    .map((group) => {
      const peers = [...group.peers.values()].sort((a, b) => a.peer - b.peer);
      const key = `call-${group.id}`;
      const failed = peers.filter((entry) => entry.error).length;
      const slowest = Math.max(...peers.map((entry) => entry.duration_ms));

      const detail = open.has(key)
        ? `<div class="detail">
            ${facts([["Sent to", group.module == null ? "the federation's core API" : `module ${group.module}`], ["Triggered by", group.source === "page" ? "this page reading state" : group.source === "action" ? "your action" : "the wallet's background work"]])}
            <div class="quiet">Parameters</div><pre>${esc(JSON.stringify(group.params, null, 2))}</pre>
            ${peers
              .map(
                (entry) => `<div class="quiet">Guardian ${entry.peer}, ${entry.duration_ms} ms${entry.error ? "" : `, ${num(entry.response_chars)} characters${entry.truncated ? ", cut off" : ""}`}</div>
                <pre class="${entry.error ? "bad" : ""}">${esc(entry.error ?? (typeof entry.response === "string" ? entry.response : JSON.stringify(entry.response, null, 2)))}</pre>`,
              )
              .join("")}
          </div>`
        : "";

      return `<div class="call">
        <div class="row" data-toggle="${key}">
          <span class="when">${new Date(group.time_ms).toLocaleTimeString("en-GB")}</span>
          <span class="method grow">${esc(group.method)}</span>
          <span class="quiet">${who[group.source] ?? ""}${group.repeats > 1 ? `, repeated ${num(group.repeats)}×` : ""}</span>
          <span class="quiet num">${plural(peers.length, "guardian")}, ${slowest} ms</span>
          ${failed ? pill(`${failed} failed`, "bad") : pill("ok", "ok")}
        </div>${detail}
      </div>`;
    })
    .join("");

  $("log-count").textContent = `${plural(shown.length, "call")}${shown.length > 150 ? ", newest 150 shown" : ""}${hidden ? `; ${plural(hidden, "polling request")} by this page hidden` : ""}`;

  render("log", `<div class="rows">${html || `<div class="empty">No calls match. The wallet is idle; polling by this page is hidden.</div>`}</div>`);
}

$("log-filter").addEventListener("input", () => refresh());
$("log-polling").addEventListener("change", () => refresh());
$("log-repeats").addEventListener("change", () => refresh());

// ================================================================ regtest drawer

async function refreshDev() {
  if (!status.dev || !$("dev").open) return;

  const info = await api("/api/dev/info");
  const state = (d) => (d && d.active ? "active" : "NOT ACTIVE");

  render(
    "dev-info",
    `Block ${num(info.blocks)}, ${plural(info.mempool_size, "transaction")} in the mempool, ${num(Math.floor(info.wallet_balance_btc))} BTC in the node wallet. P2MR ${state(info.p2mr)}, HashCover ${state(info.hashcover)}.`,
  );
}

$("dev").addEventListener("toggle", () => refresh());

$("dev-mine").addEventListener("submit", async (event) => {
  event.preventDefault();

  try {
    const result = await api("/api/dev/mine", { blocks: Number($("dev-blocks").value) });
    render("dev-result", `<span class="ok">Mined ${result.mined}, now at block ${num(result.blocks)}.</span>`);
  } catch (error) {
    render("dev-result", `<span class="bad">${esc(error.message)}</span>`);
  }

  refresh();
});

$("dev-send").addEventListener("submit", async (event) => {
  event.preventDefault();

  try {
    const result = await api("/api/dev/send", { address: $("dev-address").value.trim(), amount_btc: Number($("dev-amount").value) });
    render("dev-result", `<span class="ok">Sent. Mine blocks to confirm it.</span> <span class="mono">${esc(brief(result.txid))}</span>`);
  } catch (error) {
    render("dev-result", `<span class="bad">${esc(error.message)}</span>`);
  }

  refresh();
});

// ================================================================ join

$("join-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  render("join-result", `<p class="quiet">Joining…</p>`);

  try {
    await api("/api/join", { invite_code: $("join-invite").value });
    render("join-result", "");
    location.hash = "#wallet";
    await refresh();
  } catch (error) {
    render("join-result", `<p class="bad">${esc(error.message)}</p>`);
  }
});

// ================================================================ routing

const pages = {
  wallet: { view: "wallet", run: refreshWallet },
  deposit: { view: "deposit", run: refreshDeposit },
  withdraw: { view: "withdraw", run: async () => {} },
  dep: { view: "flow", run: refreshDepositFlow },
  op: { view: "flow", run: refreshWithdrawalFlow },
  txs: { view: "txs", run: refreshTxs, inspector: "txs" },
  tx: { view: "tx", run: refreshTx, inspector: "txs" },
  ftx: { view: "ftx", run: refreshFtx, inspector: "sessions" },
  epochs: { view: "epochs", run: refreshEpochs, inspector: "epochs" },
  config: { view: "config", run: refreshConfig, inspector: "config" },
  sessions: { view: "sessions", run: refreshSessions, inspector: "sessions" },
  log: { view: "log", run: refreshLog, inspector: "log" },
};

const views = ["join", ...new Set(Object.values(pages).map((page) => page.view))];

function route() {
  const hash = location.hash.replace(/^#/, "");
  const cut = hash.indexOf("/");
  const name = cut < 0 ? hash : hash.slice(0, cut);

  return { page: pages[name] ?? pages.wallet, argument: cut < 0 ? undefined : hash.slice(cut + 1) };
}

let refreshing = false;
let again = false;

async function refresh() {
  if (refreshing) {
    again = true;
    return;
  }

  refreshing = true;
  cycle = new Map();

  try {
    status = await api("/api/status");

    $("dev").hidden = !status.dev;

    const { page, argument } = route();
    const view = status.joined ? page.view : "join";

    for (const name of views) $(`view-${name}`).hidden = name !== view;

    $("nav").hidden = !status.joined;
    $("subnav").hidden = !status.joined || !page.inspector;

    for (const link of document.querySelectorAll("#nav a")) link.classList.toggle("active", (link.dataset.nav === "inspector") === Boolean(page.inspector));
    for (const link of document.querySelectorAll("#subnav a")) link.classList.toggle("active", link.dataset.sub === page.inspector);

    const results = await Promise.allSettled([status.joined ? page.run(argument) : null, refreshDev()]);

    const failure = results.find((result) => result.status === "rejected");

    render("banner", failure ? `<p class="bad narrow">${esc(failure.reason.message)}</p>` : "");
  } catch (error) {
    render("banner", `<p class="bad narrow">Cannot reach the wallet server: ${esc(error.message)}</p>`);
  } finally {
    refreshing = false;

    if (again) {
      again = false;
      refresh();
    }
  }
}

window.addEventListener("hashchange", () => {
  window.scrollTo(0, 0);
  refresh();
});

refresh();
setInterval(refresh, 3000);

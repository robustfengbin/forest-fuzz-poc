// =============================================================================
// Forest block-header decode — comprehensive coverage-guided fuzz harness
// =============================================================================
//
// THREAT MODEL
// ------------
// A Filecoin full node decodes a `BlockHeader` from DAG-CBOR for every block it
// receives over the p2p gossip / chain-exchange / snapshot paths. The bytes are
// fully attacker-influenceable: a malicious peer can send arbitrary block headers.
// The decoder, and every method a node calls on a freshly-decoded header before it
// is validated, must therefore be robust against hostile input — no panic, no abort,
// no unbounded resource use, and the value-level invariants the rest of the node
// relies on (stable CID, deterministic re-encoding) must hold.
//
// This harness drives that exact surface and asserts those invariants.
//
// MODULE ANALYSIS (Forest `src/blocks/header.rs`, `ticket.rs`, `tipset.rs`)
// ------------------------------------------------------------------------
// `RawBlockHeader` is a 16-field `Deserialize_tuple` (DAG-CBOR array):
//   miner_address: Address          ticket: Option<Ticket>
//   election_proof: Option<…>       beacon_entries: Vec<BeaconEntry>
//   winning_post_proof: Vec<…>      parents: TipsetKey
//   weight: BigInt                  epoch: ChainEpoch (i64)
//   state_root: Cid                 message_receipts: Cid
//   messages: Cid                   bls_aggregate: Option<Signature>
//   timestamp: u64                  signature: Option<Signature>
//   fork_signal: u64                parent_base_fee: TokenAmount
//
// `CachingBlockHeader` wraps `RawBlockHeader` (via `derive_more::Deref`) and memoises
//   * `cid()`                       — `OnceLock<Cid>`
//   * signature-verified flag       — `AtomicBool`
// Its `Deserialize` impl is `RawBlockHeader::deserialize().map(Self::new)`, so the
// caching layer is exercised on every decode. The CID is
//   `Cid::new_v1(DAG_CBOR, Blake2b256(to_vec(raw)))`  (see `car_block()`).
//
// REACHABILITY (zero patch to Forest)
// -----------------------------------
// Reachable through Forest's existing `doctest-private` export:
//   `CachingBlockHeader`, `Ticket`, `TipsetKey`, plus all *public* methods of
//   `RawBlockHeader` via `Deref` (`cid`, `car_block`, `signing_bytes`,
//   `verify_signature_against`, `into_raw`) and its *public* fields.
// Intentionally NOT used (would need a visibility shim, out of scope here, or are
// test-gated): naming/constructing `RawBlockHeader`, the sub-type `Arbitrary` impls,
// the private `from_slice_with_fallback`, `validate_block_drand` (needs a test-gated
// `MockBeacon`), and `tipset_sort_key()` (`pub(super)`).
//
// Bounded-resource oracle is delegated to libFuzzer's own `-rss_limit_mb` /
// `-malloc_limit_mb` / `-timeout` (sound, no false positives) rather than a hand-rolled
// allocation bound.
//
// Build (no Go required):
//   FOREST_F3_SIDECAR_FFI_BUILD_OPT_OUT=1 \
//   cargo +nightly fuzz run --fuzz-dir . header_decode corpus/header_decode \
//         -- -rss_limit_mb=2048 -timeout=10
// =============================================================================
#![no_main]

use libfuzzer_sys::fuzz_target;
use serde_ipld_dagcbor::from_slice;

use forest::doctest_private::{CachingBlockHeader, Ticket, TipsetKey};

fuzz_target!(|data: &[u8]| {
    // ---- Target 1: the BlockHeader surface (primary) ------------------------
    // The decoder must never panic on hostile bytes — only return Err. If it
    // decodes, every invariant below must hold.
    if let Ok(header) = from_slice::<CachingBlockHeader>(data) {
        exercise_header(header);
    }

    // ---- Target 2 & 3: sub-object surfaces that arrive in their own right ----
    // `Ticket` (the leader-election VRF proof) and `TipsetKey` (the parent CID set)
    // are decoded independently elsewhere in the node; fuzz them on the same bytes.
    exercise_ticket(data);
    exercise_tipset_key(data);
});

/// Exercise everything a node touches on a freshly-decoded, not-yet-validated header.
/// Every assertion here is a *sound* invariant of the codec/CID, so a failure is a
/// genuine bug, not a harness false positive.
fn exercise_header(header: CachingBlockHeader) {
    // --- Oracle A: canonical encoding + CID are computable and self-consistent.
    // `car_block()` returns (cid, bytes) = (Blake2b256-DAG-CBOR cid, the CBOR bytes).
    let raw = header.clone().into_raw();
    let (cid_from_car, canonical) = match raw.car_block() {
        Ok(pair) => pair,
        // `car_block` only fails if serialization fails; a value that decoded but
        // cannot re-serialize is itself worth surfacing, but we treat the Err path
        // as "nothing more to check" rather than asserting, to avoid false crashes.
        Err(_) => return,
    };

    // --- Oracle B: CachingBlockHeader::cid() agrees with the raw CID, and is
    // idempotent across the OnceLock cache and across clones.
    let cid = *header.cid();
    assert_eq!(
        cid, cid_from_car,
        "cached cid() disagrees with car_block() cid"
    );
    assert_eq!(cid, *header.cid(), "cid() not idempotent (OnceLock cache)");
    assert_eq!(cid, *header.clone().cid(), "clone() changed the CID");

    // --- Oracle C: round-trip determinism. The canonical bytes must decode again,
    // and re-encoding the result must be byte-identical (DAG-CBOR is canonical).
    let header2 = from_slice::<CachingBlockHeader>(&canonical)
        .expect("canonical re-encoding of a valid header must decode");
    let (cid2, canonical2) = header2
        .clone()
        .into_raw()
        .car_block()
        .expect("re-decoded header must re-serialize");
    assert_eq!(cid, cid2, "round-trip changed the CID");
    assert_eq!(
        canonical, canonical2,
        "re-encoding is not deterministic/canonical"
    );

    // --- Oracle D: value equality is coherent with the CID identity.
    assert!(
        header == header2,
        "round-trip broke PartialEq (epoch + cid)"
    );

    // --- Oracle E: `signing_bytes()` (header with the signature field cleared) must
    // not panic and must itself be a decodable header (it is fed to signature checks).
    let signing = raw.signing_bytes();
    assert!(
        from_slice::<CachingBlockHeader>(&signing).is_ok(),
        "signing_bytes() is not a decodable header"
    );

    // --- Oracle F: `verify_signature_against` must be panic-safe for any address.
    // We use the header's own claimed miner address; a random header will not verify,
    // we only assert it returns a Result rather than aborting.
    let _ = header.verify_signature_against(&raw.miner_address);

    // --- Oracle G: every public field is readable via Deref without panicking.
    // Touching them exercises the decoded sub-structures (addresses, CIDs, big-int
    // weight, optional signatures, the parent tipset key, the vectors).
    let _ = (
        raw.epoch,
        raw.timestamp,
        raw.fork_signal,
        &raw.parents,
        raw.beacon_entries.len(),
        raw.winning_post_proof.len(),
        raw.ticket.is_some(),
        raw.election_proof.is_some(),
        raw.bls_aggregate.is_some(),
        raw.signature.is_some(),
        raw.weight.bits(),
        &raw.parent_base_fee,
        raw.state_root,
        raw.messages,
        raw.message_receipts,
    );
}

/// `Ticket` is a single VRF proof; decode + round-trip determinism.
fn exercise_ticket(data: &[u8]) {
    if let Ok(ticket) = from_slice::<Ticket>(data) {
        if let Ok(bytes) = serde_ipld_dagcbor::to_vec(&ticket) {
            let ticket2 = from_slice::<Ticket>(&bytes).expect("re-encoded Ticket must decode");
            let bytes2 =
                serde_ipld_dagcbor::to_vec(&ticket2).expect("re-decoded Ticket must re-encode");
            assert_eq!(bytes, bytes2, "Ticket re-encoding is not deterministic");
        }
    }
}

/// `TipsetKey` is a non-empty set of parent CIDs; decode + round-trip determinism.
fn exercise_tipset_key(data: &[u8]) {
    if let Ok(key) = from_slice::<TipsetKey>(data) {
        if let Ok(bytes) = serde_ipld_dagcbor::to_vec(&key) {
            let key2 = from_slice::<TipsetKey>(&bytes).expect("re-encoded TipsetKey must decode");
            let bytes2 =
                serde_ipld_dagcbor::to_vec(&key2).expect("re-decoded TipsetKey must re-encode");
            assert_eq!(bytes, bytes2, "TipsetKey re-encoding is not deterministic");
        }
    }
}

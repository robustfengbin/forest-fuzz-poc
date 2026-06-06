# Forest Fuzzing — Feasibility PoC

A minimal, reproducible proof that a **coverage-guided libFuzzer harness can be built
and driven against the [Forest](https://github.com/ChainSafe/forest) Filecoin node's
real decode logic**.

> **Scope:** this repository is a *feasibility PoC*, not a production fuzzing suite.
> It contains a **single** harness against one untrusted-input surface (block-header
> CBOR decoding), built with **zero patch** to Forest. A full fuzzing suite —
> additional targets, structured-input generation, seed-corpus engineering, CI/nightly
> integration, crash triage and security reporting — is intentionally **out of scope**
> here.

## What it demonstrates

1. A `cargo-fuzz` / libFuzzer harness **builds, links and runs** against Forest's real
   `BlockHeader` DAG-CBOR decoder — the parser that runs on every block header arriving
   over the p2p / sync path — plus its `Ticket` and `TipsetKey` sub-objects.
2. It is **analysis-driven**, not a one-line `from_slice`: the harness asserts a set of
   sound codec/CID invariants on every decoded header (see *Oracles* below), so it
   exercises real node logic — decode, canonical re-encode, CID computation and caching,
   signature-bytes derivation — rather than only catching raw decoder panics.
3. The build path is **pure Rust, no Go toolchain** (`FOREST_F3_SIDECAR_FFI_BUILD_OPT_OUT=1`).
4. **Zero upstream patch**: it reaches the decoder and the header's public methods
   through Forest's existing `doctest-private` export (`CachingBlockHeader`, `Ticket`,
   `TipsetKey`) plus the public `serde_ipld_dagcbor` crate — no source change to Forest
   is required to run this PoC.

## Oracles

Each oracle is a *sound* invariant of the DAG-CBOR codec / CID, so a failure is a real
bug rather than a harness false positive. On every successfully decoded header:

| | oracle | what it checks |
|---|---|---|
| A | canonical encode | `car_block()` produces `(cid, bytes)` without panicking |
| B | CID consistency | `cid()` == `car_block()` cid; idempotent across the `OnceLock` cache and across `clone()` |
| C | round-trip determinism | re-decoding the canonical bytes re-encodes byte-identically |
| D | equality coherence | a round-tripped header is `PartialEq`-equal (epoch + CID) |
| E | signing bytes | `signing_bytes()` (signature stripped) is itself a decodable header |
| F | method panic-safety | `verify_signature_against(miner_address)` returns a `Result`, never aborts |
| G | field panic-safety | every public field is readable via `Deref` (addresses, CIDs, big-int weight, vectors) |
|   | resource bound | delegated to libFuzzer `-rss_limit_mb` / `-timeout` (sound, no false positives) |

`Ticket` and `TipsetKey` get their own decode + round-trip-determinism oracles.

## Result (real run)

Forest commit `94cc463b1d356e736c5c8d8f302c5f94bc76fc05`, 60-second time-boxed run:

![libFuzzer run result](docs/run-result.png)

| metric | value |
|---|---|
| total executions | **7,689,772** in 61 s |
| throughput | **126,061 exec/sec** |
| crashes / panics / timeouts | **0** |
| slowest unit | 0 s |
| peak RSS | 489 MB |

**0 crashes in 7.7M executions**, with all seven codec/CID invariant oracles asserted,
indicates the block-header decode surface (and the methods a node calls on a freshly
decoded header) is robust under this harness — and that the oracles are sound. See
[`EVIDENCE.md`](./EVIDENCE.md) for the full run log and the triage convention.

> Honesty note: a clean no-crash run is valid *feasibility* evidence — it proves the
> harness builds, links, runs, and exercises real decode logic with coverage feedback.
> It does **not** claim a vulnerability was found (none was, here).

## Reproduce

```bash
# 1. Clone Forest as a sibling directory at the pinned commit
git clone https://github.com/ChainSafe/forest ../forest
( cd ../forest && git checkout 94cc463b1d356e736c5c8d8f302c5f94bc76fc05 )

# 2. Toolchain
rustup toolchain install nightly
cargo install cargo-fuzz

# 3. Run (no Go required)
export FOREST_F3_SIDECAR_FFI_BUILD_OPT_OUT=1
cargo +nightly fuzz run --fuzz-dir . header_decode corpus/header_decode \
      -- -max_total_time=60 -rss_limit_mb=2048 -timeout=10 -print_final_stats=1
```

## Layout

```
fuzz_targets/header_decode.rs      the comprehensive harness (analysis + 7 oracles)
corpus/header_decode/
    seed_real_header.bin           a real, validly-signed block header (from Forest's
                                   own test vector) — lets libFuzzer mutate a complete
                                   16-field header and reach deep decode paths
    seed_empty_array.bin           minimal CBOR seeds
    seed_tuple.bin
Cargo.toml                         cargo-fuzz crate; path-deps ../forest
```

> The `seed_real_header.bin` seed is how this PoC gets *structured* depth without
> hand-rolling an `Arbitrary` tree for all 16 fields and their sub-types (those
> constructors are not reachable without a visibility shim, which is out of scope for
> this PoC).

## License

The harness code here is provided under the MIT license. Forest itself
(cloned separately) is licensed by ChainSafe under Apache-2.0 / MIT.

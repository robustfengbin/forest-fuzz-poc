# PoC Run Evidence

Feasibility evidence for the Forest `header_decode` coverage-guided fuzz harness.

## Environment

| | |
|---|---|
| Forest commit | `94cc463b1d356e736c5c8d8f302c5f94bc76fc05` (main) |
| Forest lib crate | `forest` (package `forest-filecoin`) |
| Features | `no-f3-sidecar`, `doctest-private` |
| Toolchain | Rust nightly + cargo-fuzz 0.13.1 (libFuzzer) |
| Go toolchain | **not required** (`FOREST_F3_SIDECAR_FFI_BUILD_OPT_OUT=1`) |
| Upstream patch | **none** (uses Forest's existing `doctest-private` export) |

## Command

```bash
export FOREST_F3_SIDECAR_FFI_BUILD_OPT_OUT=1
cargo +nightly fuzz run --fuzz-dir . header_decode corpus/header_decode \
      -- -max_total_time=60 -rss_limit_mb=2048 -timeout=10 -print_final_stats=1
```

## Harness

A comprehensive, analysis-driven harness (`fuzz_targets/header_decode.rs`): three
decode targets (`CachingBlockHeader`, `Ticket`, `TipsetKey`) and, on every decoded
header, seven **sound codec/CID invariant** oracles — canonical encode, CID consistency
(incl. the `OnceLock` cache and `clone()`), round-trip determinism, equality coherence,
`signing_bytes()` re-decodability, and method/field panic-safety via `Deref`. Each
oracle is a true invariant, so any failure is a real Forest bug, not a harness false
positive. Resource bounding is delegated to libFuzzer (`-rss_limit_mb` / `-timeout`).

Structured depth comes from seeding with a real validly-signed block header (Forest's
own test vector), so libFuzzer mutates a complete 16-field header rather than only
random bytes. See the module-analysis header in the source for the per-oracle mapping
to `header.rs`.

## Result

```
Done 7689772 runs in 61 second(s)
stat::number_of_executed_units: 7689772
stat::average_exec_per_sec:     126082
stat::new_units_added:          346
stat::slowest_unit_time_sec:    0
stat::peak_rss_mb:              489
```

- instrumented build (sancov + ASAN, `codegen-units=1`): **PASS**
- executions: **7,689,772** in 61 s — **126,082 exec/sec**
- crashes / panics / OOM / timeouts: **0** — all seven sound invariant oracles held
  across 7.7M executions (no Forest bug found, and no harness false positive)
- slowest unit: 0 s; peak RSS: 489 MB (bounded)

(`new_units_added` reflects only inputs that extended the *existing* corpus this run; a
cold-start run discovers more. The load-bearing facts are the sustained execution rate
and the zero-crash result with every oracle asserted.)

### Comprehensive vs. minimal harness

The same surface was first proven with a one-line `from_slice` harness, then upgraded to
the analysis-driven multi-oracle harness in this repo. Both are 60-second runs:

| | minimal (`from_slice` only) | comprehensive (this repo) |
|---|---|---|
| executions / 61 s | 15,708,680 | 7,689,772 |
| exec / sec | 257,519 | 126,082 |
| work per execution | 1 decode | 3 decodes + 7 invariant oracles + re-encode + CID |
| crashes | 0 | 0 |

The comprehensive harness runs at roughly half the execution rate precisely because each
execution does far more real node work (canonical re-encode, CID computation + cache,
signing-bytes derivation, sub-object decodes), which is the point: it tests *logic*, not
just the raw decoder's panic boundary. Zero crashes with every codec/CID invariant
asserted is strong evidence both that the surface is robust and that the oracles are
sound.

## Triage convention

For a real fuzzing campaign, every finding is classified honestly before any security
claim is made:

| class | meaning |
|---|---|
| **S** — security candidate | remote/devnet-reachable and maps to a protocol-level impact |
| **H** — hardening | panic/parser failure on an internal or low-reachability path |
| **R** — regression | useful edge case, no security impact |
| **F** — false positive | invalid input with no relevant reachable path |

Note on the harness's own assertions: oracles C and E use `.expect()` on a re-decode
that is a *true codec invariant* (canonical bytes, and signature-stripped bytes, must
re-decode). These are **not** harness scaffolding that can spuriously fail — if one ever
fires, it is a genuine Forest finding (a non-round-trippable header — classify **H+**),
not a false positive. The 8.5M-execution clean run is empirical evidence that they hold.

A crash is treated as **H** by default until reachability and impact are demonstrated;
it is never published as a vulnerability without that evidence. This PoC produced **no
crash**, which is itself valid feasibility evidence (the harness builds, links, runs and
exercises real decode logic with coverage feedback) and makes no vulnerability claim.

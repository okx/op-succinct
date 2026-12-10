# Range and aggregation program ELF artifacts — upstream v4.10.0 merge (XLOP-1345)

This record documents how the two embedded SP1 ELFs — `elf/range-elf-embedded` and
`elf/aggregation-elf` — were produced for the merge of upstream op-succinct v4.10.0
(`d0545f8fb531b599bebea545e8378c5c39134169`) into the XLayer tree, the exact bytes committed, and
the verification-key consequences of those bytes. All paths are relative to the repository root.
The previous record (okx/optimism `a492b62b` alignment, XLOP-1247) is in git history.

## 1. Current artifacts

| File | Size (bytes) | SHA256 |
|---|---|---|
| `elf/range-elf-embedded` | 7,561,736 | `3d6e8ad729ff221426aed1120a6bee67eb217dcecb69b205163faf93a959c2aa` |
| `elf/aggregation-elf` | 730,392 | `5032ccce37aff52c460b7b219169f0bc6220f0d7fc52aec44908e03cdc1956d8` |

Both files are ELF64 little-endian RISC-V objects (SP1 guest programs).

`elf/eigenda-range-elf-embedded` and `elf/altda-range-elf-embedded` are upstream v4.10.0 files for
DA layers XLayer excludes from the workspace; they are not built, embedded or changed here.

## 2. Why both ELFs had to be rebuilt

Neither the previous XLayer ELFs (built against okx/optimism `a492b62b`, SP1 6.1.0) nor upstream's
v4.10.0 ELFs (built against `kona-client/v1.8.0`, revm 42) match the guest source now in the tree:

| Input | Value |
|---|---|
| okx/optimism (Kona, op-alloy, alloy-op-evm, op-revm) | `fe438fe8b4a7d893edcfcb1ceb0a09b6b525c282` — X Layer `main` `68c911fb` merged with upstream ethereum-optimism `f3c48c1d` (okx/optimism MR !79 head). Carries the X Layer gasless execution (`OpBlockExecutor` gasless hook, op-revm fee bypass, kona `StatelessL2Builder` wiring) and TxBlacklist/force-tx deposit interception (`OpEvm::transact_raw`). Pure upstream `f3c48c1d` has neither, so a guest built from it diverges from X Layer consensus. |
| Alloy | every alloy 2.x crate at 2.5.0 (aligned to the okx/optimism `f3c48c1d`/`fe438fe8` `Cargo.lock`; `fe438fe8` keeps the same versions) |
| Execution crates | `revm` 43.0.3, `revm-precompile` 43.0.3, `alloy-evm` 0.39.0, `op-revm` 20.0.0, `alloy-op-evm` 0.32.0 |
| SP1 guest crates | `sp1-zkvm` / `sp1-lib` 6.10.0 (crates.io); all other sp1-*/slop-* from okx/sp1 `514492efc03da1bd5559f92379742a17ed19d136` |
| sp1-patches | sha2 0.10.9/0.11.0, substrate-bn r1, k256, p256, tiny-keccak — the `*-sp1-6.10.0` tags in `Cargo.toml` |
| `Cargo.lock` SHA256 used for the build | `08009d3c1d62b47dfd59d5d32af3bf6821dd76de69a6ab00c14a6f75cb2f8279` |

## 3. Provenance — how the committed bytes were built

The stage environment had no Docker daemon, so `cargo prove build --docker` could not run. The
ELFs were built with the official SP1 v6.10.0 toolchain in **local mode**:

| Item | Value |
|---|---|
| cargo-prove | `cargo-prove sp1 (d83ed91 2026-10-23T15:23:03.526885682Z)`, installed by `sp1up -v v6.10.0` |
| Guest toolchain | `succinct-1.96.0-64bit-v3` (`rustc 1.96.0-dev`); archive `rust-toolchain-x86_64-unknown-linux-gnu.tar.gz`, SHA256 `23905647c8ba007bed72e9207ceada06d08023f4dca73c87a122acbe7468ce07` |
| Path layout | unprivileged user+mount namespace with the workspace at `/root/program` and `CARGO_HOME=/root/.cargo`, i.e. the same paths as the SP1 Docker image |
| Range command | `cd programs/range/ethereum && cargo-prove prove build --elf-name range-elf-embedded --output-directory <out> --ignore-rust-version` |
| Aggregation command | `cd programs/aggregation && cargo-prove prove build --elf-name aggregation-elf --output-directory <out> --ignore-rust-version` |

`--ignore-rust-version` is required: the okx/optimism crates (upstream `f3c48c1d` lineage) declare
`rust-version = "1.99"` but the SP1 v6.10.0 guest toolchain is rustc 1.96. Without the flag the build
fails with `rustc 1.96.0-dev is not supported by the following packages`. The crates compile on 1.96
with the flag (no 1.99-only language feature is hit), and the host workspace compiles on 1.97 with
the flag too. The `justfile` `build-range-elfs` / `build-agg-elf` recipes now pass the flag.

### Reproducibility boundary

As a control, the same local-mode procedure was run on an unmodified checkout of upstream v4.10.0:

| Upstream v4.10.0 file | Committed (Docker) SHA256 | Local-mode rebuild SHA256 |
|---|---|---|
| `elf/aggregation-elf` | `4dd628b1…a9b0b` | `78986d9d…11900` |
| `elf/range-elf-embedded` | `e721a204…3bf68` | `8643f29d…c85ba` |

Local-mode rebuilds are deterministic (two runs with different workspace paths gave identical
bytes) but are **not** byte-identical to Docker-image builds: the differences are in crate hashes /
symbol mangling, not only path strings. The committed ELFs are therefore a faithful build of this
source with the official toolchain, but they are not the bytes the Docker builder would produce.

**Required follow-up before any deployment:** regenerate both ELFs with the Docker builder
(`ghcr.io/succinctlabs/sp1:v6.10.0`, `--docker --tag v6.10.0 --ignore-rust-version`), commit those
bytes, and re-measure the keys in section 4. The current CI `build-elfs` job (defined outside this
repository, in `devops-public/ci-projects` `github/op-succinct/`) pins `SP1_VERSION: "6.1.0"` and does
not pass `--ignore-rust-version`, so it cannot produce v6.10.0 ELFs for this tree until that CI
definition is updated.

## 4. Verification keys

Embedding is by `include_bytes!` in `utils/elfs/src/lib.rs`; no key file is committed.
Measured with `cargo build --release -p op-succinct-scripts --bin config --locked && ./target/release/config`
(host toolchain `nightly-2026-10-31`, okx/sp1 `514492ef`):

| ELF set | Range vkey commitment (`hash_bytes`) | Aggregation vkey (`bytes32`) |
|---|---|---|
| Previous XLayer files (XLOP-1247) | `0x45bd1547534cb6093b6606765fd91a7f15def34f7b21932e0e3aeef348cb0455` | `0x00756250376ecfc39574a2bd675181d8984b3f74db78aaee1494e9ecb4ab1fe9` |
| Pure upstream `f3c48c1d` build (superseded, `92960f22`) | `0x73c2732c53f27a746257ba300dabb9ab42fe8cc2403e0c460f85a1f03fc9733a` | `0x003bf9678889c718e8d76223bd8ceac839791b53eb0f0cb8ad6734cec4c0322c` |
| Current committed files (§1, okx/optimism `fe438fe8`) | `0x1b46760409e95a941b6666ed27ac288018cac7d2724bba9a40d304193f61d736` | `0x00e9e9a0722a798c02a652057d100bb1a1f5f934ef49bc73455648e93d5391a2` |

Both keys rotate. `contracts/testnet/opsuccinctfdgconfig.json` (a repository-tracked testnet
deployment input read by `DeployOPSuccinctLiteTestnet.s.sol`) has its `rangeVkeyCommitment` and
`aggregationVkey` updated to the values above; `rollupConfigHash` and every other field are
unchanged (`rollupConfigHash` is derived from the chain's `RollupConfig`, not from ELF bytes).
Editing that file deploys nothing; on-chain immutables and environment values are owned by the
deployment process and are not changed here. If the Docker rebuild in §3 yields different bytes,
both values must be re-measured and this file updated again.

## 5. Verification boundary

Performed: hashes/sizes above; vkey measurement; `fault-proof/tests/vkeys.rs`
(`test_environment_keys_match_embedded_programs_across_runtimes`) on the committed files.

Not performed: Docker-builder rebuild, proof generation (network or cluster), range/aggregation
proof verification, output-root comparison against an XLayer chain, deployment, any RPC or chain
call.

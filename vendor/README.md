# SP1 Keccak for libcrux SHA-3

The two crates here come from the Keccak patch in [Optimism !72](https://gitlab.okg.com/github/optimism/-/merge_requests/72), commit `9078122deb0fbe0710fa51d04a15670cb3052900`. The patch uses the Apache-2.0 crates.io release of `libcrux-sha3` 0.0.12.

On the zkVM target, the portable scalar implementation passes its 25 Keccak lanes to SP1's `syscall_keccak_permute`. Native builds and SIMD backends continue to use libcrux's software permutation. The workspace patch keeps the same libcrux version so that the ML-DSA implementation picks up the syscall without an Optimism dependency update.

The syscall path is opt-in. It is compiled only when the `sp1-keccak` feature is enabled, which `op-succinct-client-utils/sp1-keccak` and the Ethereum range program's `sp1-keccak` feature forward to this crate. Without the feature the zkVM uses libcrux's software permutation, the same as before this patch. Build the accelerated range ELF with `just build-range-elfs features=sp1-keccak` (or `cargo prove build --features sp1-keccak` in `programs/range/ethereum`). The two ELFs commit the same public values but have different range vkeys, so deploy the one whose vkey is registered on chain.

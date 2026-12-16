//! Verify saved range proofs against the embedded range ELF and print their public values.
//!
//! Usage: `verify_range <proof.bin> [<proof.bin> ...]`
//!
//! For each proof this:
//! 1. derives the range verifying key from the embedded range ELF (same ELF `multi` proves with),
//! 2. runs the SP1 SDK verification (`verify`), and
//! 3. decodes and prints the `BootInfoStruct` public values.
//!
//! This is only a cryptographic check against the verifying key of the ELF compiled into this
//! binary. Whether the public values describe the real chain (l1Head, output roots, rollup config
//! hash) must be compared separately against a node.

use std::{path::PathBuf, time::Instant};

use anyhow::{bail, Context, Result};
use clap::Parser;
use op_succinct_client_utils::boot::BootInfoStruct;
use op_succinct_proof_utils::get_range_elf_embedded;
use sp1_sdk::{
    blocking::{CpuProver, Prover as BlockingProver},
    Elf, ProvingKey, SP1ProofWithPublicValues,
};

#[derive(Parser, Debug)]
#[command(author, version, about = "Verify saved range proofs and print public values")]
struct Args {
    /// Range proof files to verify.
    #[arg(required = true, num_args = 1..)]
    proofs: Vec<PathBuf>,
}

fn main() -> Result<()> {
    let args = Args::parse();

    // Resolve any protected config supplied as a secret reference to plaintext, in
    // place, before the first config read. Fail-closed on any resolution problem.
    // This tool reads no config itself; the call keeps it consistent with the other
    // entrypoints in this directory (enforced by utils/config-kms/tests/entrypoint_coverage.rs).
    op_succinct_config_kms::init_startup_config()?;

    let prover = CpuProver::new();

    let t_setup = Instant::now();
    let pk =
        prover.setup(Elf::Static(get_range_elf_embedded())).context("range ELF setup failed")?;
    let vk = pk.verifying_key().clone();
    println!("range vkey setup: {:?}", t_setup.elapsed());

    let mut failed = 0usize;
    for path in &args.proofs {
        println!("== {}", path.display());

        let mut proof = match SP1ProofWithPublicValues::load(path) {
            Ok(proof) => proof,
            Err(e) => {
                println!("  load: FAILED: {e:?}");
                failed += 1;
                continue;
            }
        };

        let t_verify = Instant::now();
        match prover.verify(&proof, &vk, None) {
            Ok(()) => println!("  verify: OK ({:?})", t_verify.elapsed()),
            Err(e) => {
                println!("  verify: FAILED: {e:?}");
                failed += 1;
                continue;
            }
        }

        let boot: BootInfoStruct = proof.public_values.read();
        println!("  l1Head           = {}", boot.l1Head);
        println!("  l2PreRoot        = {}", boot.l2PreRoot);
        println!("  l2PostRoot       = {}", boot.l2PostRoot);
        println!("  l2BlockNumber    = {}", boot.l2BlockNumber);
        println!("  rollupConfigHash = {}", boot.rollupConfigHash);
    }

    if failed > 0 {
        bail!("{failed} proof(s) failed verification or loading");
    }
    Ok(())
}

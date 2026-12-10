//! [`PrecompileProvider`] for FPVM-accelerated OP Stack precompiles.

use alloc::string::String;
use alloy_evm::{
    precompiles::{Precompile, PrecompileInput, PrecompilesMap},
    Database, EvmInternals,
};
use alloy_op_evm::XLayerPrecompiles;
use alloy_primitives::{map::AddressSet, Address};
use op_revm::OpSpecId;
use revm::{
    context::{Block, Cfg, ContextTr, LocalContextTr, Transaction},
    context_interface::JournalTr,
    handler::{precompile_output_to_interpreter_result, PrecompileProvider},
    interpreter::{CallInputs, InterpreterResult},
    Context, Journal,
};
#[cfg(any(test, target_os = "zkvm"))]
use revm_precompile::PrecompileId;

mod custom;
pub use custom::CustomCrypto;

mod factory;
pub use factory::ZkvmOpEvmFactory;

/// Tracker names for accelerated precompiles.
/// These names are used in cycle-tracker-report events and must match
/// the keys expected by stats.rs and validity/src/types.rs.
pub mod cycle_tracker {
    /// Prefix for all precompile cycle tracker keys.
    pub const PREFIX: &str = "precompile-";

    /// Individual tracker names (without prefix).
    pub mod names {
        pub const BN_ADD: &str = "bn-add";
        pub const BN_MUL: &str = "bn-mul";
        pub const BN_PAIR: &str = "bn-pair";
        pub const EC_RECOVER: &str = "ec-recover";
        pub const P256_VERIFY: &str = "p256-verify";
        pub const KZG_EVAL: &str = "kzg-eval";
    }

    /// Full cycle tracker keys (with "precompile-" prefix).
    /// These match the keys in ExecutionReport.cycle_tracker.
    pub mod keys {
        pub const BN_ADD: &str = "precompile-bn-add";
        pub const BN_MUL: &str = "precompile-bn-mul";
        pub const BN_PAIR: &str = "precompile-bn-pair";
        pub const EC_RECOVER: &str = "precompile-ec-recover";
        pub const P256_VERIFY: &str = "precompile-p256-verify";
        pub const KZG_EVAL: &str = "precompile-kzg-eval";
    }
}

/// Get the cycle tracker name for a precompile by its ID.
/// Returns None if the precompile is not accelerated/tracked.
#[cfg(any(test, target_os = "zkvm"))]
#[inline]
fn get_precompile_tracker_name(id: &PrecompileId) -> Option<&'static str> {
    match id {
        PrecompileId::Bn254Add => Some(cycle_tracker::names::BN_ADD),
        PrecompileId::Bn254Mul => Some(cycle_tracker::names::BN_MUL),
        PrecompileId::Bn254Pairing => Some(cycle_tracker::names::BN_PAIR),
        PrecompileId::EcRec => Some(cycle_tracker::names::EC_RECOVER),
        PrecompileId::P256Verify => Some(cycle_tracker::names::P256_VERIFY),
        PrecompileId::KzgPointEvaluation => Some(cycle_tracker::names::KZG_EVAL),
        _ => None,
    }
}

/// The ZKVM-cycle-tracking precompiles.
///
/// The set is [`XLayerPrecompiles`] for the spec, i.e. exactly what the node executes (including
/// the XLayer PQ precompiles such as SLH-DSA). None of the XLayer precompiles are accelerated: they
/// run as plain guest code.
#[derive(Debug)]
pub struct OpZkvmPrecompiles {
    /// The XLayer precompile set for [`Self::spec`].
    inner: PrecompilesMap,
    /// The [`OpSpecId`] of the precompiles.
    spec: OpSpecId,
}

impl OpZkvmPrecompiles {
    /// Create a new precompile provider with the given [`OpSpecId`].
    #[inline]
    pub fn new_with_spec(spec: OpSpecId) -> Self {
        Self { inner: XLayerPrecompiles::new(spec).into_inner(), spec }
    }
}

impl<BLOCK, TX, CFG, DB, CHAIN> PrecompileProvider<Context<BLOCK, TX, CFG, DB, Journal<DB>, CHAIN>>
    for OpZkvmPrecompiles
where
    BLOCK: Block,
    TX: Transaction,
    CFG: Cfg<Spec = OpSpecId>,
    DB: Database,
{
    type Output = InterpreterResult;

    #[inline]
    fn set_spec(&mut self, spec: CFG::Spec) -> bool {
        if spec == self.spec {
            return false;
        }
        *self = Self::new_with_spec(spec);
        true
    }

    // NOTE: This `run` mirrors the canonical `EthPrecompiles::run` in
    // revm-handler v15.0.0 / op-revm v15.0.0, with cycle-tracker prints
    // wrapped around `precompile.call()` for the zkVM target. Keep the
    // body in sync when bumping revm-handler / op-revm — see
    // https://github.com/bluealloy/revm/blob/9bc0c04fda0891e0e8d2e2a6dfd0af81c2af18c4/crates/handler/src/precompile_provider.rs#L99-L160
    #[inline]
    fn run(
        &mut self,
        context: &mut Context<BLOCK, TX, CFG, DB, Journal<DB>, CHAIN>,
        inputs: &CallInputs,
    ) -> Result<Option<Self::Output>, String> {
        // Bail before materializing input bytes when the call is not to a
        // precompile; this mirrors canonical revm and keeps the
        // non-precompile call path cheap in the zkVM.
        let Some(precompile) = self.inner.get(&inputs.bytecode_address) else {
            return Ok(None);
        };

        // Track cycles for accelerated precompiles. zkVM acceleration comes
        // from patched crypto crates ([patch.crates-io] in workspace
        // Cargo.toml); the wrapper only adds cycle-tracker prints. The XLayer
        // precompiles (e.g. SLH-DSA) have no tracker name and are not accelerated.
        #[cfg(target_os = "zkvm")]
        let tracker_name = get_precompile_tracker_name(precompile.precompile_id());

        let exec_result = {
            let (block, tx, cfg, journal, _, local) = context.all_mut();

            #[cfg(target_os = "zkvm")]
            if let Some(name) = tracker_name {
                println!("cycle-tracker-report-start: precompile-{}", name);
            }

            // `Deref` to `[u8]` instead of `AsRef`: SP1 program builds pull in `winnow`, which
            // makes `.as_ref()` on byte slices ambiguous on the riscv32 target.
            let input = inputs.input.as_bytes_local(local);
            let exec_result = precompile.call(PrecompileInput {
                data: &input,
                gas: inputs.gas_limit,
                reservoir: inputs.reservoir,
                caller: inputs.caller,
                value: inputs.call_value(),
                is_static: inputs.is_static,
                internals: EvmInternals::new(journal, block, cfg, tx),
                target_address: inputs.target_address,
                bytecode_address: inputs.bytecode_address,
            });

            #[cfg(target_os = "zkvm")]
            if let Some(name) = tracker_name {
                println!("cycle-tracker-report-end: precompile-{}", name);
            }

            exec_result
        };

        // Only fatal precompile errors come back as `Err`; non-fatal halts
        // (OOG, invalid input) are carried inside the output's `status`.
        let output = exec_result.map_err(|e| e.to_string())?;

        // Persist a top-level (depth == 1) non-OOG halt message into the local
        // context so it surfaces as the call's output — matches canonical op-revm.
        if let Some(halt) = output.status.halt_reason() {
            if !halt.is_oog() && context.journal().depth() == 1 {
                context.local_mut().set_precompile_error_context(halt.to_string());
            }
        }

        // Map PrecompileOutput -> InterpreterResult via the canonical revm
        // helper: it spends all gas on halt/error and records regular cost on
        // success/revert. Reusing it (rather than hand-rolling the mapping) keeps
        // gas accounting in lockstep with op-revm — the previous inlined version
        // left gas unspent on error, so ZKVM results diverged from canonical.
        let result = precompile_output_to_interpreter_result(output, inputs.gas_limit);
        Ok(Some(result))
    }

    #[inline]
    fn warm_addresses(&self) -> &AddressSet {
        PrecompileProvider::<Context<BLOCK, TX, CFG, DB, Journal<DB>, CHAIN>>::warm_addresses(
            &self.inner,
        )
    }

    #[inline]
    fn contains(&self, address: &Address) -> bool {
        self.inner.get(address).is_some()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec::Vec;
    use alloy_primitives::{Bytes, B256, U256};
    use op_revm::{
        precompiles::{bn254_pair, OpPrecompiles},
        DefaultOp as _, OpContext,
    };
    use revm::{
        bytecode::Bytecode,
        database::EmptyDB,
        handler::PrecompileProvider,
        interpreter::{CallInput, CallScheme, CallValue, InstructionResult},
        Context,
    };
    use revm_precompile::{bn254, kzg_point_evaluation, secp256k1, secp256r1, PrecompileId};

    type TestContext = OpContext<EmptyDB>;

    const ALL_OP_SPECS: [OpSpecId; 11] = [
        OpSpecId::BEDROCK,
        OpSpecId::REGOLITH,
        OpSpecId::CANYON,
        OpSpecId::ECOTONE,
        OpSpecId::FJORD,
        OpSpecId::GRANITE,
        OpSpecId::HOLOCENE,
        OpSpecId::ISTHMUS,
        OpSpecId::JOVIAN,
        OpSpecId::INTEROP,
        OpSpecId::KARST,
    ];

    // Compile-time guard: a new `OpSpecId` variant must be added to
    // `ALL_OP_SPECS` (and to the parity / regression tests below). The
    // exhaustive match here will fail to compile until the new variant is
    // wired in.
    #[allow(dead_code)]
    fn _assert_all_op_specs_covered(spec: OpSpecId) {
        match spec {
            OpSpecId::BEDROCK |
            OpSpecId::REGOLITH |
            OpSpecId::CANYON |
            OpSpecId::ECOTONE |
            OpSpecId::FJORD |
            OpSpecId::GRANITE |
            OpSpecId::HOLOCENE |
            OpSpecId::ISTHMUS |
            OpSpecId::JOVIAN |
            OpSpecId::INTEROP |
            OpSpecId::KARST => {}
        }
    }

    /// Creates a [`CallInputs`] with `bytecode_address` set to the given address
    /// and `target_address` set to zero, simulating a DELEGATECALL scenario.
    fn create_call_inputs(address: Address, input: Bytes, gas_limit: u64) -> CallInputs {
        CallInputs {
            input: CallInput::Bytes(input),
            gas_limit,
            bytecode_address: address,
            target_address: Address::ZERO, // Simulates DELEGATECALL context
            caller: Address::ZERO,
            value: CallValue::Transfer(U256::ZERO),
            scheme: CallScheme::Call,
            is_static: false,
            return_memory_offset: 0..0,
            reservoir: 0,
            known_bytecode: (B256::ZERO, Bytecode::default()),
            charged_new_account_state_gas: false,
        }
    }

    fn create_test_context() -> TestContext {
        Context::op().with_db(EmptyDB::new())
    }

    fn run_op_precompile(
        spec: OpSpecId,
        call_inputs: &CallInputs,
    ) -> Result<Option<InterpreterResult>, String> {
        let mut ctx = create_test_context();
        let mut precompiles = OpPrecompiles::new_with_spec(spec);
        precompiles.run(&mut ctx, call_inputs)
    }

    fn run_zkvm_precompile(
        spec: OpSpecId,
        call_inputs: &CallInputs,
    ) -> Result<Option<InterpreterResult>, String> {
        let mut ctx = create_test_context();
        let mut precompiles = OpZkvmPrecompiles::new_with_spec(spec);
        precompiles.run(&mut ctx, call_inputs)
    }

    fn run_op_precompile_with_top_level_error_context(
        spec: OpSpecId,
        call_inputs: &CallInputs,
    ) -> (Result<Option<InterpreterResult>, String>, Option<String>) {
        let mut ctx = create_test_context();
        let checkpoint = ctx.journal_mut().checkpoint();
        let mut precompiles = OpPrecompiles::new_with_spec(spec);
        let result = precompiles.run(&mut ctx, call_inputs);
        let error_context = ctx.local_mut().take_precompile_error_context();
        ctx.journal_mut().checkpoint_revert(checkpoint);
        (result, error_context)
    }

    fn run_zkvm_precompile_with_top_level_error_context(
        spec: OpSpecId,
        call_inputs: &CallInputs,
    ) -> (Result<Option<InterpreterResult>, String>, Option<String>) {
        let mut ctx = create_test_context();
        let checkpoint = ctx.journal_mut().checkpoint();
        let mut precompiles = OpZkvmPrecompiles::new_with_spec(spec);
        let result = precompiles.run(&mut ctx, call_inputs);
        let error_context = ctx.local_mut().take_precompile_error_context();
        ctx.journal_mut().checkpoint_revert(checkpoint);
        (result, error_context)
    }

    fn assert_run_matches_op_revm(spec: OpSpecId, address: Address, input: Bytes, gas_limit: u64) {
        let call_inputs = create_call_inputs(address, input, gas_limit);
        let op_result = run_op_precompile(spec, &call_inputs);
        let zkvm_result = run_zkvm_precompile(spec, &call_inputs);

        assert_eq!(
            zkvm_result, op_result,
            "ZKVM precompile execution must match canonical OP execution for {spec:?} at {address:?}",
        );
    }

    // ===== Precompile Provider Functional Tests =====

    /// Test that precompiles are looked up by `bytecode_address`, not `target_address`.
    /// This is critical for DELEGATECALL scenarios where these addresses differ.
    #[test]
    fn test_precompile_lookup_uses_bytecode_address() {
        let mut ctx = create_test_context();
        let mut precompiles = OpZkvmPrecompiles::new_with_spec(OpSpecId::BEDROCK);

        // SHA256 precompile at address 0x02
        let sha256_addr = revm::precompile::u64_to_address(2);

        // Create inputs where bytecode_address != target_address (DELEGATECALL scenario)
        let call_inputs = create_call_inputs(sha256_addr, Bytes::from_static(b"test"), u64::MAX);

        // Verify target_address is different from bytecode_address
        assert_ne!(call_inputs.bytecode_address, call_inputs.target_address);

        // Should find the precompile via bytecode_address
        let result = precompiles.run(&mut ctx, &call_inputs).unwrap();
        assert!(result.is_some(), "Precompile should be found via bytecode_address");

        let interpreter_result = result.unwrap();
        assert_eq!(interpreter_result.result, InstructionResult::Return);
        assert!(!interpreter_result.output.is_empty());
    }

    /// Test that a non-existent precompile returns None.
    #[test]
    fn test_run_nonexistent_precompile() {
        let mut ctx = create_test_context();
        let mut precompiles = OpZkvmPrecompiles::new_with_spec(OpSpecId::BEDROCK);

        let fake_addr = Address::from_slice(&[0xFFu8; 20]);
        let call_inputs = create_call_inputs(fake_addr, Bytes::new(), u64::MAX);

        let result = precompiles.run(&mut ctx, &call_inputs).unwrap();
        assert!(result.is_none());
    }

    /// Test out-of-gas handling for precompiles.
    #[test]
    fn test_run_out_of_gas() {
        let mut ctx = create_test_context();
        let mut precompiles = OpZkvmPrecompiles::new_with_spec(OpSpecId::BEDROCK);

        let sha256_addr = revm::precompile::u64_to_address(2);
        let call_inputs = create_call_inputs(sha256_addr, Bytes::from_static(b"test"), 0);

        let result = precompiles.run(&mut ctx, &call_inputs).unwrap();
        assert!(result.is_some());

        let interpreter_result = result.unwrap();
        assert_eq!(interpreter_result.result, InstructionResult::PrecompileOOG);
    }

    /// Test SharedBuffer input handling.
    #[test]
    fn test_run_with_shared_buffer_empty() {
        let mut ctx = create_test_context();
        let mut precompiles = OpZkvmPrecompiles::new_with_spec(OpSpecId::BEDROCK);

        let sha256_addr = revm::precompile::u64_to_address(2);
        let call_inputs = CallInputs {
            input: CallInput::SharedBuffer(0..0),
            gas_limit: u64::MAX,
            bytecode_address: sha256_addr,
            target_address: Address::ZERO,
            caller: Address::ZERO,
            value: CallValue::Transfer(U256::ZERO),
            scheme: CallScheme::Call,
            is_static: false,
            return_memory_offset: 0..0,
            reservoir: 0,
            known_bytecode: (B256::ZERO, Bytecode::default()),
            charged_new_account_state_gas: false,
        };

        let result = precompiles.run(&mut ctx, &call_inputs).unwrap();
        assert!(result.is_some());
    }

    // ===== Cycle Tracker Name Tests =====

    #[test]
    fn test_precompile_tracker_name_bn_add() {
        assert_eq!(
            get_precompile_tracker_name(&PrecompileId::Bn254Add),
            Some(cycle_tracker::names::BN_ADD)
        );
    }

    #[test]
    fn test_precompile_tracker_name_bn_mul() {
        assert_eq!(
            get_precompile_tracker_name(&PrecompileId::Bn254Mul),
            Some(cycle_tracker::names::BN_MUL)
        );
    }

    #[test]
    fn test_precompile_tracker_name_bn_pair() {
        assert_eq!(
            get_precompile_tracker_name(&PrecompileId::Bn254Pairing),
            Some(cycle_tracker::names::BN_PAIR)
        );
    }

    #[test]
    fn test_precompile_tracker_name_ecrecover() {
        assert_eq!(
            get_precompile_tracker_name(&PrecompileId::EcRec),
            Some(cycle_tracker::names::EC_RECOVER)
        );
    }

    #[test]
    fn test_precompile_tracker_name_p256verify() {
        assert_eq!(
            get_precompile_tracker_name(&PrecompileId::P256Verify),
            Some(cycle_tracker::names::P256_VERIFY)
        );
    }

    #[test]
    fn test_precompile_tracker_name_kzg_eval() {
        assert_eq!(
            get_precompile_tracker_name(&PrecompileId::KzgPointEvaluation),
            Some(cycle_tracker::names::KZG_EVAL)
        );
    }

    #[test]
    fn test_unknown_precompile_returns_none() {
        // SHA256 is a precompile but not accelerated/tracked
        assert_eq!(get_precompile_tracker_name(&PrecompileId::Sha256), None);
        assert_eq!(get_precompile_tracker_name(&PrecompileId::Identity), None);
    }

    // ===== Consistency Tests =====

    #[test]
    fn test_tracked_precompile_ids_have_tracker_names() {
        let tracked_ids = [
            PrecompileId::Bn254Add,
            PrecompileId::Bn254Mul,
            PrecompileId::Bn254Pairing,
            PrecompileId::EcRec,
            PrecompileId::P256Verify,
            PrecompileId::KzgPointEvaluation,
        ];

        for id in &tracked_ids {
            let tracker = get_precompile_tracker_name(id);
            assert!(tracker.is_some(), "Precompile {id:?} is missing a cycle tracker name",);
        }
    }

    #[test]
    fn test_canonical_tracked_precompile_addresses_keep_tracked_ids() {
        let tracked_precompiles = [
            (bn254::add::ADDRESS, PrecompileId::Bn254Add),
            (bn254::mul::ADDRESS, PrecompileId::Bn254Mul),
            (bn254::pair::ADDRESS, PrecompileId::Bn254Pairing),
            (*secp256k1::ECRECOVER.address(), PrecompileId::EcRec),
            (*secp256r1::P256VERIFY.address(), PrecompileId::P256Verify),
            (kzg_point_evaluation::ADDRESS, PrecompileId::KzgPointEvaluation),
        ];

        for spec in ALL_OP_SPECS {
            let op_precompiles = OpPrecompiles::new_with_spec(spec);

            for (address, expected_id) in &tracked_precompiles {
                let Some(precompile) = op_precompiles.precompiles().get(address) else {
                    continue;
                };

                assert_eq!(
                    precompile.id(),
                    expected_id,
                    "Canonical OP precompile at {address:?} for {spec:?} must keep its tracked ID",
                );
                assert!(
                    get_precompile_tracker_name(precompile.id()).is_some(),
                    "Canonical OP precompile {:?} at {address:?} for {spec:?} is missing a cycle tracker name",
                    precompile.id(),
                );
            }
        }
    }

    /// Precompiles XLayer adds on top of the canonical OP set (ML-DSA-65 and SLH-DSA-SHA2-128s).
    const XLAYER_PQ_ADDRESSES: [Address; 2] =
        [alloy_primitives::address!("0x786c617965720000000000000000000000000100"), SLH_DSA_ADDRESS];

    const SLH_DSA_ADDRESS: Address =
        alloy_primitives::address!("0x786c617965720000000000000000000000000101");

    /// The ZKVM set must be exactly the canonical OP set plus the XLayer PQ precompiles: a missing
    /// XLayer precompile makes the proof diverge from the node, an extra one makes it diverge from
    /// the chain.
    #[test]
    fn test_zkvm_precompiles_are_op_revm_precompiles_plus_xlayer_pq() {
        for spec in ALL_OP_SPECS {
            let op_precompiles = OpPrecompiles::new_with_spec(spec);
            let zkvm_precompiles = OpZkvmPrecompiles::new_with_spec(spec);

            let op_addresses: Vec<_> =
                <OpPrecompiles as PrecompileProvider<TestContext>>::warm_addresses(&op_precompiles)
                    .iter()
                    .copied()
                    .collect();
            let zkvm_addresses: Vec<_> =
                <OpZkvmPrecompiles as PrecompileProvider<TestContext>>::warm_addresses(
                    &zkvm_precompiles,
                )
                .iter()
                .copied()
                .collect();

            assert_eq!(
                zkvm_addresses.len(),
                op_addresses.len() + XLAYER_PQ_ADDRESSES.len(),
                "ZKVM precompile count must be canonical OP + XLayer PQ for {spec:?}",
            );

            for address in op_addresses.iter().chain(&XLAYER_PQ_ADDRESSES) {
                assert!(
                    <OpZkvmPrecompiles as PrecompileProvider<TestContext>>::contains(
                        &zkvm_precompiles,
                        address,
                    ),
                    "ZKVM precompiles missing {address:?} for {spec:?}",
                );
            }

            for address in &zkvm_addresses {
                assert!(
                    <OpPrecompiles as PrecompileProvider<TestContext>>::contains(
                        &op_precompiles,
                        address,
                    ) || XLAYER_PQ_ADDRESSES.contains(address),
                    "ZKVM precompiles contain unexpected precompile {address:?} for {spec:?}",
                );
            }
        }
    }

    fn slh_dsa_valid_input() -> Vec<u8> {
        let hex = include_str!("../../testdata/slh_dsa_sha2_128s_e2e_input.hex");
        let input = alloy_primitives::hex::decode(hex.trim()).expect("fixture is valid hex");
        assert_eq!(input.len(), 32 + 32 + 7856, "fixture is pk ++ msg ++ sig");
        input
    }

    fn run_slh_dsa(input: Vec<u8>, gas_limit: u64) -> InterpreterResult {
        run_zkvm_precompile(
            OpSpecId::KARST,
            &create_call_inputs(SLH_DSA_ADDRESS, Bytes::from(input), gas_limit),
        )
        .expect("SLH-DSA never returns a fatal error")
        .expect("SLH-DSA address is a precompile in the ZKVM set")
    }

    /// A valid signature returns the 32-byte word `1` and charges the flat 60_000 gas.
    #[test]
    fn test_slh_dsa_valid_signature_returns_one_and_charges_flat_gas() {
        let result = run_slh_dsa(slh_dsa_valid_input(), 100_000);

        assert_eq!(result.result, InstructionResult::Return);
        assert_eq!(result.output, Bytes::from(U256::from(1).to_be_bytes::<32>().to_vec()));
        assert_eq!(result.gas.total_gas_spent(), 60_000);
    }

    /// Any tampered or malformed input returns the zero word, never reverts, and still charges
    /// the flat gas.
    #[test]
    fn test_slh_dsa_invalid_input_returns_zero_and_charges_flat_gas() {
        let valid = slh_dsa_valid_input();
        let mut bad_pk = valid.clone();
        bad_pk[0] ^= 1;
        let mut bad_msg = valid.clone();
        bad_msg[32] ^= 1;
        let mut bad_sig = valid.clone();
        bad_sig[64] ^= 1;
        let mut too_long = valid.clone();
        too_long.push(0);
        let too_short = valid[..valid.len() - 1].to_vec();

        for (name, input) in [
            ("tampered pk", bad_pk),
            ("tampered msg", bad_msg),
            ("tampered sig", bad_sig),
            ("one byte too long", too_long),
            ("one byte too short", too_short),
        ] {
            let result = run_slh_dsa(input, 100_000);
            assert_eq!(result.result, InstructionResult::Return, "{name}");
            assert_eq!(result.output, Bytes::from([0u8; 32].to_vec()), "{name}");
            assert_eq!(result.gas.total_gas_spent(), 60_000, "{name}");
        }
    }

    /// One gas short of the flat cost is an out-of-gas halt.
    #[test]
    fn test_slh_dsa_out_of_gas_below_flat_cost() {
        let result = run_slh_dsa(slh_dsa_valid_input(), 59_999);
        assert_eq!(result.result, InstructionResult::PrecompileOOG);
    }

    #[test]
    fn test_zkvm_precompile_execution_matches_op_revm() {
        for spec in ALL_OP_SPECS {
            let op_precompiles = OpPrecompiles::new_with_spec(spec);
            let op_addresses: Vec<_> =
                <OpPrecompiles as PrecompileProvider<TestContext>>::warm_addresses(&op_precompiles)
                    .iter()
                    .copied()
                    .collect();

            for address in op_addresses {
                assert_run_matches_op_revm(spec, address, Bytes::new(), u64::MAX);
                assert_run_matches_op_revm(spec, address, Bytes::new(), 0);
            }
        }
    }

    #[test]
    fn test_top_level_precompile_error_context_matches_op_revm() {
        let call_inputs = create_call_inputs(kzg_point_evaluation::ADDRESS, Bytes::new(), u64::MAX);

        let (op_result, op_error_context) =
            run_op_precompile_with_top_level_error_context(OpSpecId::ECOTONE, &call_inputs);
        let (zkvm_result, zkvm_error_context) =
            run_zkvm_precompile_with_top_level_error_context(OpSpecId::ECOTONE, &call_inputs);

        assert_eq!(
            zkvm_result, op_result,
            "ZKVM KZG error result must match canonical OP precompile behavior",
        );
        assert_eq!(
            zkvm_error_context, op_error_context,
            "ZKVM KZG top-level error context must match canonical OP precompile behavior",
        );
        assert!(
            zkvm_error_context.is_some(),
            "Invalid KZG input should set top-level precompile error context",
        );
    }

    /// Smallest `PAIR_ELEMENT_LEN`-aligned input length strictly greater
    /// than `max`, so `bn254::run_pair`'s modulo check does not fire first
    /// and the wrapper specifically exercises the per-fork cap check.
    const fn oversized_aligned_pair_input_len(max: usize) -> usize {
        (max / bn254::PAIR_ELEMENT_LEN + 1) * bn254::PAIR_ELEMENT_LEN
    }

    #[test]
    fn test_jovian_family_uses_canonical_bn254_pairing_limits() {
        for spec in [OpSpecId::JOVIAN, OpSpecId::INTEROP, OpSpecId::KARST] {
            let oversized_pairing_input =
                vec![0; oversized_aligned_pair_input_len(bn254_pair::JOVIAN_MAX_INPUT_SIZE)];
            let call_inputs =
                create_call_inputs(bn254::pair::ADDRESS, oversized_pairing_input.into(), u64::MAX);

            let op_result = run_op_precompile(spec, &call_inputs);
            let zkvm_result = run_zkvm_precompile(spec, &call_inputs);

            assert_eq!(
                zkvm_result, op_result,
                "{spec:?} BN254 pairing behavior must match canonical OP precompile behavior",
            );

            let result = zkvm_result.unwrap().expect("BN254 pairing precompile must exist");

            assert_eq!(
                result.result,
                InstructionResult::PrecompileError,
                "{spec:?} must use canonical Jovian BN254 pairing limits",
            );
        }
    }

    /// Direct regression test for the headline bug: under the old
    /// ISTANBUL overlay, BN254 pairing accepted arbitrary input length on
    /// Granite/Holocene/Isthmus. Canonical Granite caps input at
    /// `GRANITE_MAX_INPUT_SIZE`; the wrapper must enforce the same cap.
    /// Input length is aligned to `PAIR_ELEMENT_LEN` so the test
    /// distinguishes the cap from `bn254::run_pair`'s modulo check.
    #[test]
    fn test_granite_family_uses_canonical_bn254_pairing_limits() {
        for spec in [OpSpecId::GRANITE, OpSpecId::HOLOCENE, OpSpecId::ISTHMUS] {
            let oversized_pairing_input =
                vec![0; oversized_aligned_pair_input_len(bn254_pair::GRANITE_MAX_INPUT_SIZE)];
            let call_inputs =
                create_call_inputs(bn254::pair::ADDRESS, oversized_pairing_input.into(), u64::MAX);

            let op_result = run_op_precompile(spec, &call_inputs);
            let zkvm_result = run_zkvm_precompile(spec, &call_inputs);

            assert_eq!(
                zkvm_result, op_result,
                "{spec:?} BN254 pairing behavior must match canonical OP precompile behavior",
            );

            let result = zkvm_result.unwrap().expect("BN254 pairing precompile must exist");

            assert_eq!(
                result.result,
                InstructionResult::PrecompileError,
                "{spec:?} must use canonical Granite BN254 pairing limits",
            );
        }
    }

    #[test]
    fn test_tracker_keys_match_expected_format() {
        let expected_keys = [
            cycle_tracker::keys::BN_ADD,
            cycle_tracker::keys::BN_MUL,
            cycle_tracker::keys::BN_PAIR,
            cycle_tracker::keys::EC_RECOVER,
            cycle_tracker::keys::P256_VERIFY,
            cycle_tracker::keys::KZG_EVAL,
        ];

        for key in &expected_keys {
            assert!(
                key.starts_with(cycle_tracker::PREFIX),
                "Key '{}' should start with '{}'",
                key,
                cycle_tracker::PREFIX
            );
            assert!(!key.contains(' '), "Key '{}' contains spaces", key);
            assert!(
                !key[cycle_tracker::PREFIX.len()..].contains('_'),
                "Key '{}' contains underscores (should use dashes)",
                key
            );
        }
    }

    #[test]
    fn test_names_and_keys_are_consistent() {
        assert_eq!(
            cycle_tracker::keys::BN_ADD,
            format!("{}{}", cycle_tracker::PREFIX, cycle_tracker::names::BN_ADD)
        );
        assert_eq!(
            cycle_tracker::keys::BN_MUL,
            format!("{}{}", cycle_tracker::PREFIX, cycle_tracker::names::BN_MUL)
        );
        assert_eq!(
            cycle_tracker::keys::BN_PAIR,
            format!("{}{}", cycle_tracker::PREFIX, cycle_tracker::names::BN_PAIR)
        );
        assert_eq!(
            cycle_tracker::keys::EC_RECOVER,
            format!("{}{}", cycle_tracker::PREFIX, cycle_tracker::names::EC_RECOVER)
        );
        assert_eq!(
            cycle_tracker::keys::P256_VERIFY,
            format!("{}{}", cycle_tracker::PREFIX, cycle_tracker::names::P256_VERIFY)
        );
        assert_eq!(
            cycle_tracker::keys::KZG_EVAL,
            format!("{}{}", cycle_tracker::PREFIX, cycle_tracker::names::KZG_EVAL)
        );
    }
}

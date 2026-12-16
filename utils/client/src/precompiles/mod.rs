//! [`PrecompileProvider`] serving the node's `XLayerPrecompiles` set in the zkVM, with cycle
//! tracking.

use alloc::{format, string::String};
use alloy_evm::{
    precompiles::{Precompile, PrecompileInput, PrecompilesMap},
    Database, EvmInternals,
};
use alloy_op_evm::XLayerPrecompiles;
use alloy_primitives::{map::AddressSet, Address};
use op_revm::{xlayer_config::XLayerConfigSnapshot, OpSpecId};
use revm::{
    context::{Block, Cfg, ContextTr, LocalContextTr, Transaction},
    context_interface::JournalTr,
    handler::{precompile_output_to_interpreter_result, PrecompileProvider},
    interpreter::{CallInputs, InterpreterResult},
    precompile::PrecompileError,
    Context, Journal,
};
#[cfg(any(test, target_os = "zkvm"))]
use revm_precompile::PrecompileId;

mod custom;
pub use custom::CustomCrypto;

mod factory;
pub use factory::ZkvmOpEvmFactory;

/// Names and report keys for tracked precompiles. Host execution stats and validity metrics
/// use these keys to read their respective counters.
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
        pub const ML_DSA_VERIFY: &str = "ml-dsa-verify";
        pub const SLH_DSA_VERIFY: &str = "slh-dsa-verify";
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
        pub const ML_DSA_VERIFY: &str = "precompile-ml-dsa-verify";
        pub const SLH_DSA_VERIFY: &str = "precompile-slh-dsa-verify";
    }
}

/// Get the cycle tracker name for a precompile by its ID.
/// Returns None if the precompile has no tracker.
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
        PrecompileId::Custom(name) => match name.as_ref() {
            alloy_op_evm::xlayer_precompiles::ML_DSA_PRECOMPILE_ID => {
                Some(cycle_tracker::names::ML_DSA_VERIFY)
            }
            alloy_op_evm::xlayer_precompiles::SLH_DSA_PRECOMPILE_ID => {
                Some(cycle_tracker::names::SLH_DSA_VERIFY)
            }
            _ => None,
        },
        _ => None,
    }
}

/// The ZKVM-cycle-tracking precompiles.
///
/// The precompile set is the node's `XLayerPrecompiles` set (alloy-op-evm), built from the same
/// `(spec, XLayerConfig snapshot)` the node uses, so the proof program serves exactly the
/// precompiles the node executed: the OP baseline plus the X Layer ones (XLayerConfig, the
/// ecrecover policy, ML-DSA-65, SLH-DSA-SHA2-128s) as enabled by the config.
#[derive(Debug)]
pub struct OpZkvmPrecompiles {
    /// The `XLayer` precompile set for [`Self::spec`] and [`Self::config`].
    inner: PrecompilesMap,
    /// The [`OpSpecId`] of the precompiles.
    spec: OpSpecId,
    /// The block-scoped `XLayer` config the set was built from.
    config: Option<XLayerConfigSnapshot>,
}

impl OpZkvmPrecompiles {
    /// Create the precompile provider for `spec` and the block's `XLayer` config snapshot.
    #[inline]
    pub fn new(spec: OpSpecId, config: Option<&XLayerConfigSnapshot>) -> Self {
        Self {
            inner: XLayerPrecompiles::new(spec, config).into_inner(),
            spec,
            config: config.cloned(),
        }
    }

    /// Create the precompile provider for `spec` without an `XLayer` config snapshot, i.e. the
    /// OP baseline plus the always-present XLayerConfig precompile.
    #[inline]
    pub fn new_with_spec(spec: OpSpecId) -> Self {
        Self::new(spec, None)
    }
}

// `XLayerPrecompiles` contains stateful precompiles (the ecrecover policy and XLayerConfig), which
// need `EvmInternals` and therefore the concrete revm `Context`, as in alloy-evm's
// `PrecompilesMap` provider.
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
        *self = Self::new(spec, self.config.as_ref());
        true
    }

    // NOTE: This `run` mirrors alloy-evm's `PrecompilesMap::run` (alloy-evm 0.36), which the node
    // uses, with cycle-tracker prints wrapped around the call for the zkVM target, plus the
    // canonical op-revm handling of top-level halt messages. Keep the body in sync when bumping
    // alloy-evm / op-revm.
    #[inline]
    fn run(
        &mut self,
        context: &mut Context<BLOCK, TX, CFG, DB, Journal<DB>, CHAIN>,
        inputs: &CallInputs,
    ) -> Result<Option<Self::Output>, String> {
        // Bail before materializing input bytes when the call is not to a precompile.
        let Some(precompile) = self.inner.get(&inputs.bytecode_address) else {
            return Ok(None);
        };

        // Track cycles for accelerated precompiles. zkVM acceleration comes
        // from patched crypto crates ([patch.crates-io] in workspace
        // Cargo.toml); the wrapper only adds cycle-tracker prints.
        #[cfg(target_os = "zkvm")]
        let tracker_name = get_precompile_tracker_name(precompile.precompile_id());

        let output = {
            let (block, tx, cfg, journal, _, local) = context.all_mut();

            #[cfg(target_os = "zkvm")]
            if let Some(name) = tracker_name {
                println!("cycle-tracker-report-start: precompile-{}", name);
            }

            let output = precompile.call(PrecompileInput {
                data: inputs.input.as_bytes_local(local).as_ref(),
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

            // Only fatal precompile errors come back as `Err`; non-fatal halts
            // (OOG, invalid input) are carried inside the output's `status`.
            output.map_err(|e| match e {
                PrecompileError::Fatal(e) => e,
                PrecompileError::FatalAny(e) => format!("{e:?}"),
            })?
        };

        // Persist a top-level (depth == 1) non-OOG halt message into the local
        // context so it surfaces as the call's output — matches canonical op-revm.
        if let Some(halt) = output.status.halt_reason() {
            if !halt.is_oog() && context.journal().depth() == 1 {
                context.local_mut().set_precompile_error_context(halt.to_string());
            }
        }

        // Map PrecompileOutput -> InterpreterResult via the canonical revm
        // helper: it spends all gas on halt/error and records regular cost on
        // success/revert, keeping gas accounting in lockstep with the node.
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
    fn test_precompile_tracker_name_ml_dsa_and_slh_dsa() {
        assert_eq!(
            get_precompile_tracker_name(&PrecompileId::custom(
                alloy_op_evm::xlayer_precompiles::ML_DSA_PRECOMPILE_ID
            )),
            Some(cycle_tracker::names::ML_DSA_VERIFY)
        );
        assert_eq!(
            get_precompile_tracker_name(&PrecompileId::custom(
                alloy_op_evm::xlayer_precompiles::SLH_DSA_PRECOMPILE_ID
            )),
            Some(cycle_tracker::names::SLH_DSA_VERIFY)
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

    /// Without an `XLayer` config the set is the canonical OP set plus the always-present
    /// XLayerConfig precompile, i.e. exactly the node's `XLayerPrecompiles` set.
    #[test]
    fn test_zkvm_precompiles_match_node_precompiles() {
        use op_revm::xlayer_config::XLAYER_CONFIG_ADDRESS;

        for spec in ALL_OP_SPECS {
            let op_precompiles = OpPrecompiles::new_with_spec(spec);
            let zkvm_precompiles = OpZkvmPrecompiles::new_with_spec(spec);
            let node_precompiles = XLayerPrecompiles::new(spec, None).into_inner();

            let mut expected: Vec<_> =
                <OpPrecompiles as PrecompileProvider<TestContext>>::warm_addresses(&op_precompiles)
                    .iter()
                    .copied()
                    .collect();
            assert!(!expected.contains(&XLAYER_CONFIG_ADDRESS), "{spec:?}");
            expected.push(XLAYER_CONFIG_ADDRESS);
            expected.sort();

            let mut zkvm_addresses: Vec<_> = <OpZkvmPrecompiles as PrecompileProvider<
                TestContext,
            >>::warm_addresses(&zkvm_precompiles)
            .iter()
            .copied()
            .collect();
            zkvm_addresses.sort();
            let mut node_addresses: Vec<_> = node_precompiles.addresses().copied().collect();
            node_addresses.sort();

            assert_eq!(zkvm_addresses, expected, "canonical OP set + XLayerConfig for {spec:?}");
            assert_eq!(zkvm_addresses, node_addresses, "node XLayerPrecompiles set for {spec:?}");
            for address in &expected {
                assert!(
                    <OpZkvmPrecompiles as PrecompileProvider<TestContext>>::contains(
                        &zkvm_precompiles,
                        address,
                    ),
                    "ZKVM precompiles missing {address:?} for {spec:?}",
                );
            }
        }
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
            cycle_tracker::keys::ML_DSA_VERIFY,
            cycle_tracker::keys::SLH_DSA_VERIFY,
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
        for (key, name) in [
            (cycle_tracker::keys::ML_DSA_VERIFY, cycle_tracker::names::ML_DSA_VERIFY),
            (cycle_tracker::keys::SLH_DSA_VERIFY, cycle_tracker::names::SLH_DSA_VERIFY),
        ] {
            assert_eq!(key, format!("{}{}", cycle_tracker::PREFIX, name));
        }
    }

    // ===== XLayer precompile tests =====
    //
    // The proof program must serve exactly the node's `XLayerPrecompiles` set. These tests pin
    // the provider to the node's `PrecompilesMap` for the X Layer post-quantum precompiles.

    mod xlayer {
        use super::*;
        use alloy_evm::{Evm, EvmFactory};
        use alloy_op_evm::{OpEvmFactory, OpTx};
        use alloy_primitives::address;
        use libcrux_ml_dsa::ml_dsa_65::portable;
        use op_revm::{
            xlayer_config::{
                XLayerConfigSnapshot, FEATURE_CONFIG_ENABLED, FEATURE_ML_DSA, FEATURE_SLH_DSA,
                FEATURE_WORDS_LABEL, XLAYER_CONFIG_STATE,
            },
            xlayer_eoa_policy::XLAYER_DEVNET_CHAIN_ID,
        };
        use revm::{
            context::{BlockEnv, CfgEnv},
            database::InMemoryDB,
            primitives::keccak256,
        };

        /// alloy-op-evm `ML_DSA_PRECOMPILE_ADDRESS` (crate-private there).
        const ML_DSA: Address = address!("0x786c617965720000000000000000000000000100");
        /// alloy-op-evm `SLH_DSA_PRECOMPILE_ADDRESS` (crate-private there).
        const SLH_DSA: Address = address!("0x786c617965720000000000000000000000000101");

        const ML_DSA_PK_LEN: usize = 1952;
        const SLH_DSA_INPUT_LEN: usize = 32 + 32 + 7856;

        fn config(bits: &[usize]) -> XLayerConfigSnapshot {
            let word = bits.iter().fold(U256::ZERO, |w, bit| w | (U256::from(1u8) << *bit));
            XLayerConfigSnapshot { feature_words: alloc::vec![word], ..Default::default() }
        }

        /// Runs `call` through both the node's precompile map and the zkVM provider, built from
        /// the same `(spec, config)`, and asserts identical results and halt contexts.
        fn assert_matches_node(
            spec: OpSpecId,
            config: Option<&XLayerConfigSnapshot>,
            call: &CallInputs,
        ) -> Option<InterpreterResult> {
            let mut node_ctx = create_test_context();
            let mut node = XLayerPrecompiles::new(spec, config).into_inner();
            let node_result = node.run(&mut node_ctx, call);
            let node_halt = node_ctx.local_mut().take_precompile_error_context();

            let mut zkvm_ctx = create_test_context();
            let mut zkvm = OpZkvmPrecompiles::new(spec, config);
            let zkvm_result = zkvm.run(&mut zkvm_ctx, call);
            let zkvm_halt = zkvm_ctx.local_mut().take_precompile_error_context();

            assert_eq!(zkvm_result, node_result, "{spec:?} at {:?}", call.bytecode_address);
            assert_eq!(zkvm_halt, node_halt, "{spec:?} at {:?}", call.bytecode_address);
            zkvm_result.unwrap()
        }

        fn ml_dsa_input(message: &[u8], tamper: bool) -> Bytes {
            let key_pair = portable::generate_key_pair([42; 32]);
            let signature = portable::sign(&key_pair.signing_key, message, &[], [0; 32]).unwrap();
            let mut input = Vec::new();
            input.extend_from_slice(key_pair.verification_key.as_slice());
            assert_eq!(input.len(), ML_DSA_PK_LEN);
            input.extend_from_slice(signature.as_slice());
            input.extend_from_slice(message);
            if tamper {
                *input.last_mut().unwrap() ^= 1;
            }
            input.into()
        }

        fn last_byte(result: &InterpreterResult) -> u8 {
            assert_eq!(result.output.len(), 32, "{result:?}");
            result.output[31]
        }

        #[test]
        fn pq_precompiles_follow_xlayer_config() {
            let enabled = config(&[FEATURE_ML_DSA, FEATURE_SLH_DSA]);
            let disabled = config(&[]);
            for spec in ALL_OP_SPECS {
                let with = OpZkvmPrecompiles::new(spec, Some(&enabled));
                let node = XLayerPrecompiles::new(spec, Some(&enabled)).into_inner();
                for address in [ML_DSA, SLH_DSA] {
                    assert!(with.inner.get(&address).is_some(), "{spec:?} {address:?}");
                    assert!(node.get(&address).is_some(), "{spec:?} {address:?}");
                }
                let mut zkvm_addresses: Vec<_> = with.inner.addresses().copied().collect();
                let mut node_addresses: Vec<_> = node.addresses().copied().collect();
                zkvm_addresses.sort();
                node_addresses.sort();
                assert_eq!(zkvm_addresses, node_addresses, "{spec:?}");

                for config in [Some(&disabled), None] {
                    let without = OpZkvmPrecompiles::new(spec, config);
                    for address in [ML_DSA, SLH_DSA] {
                        assert!(without.inner.get(&address).is_none(), "{spec:?} {address:?}");
                    }
                }
            }
        }

        #[test]
        fn set_spec_keeps_xlayer_config() {
            let enabled = config(&[FEATURE_ML_DSA, FEATURE_SLH_DSA]);
            let mut precompiles = OpZkvmPrecompiles::new(OpSpecId::JOVIAN, Some(&enabled));
            assert!(PrecompileProvider::<TestContext>::set_spec(&mut precompiles, OpSpecId::KARST));
            assert_eq!(precompiles.spec, OpSpecId::KARST);
            assert!(precompiles.inner.get(&ML_DSA).is_some());
            assert!(precompiles.inner.get(&SLH_DSA).is_some());
        }

        #[test]
        fn ml_dsa_matches_node() {
            let enabled = config(&[FEATURE_ML_DSA]);
            let message = [0x5a; 32];
            for spec in [OpSpecId::JOVIAN, OpSpecId::KARST] {
                // Valid signature: returns 1, charges 9000 + 6 * 1 word.
                let call = create_call_inputs(ML_DSA, ml_dsa_input(&message, false), 100_000);
                let result = assert_matches_node(spec, Some(&enabled), &call).unwrap();
                assert_eq!(last_byte(&result), 1);
                assert_eq!(result.gas.total_gas_spent(), 9_006);

                // Tampered message: returns 0 with the same gas.
                let call = create_call_inputs(ML_DSA, ml_dsa_input(&message, true), 100_000);
                let result = assert_matches_node(spec, Some(&enabled), &call).unwrap();
                assert_eq!(last_byte(&result), 0);
                assert_eq!(result.gas.total_gas_spent(), 9_006);

                // Short input: returns 0 and charges the base gas.
                let call = create_call_inputs(ML_DSA, Bytes::from_static(&[1]), 100_000);
                let result = assert_matches_node(spec, Some(&enabled), &call).unwrap();
                assert_eq!(last_byte(&result), 0);
                assert_eq!(result.gas.total_gas_spent(), 9_000);

                // Out of gas: halts like the node.
                let call = create_call_inputs(ML_DSA, ml_dsa_input(&message, false), 9_005);
                let result = assert_matches_node(spec, Some(&enabled), &call).unwrap();
                assert!(result.result.is_halt(), "{result:?}");

                // Disabled by config: not a precompile on either side.
                let call = create_call_inputs(ML_DSA, ml_dsa_input(&message, false), 100_000);
                assert!(assert_matches_node(spec, Some(&config(&[])), &call).is_none());
            }
        }

        #[test]
        fn slh_dsa_matches_node() {
            let enabled = config(&[FEATURE_SLH_DSA]);
            for spec in [OpSpecId::JOVIAN, OpSpecId::KARST] {
                // Well-formed length but an invalid signature: runs the full verifier, returns 0.
                let call = create_call_inputs(
                    SLH_DSA,
                    Bytes::from(vec![0x11; SLH_DSA_INPUT_LEN]),
                    1_000_000,
                );
                let result = assert_matches_node(spec, Some(&enabled), &call).unwrap();
                assert_eq!(last_byte(&result), 0);

                // Wrong length.
                let call = create_call_inputs(SLH_DSA, Bytes::from_static(&[1, 2, 3]), 1_000_000);
                let result = assert_matches_node(spec, Some(&enabled), &call).unwrap();
                assert_eq!(last_byte(&result), 0);

                // Out of gas.
                let call =
                    create_call_inputs(SLH_DSA, Bytes::from(vec![0x11; SLH_DSA_INPUT_LEN]), 1_000);
                let result = assert_matches_node(spec, Some(&enabled), &call).unwrap();
                assert!(result.result.is_halt(), "{result:?}");
            }
        }

        /// The stateful X Layer precompiles (XLayerConfig and the ecrecover policy) run through
        /// `EvmInternals` exactly as on the node.
        #[test]
        fn stateful_xlayer_precompiles_match_node() {
            use op_revm::xlayer_config::{FEATURE_ECRECOVER_POLICY, XLAYER_CONFIG_ADDRESS};

            let configs = [
                None,
                Some(config(&[])),
                Some(config(&[FEATURE_ECRECOVER_POLICY, FEATURE_ML_DSA])),
            ];
            let inputs = [Bytes::new(), Bytes::from(vec![0u8; 128]), Bytes::from(vec![0x42u8; 68])];
            for spec in [OpSpecId::JOVIAN, OpSpecId::KARST] {
                for config in &configs {
                    for address in [XLAYER_CONFIG_ADDRESS, *secp256k1::ECRECOVER.address()] {
                        for input in &inputs {
                            let call = create_call_inputs(address, input.clone(), 100_000);
                            assert_matches_node(spec, config.as_ref(), &call);
                        }
                    }
                }
            }
        }

        fn devnet_env(spec: OpSpecId) -> alloy_evm::EvmEnv<OpSpecId> {
            let mut cfg = CfgEnv::new_with_spec(spec);
            cfg.chain_id = XLAYER_DEVNET_CHAIN_ID;
            alloy_evm::EvmEnv::new(cfg, BlockEnv { gas_limit: 30_000_000, ..Default::default() })
        }

        /// The zkVM factory loads the same chain context (XLayerConfig snapshot) and precompile
        /// set as the node's `OpEvmFactory`.
        #[test]
        fn factory_matches_node_chain_context_and_precompiles() {
            let enabled_word =
                U256::from(1u8) << FEATURE_CONFIG_ENABLED | U256::from(1u8) << FEATURE_ML_DSA;
            let mut configured = InMemoryDB::default();
            configured
                .insert_account_storage(
                    XLAYER_CONFIG_STATE,
                    U256::from_be_bytes(keccak256(FEATURE_WORDS_LABEL).0),
                    enabled_word,
                )
                .unwrap();

            for (db, chain_id, expect_ml, expect_slh) in [
                // Config not enabled: legacy defaults, which include both PQ precompiles.
                (InMemoryDB::default(), XLAYER_DEVNET_CHAIN_ID, true, true),
                // Config enabled with only ML-DSA.
                (configured, XLAYER_DEVNET_CHAIN_ID, true, false),
                // Not an X Layer chain: OP baseline only.
                (InMemoryDB::default(), 10, false, false),
            ] {
                let mut env = devnet_env(OpSpecId::KARST);
                env.cfg_env.chain_id = chain_id;

                let node = OpEvmFactory::<OpTx>::default().create_evm(db.clone(), env.clone());
                let factory = ZkvmOpEvmFactory::new();
                for zkvm in [
                    factory.create_evm(db.clone(), env.clone()),
                    factory.create_evm_with_inspector(db, env, revm::inspector::NoOpInspector {}),
                ] {
                    assert_eq!(zkvm.ctx().chain, node.ctx().chain, "{chain_id}");
                    let node_precompiles = Evm::precompiles(&node);
                    let zkvm_precompiles = &Evm::precompiles(&zkvm).inner;
                    assert_eq!(
                        zkvm_precompiles.addresses().collect::<Vec<_>>(),
                        node_precompiles.addresses().collect::<Vec<_>>(),
                        "{chain_id}"
                    );
                    assert_eq!(zkvm_precompiles.get(&ML_DSA).is_some(), expect_ml, "{chain_id}");
                    assert_eq!(zkvm_precompiles.get(&SLH_DSA).is_some(), expect_slh, "{chain_id}");
                }
            }
        }

        /// A database whose every read fails, standing in for a witness that lacks the
        /// XLayerConfig state.
        #[derive(Debug)]
        struct FailingDb;

        #[derive(Debug)]
        struct TestDbError;

        impl core::fmt::Display for TestDbError {
            fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
                f.write_str("injected config database failure")
            }
        }

        impl core::error::Error for TestDbError {}
        impl revm::database::DBErrorMarker for TestDbError {}

        impl revm::Database for FailingDb {
            type Error = TestDbError;

            fn basic(
                &mut self,
                _: Address,
            ) -> Result<Option<revm::state::AccountInfo>, Self::Error> {
                Err(TestDbError)
            }

            fn code_by_hash(
                &mut self,
                _: alloy_primitives::B256,
            ) -> Result<revm::state::Bytecode, Self::Error> {
                Err(TestDbError)
            }

            fn storage(&mut self, _: Address, _: U256) -> Result<U256, Self::Error> {
                Err(TestDbError)
            }

            fn block_hash(&mut self, _: u64) -> Result<alloy_primitives::B256, Self::Error> {
                Err(TestDbError)
            }
        }

        /// The node silently drops the config when the database read fails; the proof program
        /// must not, since the prover controls which preimages the witness contains.
        #[test]
        fn node_drops_xlayer_config_when_database_read_fails() {
            let node =
                OpEvmFactory::<OpTx>::default().create_evm(FailingDb, devnet_env(OpSpecId::KARST));
            assert_eq!(node.ctx().chain.xlayer_config, None);
        }

        #[test]
        #[should_panic(expected = "failed to read the XLayerConfig snapshot from state")]
        fn factory_aborts_when_xlayer_config_database_read_fails() {
            ZkvmOpEvmFactory::new().create_evm(FailingDb, devnet_env(OpSpecId::KARST));
        }

        #[test]
        #[should_panic(expected = "failed to read the XLayerConfig snapshot from state")]
        fn factory_with_inspector_aborts_when_xlayer_config_database_read_fails() {
            ZkvmOpEvmFactory::new().create_evm_with_inspector(
                FailingDb,
                devnet_env(OpSpecId::KARST),
                revm::inspector::NoOpInspector {},
            );
        }

        /// Outside X Layer the node never reads the config, so the factory never re-reads it and
        /// keeps the node's default chain context.
        #[test]
        fn factory_does_not_read_xlayer_config_on_other_chains() {
            let mut env = devnet_env(OpSpecId::KARST);
            env.cfg_env.chain_id = 10;
            let node = OpEvmFactory::<OpTx>::default().create_evm(FailingDb, env.clone());
            let zkvm = ZkvmOpEvmFactory::new().create_evm(FailingDb, env);
            assert_eq!(zkvm.ctx().chain, node.ctx().chain);
        }

        /// Malformed config data is part of the state: the node and the proof program both fall
        /// back to "no config" and agree.
        #[test]
        fn factory_matches_node_for_malformed_xlayer_config() {
            use op_revm::xlayer_config::FEATURE_CONFIG_WORD_COUNT_LABEL;

            // A word count that does not fit in `usize` is `InvalidFeatureData`.
            let mut db = InMemoryDB::default();
            db.insert_account_storage(
                XLAYER_CONFIG_STATE,
                U256::from_be_bytes(keccak256(FEATURE_CONFIG_WORD_COUNT_LABEL).0),
                U256::MAX,
            )
            .unwrap();

            let env = devnet_env(OpSpecId::KARST);
            let node = OpEvmFactory::<OpTx>::default().create_evm(db.clone(), env.clone());
            assert_eq!(node.ctx().chain.xlayer_config, None);

            let factory = ZkvmOpEvmFactory::new();
            for zkvm in [
                factory.create_evm(db.clone(), env.clone()),
                factory.create_evm_with_inspector(db, env, revm::inspector::NoOpInspector {}),
            ] {
                assert_eq!(zkvm.ctx().chain, node.ctx().chain);
                let precompiles = &Evm::precompiles(&zkvm).inner;
                assert!(precompiles.get(&ML_DSA).is_none());
                assert!(precompiles.get(&SLH_DSA).is_none());
            }
        }
    }
}

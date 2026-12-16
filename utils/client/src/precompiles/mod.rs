//! Cycle tracking for the node's `XLayerPrecompiles` set in the zkVM.
//!
//! The proof program executes the node's precompile map as is (see [`ZkvmOpEvmFactory`]); this
//! module only wraps the tracked precompiles with cycle-tracker reports.

use alloy_evm::precompiles::{DynPrecompile, Precompile, PrecompileInput, PrecompilesMap};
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

/// Wraps every tracked precompile in `precompiles` with cycle-tracker reports.
///
/// The wrapper keeps the precompile's ID and caching behavior and returns its result unchanged,
/// so the map still executes exactly as the node's.
fn track_precompile_cycles(precompiles: &mut PrecompilesMap) {
    precompiles.map_precompiles(|_, precompile| {
        let Some(name) = get_precompile_tracker_name(precompile.precompile_id()) else {
            return precompile;
        };
        let id = precompile.precompile_id().clone();
        let cacheable = precompile.supports_caching();
        let tracked = move |input: PrecompileInput<'_>| {
            #[cfg(target_os = "zkvm")]
            println!("cycle-tracker-report-start: {}{name}", cycle_tracker::PREFIX);
            let result = precompile.call(input);
            #[cfg(target_os = "zkvm")]
            println!("cycle-tracker-report-end: {}{name}", cycle_tracker::PREFIX);
            #[cfg(not(target_os = "zkvm"))]
            let _ = name;
            result
        };
        if cacheable {
            DynPrecompile::new(id, tracked)
        } else {
            DynPrecompile::new_stateful(id, tracked)
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec::Vec;
    use alloy_op_evm::XLayerPrecompiles;
    use alloy_primitives::{address, hex, Address, Bytes, B256, U256};
    use op_revm::{
        precompiles::OpPrecompiles,
        xlayer_config::{
            FeatureConfig, XLayerConfigSnapshot, FEATURE_ECRECOVER_POLICY, FEATURE_ML_DSA,
            FEATURE_SLH_DSA,
        },
        xlayer_eoa_policy::{
            eoa_sign_disabled_key, ENABLED_SLOT, XLAYER_DEVNET_EOA_POLICY_CONTRACT,
        },
        DefaultOp as _, OpContext, OpSpecId,
    };
    use revm::{
        bytecode::Bytecode,
        database::InMemoryDB,
        handler::PrecompileProvider,
        interpreter::{CallInput, CallInputs, CallScheme, CallValue, InterpreterResult},
        Context,
    };
    use revm_precompile::{bn254, kzg_point_evaluation, secp256k1, secp256r1};

    type TestContext = OpContext<InMemoryDB>;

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

    // Compile-time guard: a new `OpSpecId` variant must be added to `ALL_OP_SPECS`. The
    // exhaustive match here will fail to compile until the new variant is wired in.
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

    /// alloy-op-evm `ML_DSA_PRECOMPILE_ADDRESS` (crate-private there).
    pub(super) const ML_DSA: Address = address!("0x786c617965720000000000000000000000000100");
    /// alloy-op-evm `SLH_DSA_PRECOMPILE_ADDRESS` (crate-private there).
    pub(super) const SLH_DSA: Address = address!("0x786c617965720000000000000000000000000101");

    /// Creates a [`CallInputs`] with `bytecode_address` set to the given address and
    /// `target_address` set to zero, simulating a DELEGATECALL scenario.
    fn create_call_inputs(address: Address, input: Bytes, gas_limit: u64) -> CallInputs {
        CallInputs {
            input: CallInput::Bytes(input),
            gas_limit,
            bytecode_address: address,
            target_address: Address::ZERO,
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

    fn create_test_context(db: InMemoryDB) -> TestContext {
        Context::op().with_db(db)
    }

    fn config(bits: &[usize]) -> XLayerConfigSnapshot {
        let flags = bits.iter().fold(U256::ZERO, |flags, bit| flags | (U256::from(1u8) << *bit));
        XLayerConfigSnapshot { feature_flags: flags, ..Default::default() }
    }

    /// Configs covering no snapshot, an empty snapshot, and every X Layer precompile enabled,
    /// including the stateful ecrecover policy (which needs a policy contract address).
    fn test_configs() -> [Option<XLayerConfigSnapshot>; 3] {
        let mut all = config(&[FEATURE_ML_DSA, FEATURE_SLH_DSA, FEATURE_ECRECOVER_POLICY]);
        all.feature_configs = alloc::vec![FeatureConfig {
            id: FEATURE_ECRECOVER_POLICY,
            config_values: alloc::vec![XLAYER_DEVNET_EOA_POLICY_CONTRACT.into_word()],
        }];
        [None, Some(config(&[])), Some(all)]
    }

    /// The test config with the ecrecover policy replaces ecrecover with a stateful precompile,
    /// so the tests below cover a tracked stateful precompile.
    #[test]
    fn test_configs_cover_stateful_tracked_precompile() {
        let all = test_configs()[2].clone();
        let node = XLayerPrecompiles::new(OpSpecId::KARST, all.as_ref()).into_inner();
        let ecrecover = node.get(secp256k1::ECRECOVER.address()).expect("ecrecover");
        assert!(get_precompile_tracker_name(ecrecover.precompile_id()).is_some());
        assert!(!ecrecover.supports_caching(), "policy ecrecover must be stateful");
    }

    /// The node's `XLayerPrecompiles` map for `(spec, config)` and the same map with cycle
    /// tracking applied.
    fn node_and_tracked(
        spec: OpSpecId,
        config: Option<&XLayerConfigSnapshot>,
    ) -> (PrecompilesMap, PrecompilesMap) {
        let node = XLayerPrecompiles::new(spec, config).into_inner();
        let mut tracked = node.clone();
        track_precompile_cycles(&mut tracked);
        (node, tracked)
    }

    pub(super) fn sorted_addresses(precompiles: &PrecompilesMap) -> Vec<Address> {
        let mut addresses: Vec<_> = precompiles.addresses().copied().collect();
        addresses.sort();
        addresses
    }

    /// Runs `call` through the node's map and the tracked map built from the same
    /// `(spec, config)`, each against its own copy of `db`, and asserts identical results.
    fn assert_matches_node_with_db(
        spec: OpSpecId,
        config: Option<&XLayerConfigSnapshot>,
        call: &CallInputs,
        db: &InMemoryDB,
    ) -> Option<InterpreterResult> {
        let (mut node, mut tracked) = node_and_tracked(spec, config);
        let node_result = node.run(&mut create_test_context(db.clone()), call);
        let tracked_result = tracked.run(&mut create_test_context(db.clone()), call);
        assert_eq!(tracked_result, node_result, "{spec:?} at {:?}", call.bytecode_address);
        tracked_result.expect("precompile call must not fail fatally")
    }

    fn assert_matches_node(
        spec: OpSpecId,
        config: Option<&XLayerConfigSnapshot>,
        call: &CallInputs,
    ) -> Option<InterpreterResult> {
        assert_matches_node_with_db(spec, config, call, &InMemoryDB::default())
    }

    fn last_byte(result: &InterpreterResult) -> u8 {
        assert_eq!(result.output.len(), 32, "{result:?}");
        result.output[31]
    }

    // ===== Cycle tracking keeps the node's precompile map =====

    /// Tracking keeps every precompile of the node's map at its address, with the same ID and
    /// caching behavior (the stateful X Layer precompiles stay non-cacheable).
    #[test]
    fn tracking_keeps_node_precompiles() {
        for spec in ALL_OP_SPECS {
            for config in test_configs() {
                let (node, tracked) = node_and_tracked(spec, config.as_ref());
                assert_eq!(sorted_addresses(&tracked), sorted_addresses(&node), "{spec:?}");

                for address in sorted_addresses(&node) {
                    let node_precompile = node.get(&address).expect("node address");
                    let tracked_precompile = tracked.get(&address).expect("tracked address");
                    assert_eq!(
                        tracked_precompile.precompile_id(),
                        node_precompile.precompile_id(),
                        "{spec:?} at {address:?}",
                    );
                    assert_eq!(
                        tracked_precompile.supports_caching(),
                        node_precompile.supports_caching(),
                        "{spec:?} at {address:?}",
                    );
                }
            }
        }
    }

    /// Every precompile of the tracked map returns the node's result, for empty input, garbage
    /// input and zero gas.
    #[test]
    fn tracked_execution_matches_node() {
        let inputs = [
            (Bytes::new(), u64::MAX),
            (Bytes::new(), 0),
            (Bytes::from(vec![0u8; 128]), 100_000),
            (Bytes::from(vec![0x42u8; 68]), 100_000),
        ];
        for spec in ALL_OP_SPECS {
            for config in test_configs() {
                let (node, _) = node_and_tracked(spec, config.as_ref());
                for address in sorted_addresses(&node) {
                    for (input, gas_limit) in &inputs {
                        let call = create_call_inputs(address, input.clone(), *gas_limit);
                        assert!(assert_matches_node(spec, config.as_ref(), &call).is_some());
                    }
                }
            }
        }
    }

    /// A call to an address outside the map is not a precompile call.
    #[test]
    fn tracked_map_ignores_non_precompile_addresses() {
        let call = create_call_inputs(Address::repeat_byte(0xff), Bytes::new(), u64::MAX);
        assert!(assert_matches_node(OpSpecId::KARST, None, &call).is_none());
    }

    #[test]
    fn ml_dsa_matches_node() {
        use libcrux_ml_dsa::ml_dsa_65::portable;

        fn ml_dsa_input(message: &[u8], tamper: bool) -> Bytes {
            let key_pair = portable::generate_key_pair([42; 32]);
            let signature = portable::sign(&key_pair.signing_key, message, &[], [0; 32]).unwrap();
            let mut input = Vec::new();
            input.extend_from_slice(key_pair.verification_key.as_slice());
            input.extend_from_slice(signature.as_slice());
            input.extend_from_slice(message);
            if tamper {
                *input.last_mut().unwrap() ^= 1;
            }
            input.into()
        }

        let enabled = config(&[FEATURE_ML_DSA]);
        let message = [0x5a; 32];
        for spec in [OpSpecId::JOVIAN, OpSpecId::KARST] {
            let call = create_call_inputs(ML_DSA, ml_dsa_input(&message, false), 100_000);
            let result = assert_matches_node(spec, Some(&enabled), &call).unwrap();
            assert_eq!(last_byte(&result), 1, "valid signature");

            let call = create_call_inputs(ML_DSA, ml_dsa_input(&message, true), 100_000);
            let result = assert_matches_node(spec, Some(&enabled), &call).unwrap();
            assert_eq!(last_byte(&result), 0, "tampered message");

            let call = create_call_inputs(ML_DSA, ml_dsa_input(&message, false), 1_000);
            let result = assert_matches_node(spec, Some(&enabled), &call).unwrap();
            assert!(result.result.is_halt(), "out of gas: {result:?}");
        }
    }

    #[test]
    fn slh_dsa_matches_node() {
        const SLH_DSA_INPUT_LEN: usize = 32 + 32 + 7856;

        let enabled = config(&[FEATURE_SLH_DSA]);
        for spec in [OpSpecId::JOVIAN, OpSpecId::KARST] {
            // Well-formed length but an invalid signature: runs the full verifier, returns 0.
            let call =
                create_call_inputs(SLH_DSA, Bytes::from(vec![0x11; SLH_DSA_INPUT_LEN]), 1_000_000);
            let result = assert_matches_node(spec, Some(&enabled), &call).unwrap();
            assert_eq!(last_byte(&result), 0);

            let call =
                create_call_inputs(SLH_DSA, Bytes::from(vec![0x11; SLH_DSA_INPUT_LEN]), 1_000);
            let result = assert_matches_node(spec, Some(&enabled), &call).unwrap();
            assert!(result.result.is_halt(), "out of gas: {result:?}");
        }
    }

    /// The tracked ecrecover policy (a stateful precompile) reads the policy contract's storage
    /// through `EvmInternals` exactly as on the node: it recovers the signer when the signer is
    /// allowed and reverts when the policy disables it.
    #[test]
    fn ecrecover_policy_matches_node() {
        // Valid ecrecover input from alloy-op-evm's policy tests.
        let input = Bytes::from(hex!(
            "0000000000000000000000000000000000000000000000000000000000000001000000000000000000000000000000000000000000000000000000000000001ba3eb8a3051b84c92c81278bac5dc78fd5e2ac6a81052422e66857cce4f8db5ed1fb707adf6fffd4da49a83cd6b99708ef135fda19abb51a38afc6c8aa7d03216"
        ));
        let ecrecover = *secp256k1::ECRECOVER.address();
        let mut call = create_call_inputs(ecrecover, input, 100_000);
        call.target_address = ecrecover;
        let config = test_configs()[2].clone();

        for spec in [OpSpecId::JOVIAN, OpSpecId::KARST] {
            // Policy not enabled in state: the signer is recovered.
            let result =
                assert_matches_node_with_db(spec, config.as_ref(), &call, &InMemoryDB::default())
                    .expect("ecrecover is a precompile");
            assert!(result.result.is_ok(), "{result:?}");
            assert_eq!(result.output.len(), 32, "{result:?}");
            let signer = Address::from_slice(&result.output[12..]);

            // Policy enabled and the signer disabled: the call reverts.
            let mut db = InMemoryDB::default();
            for key in [ENABLED_SLOT, eoa_sign_disabled_key(signer)] {
                db.insert_account_storage(XLAYER_DEVNET_EOA_POLICY_CONTRACT, key.into(), U256::ONE)
                    .unwrap();
            }
            let result = assert_matches_node_with_db(spec, config.as_ref(), &call, &db)
                .expect("ecrecover is a precompile");
            assert!(result.result.is_revert(), "{result:?}");
            assert!(result.output.is_empty(), "{result:?}");
        }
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
}

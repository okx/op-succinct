//! [`EvmFactory`] implementation for the EVM in the ZKVM environment.

use super::track_precompile_cycles;
use alloy_evm::{precompiles::PrecompilesMap, Database, Evm, EvmEnv, EvmFactory};
use alloy_op_evm::{
    post_exec::{
        PostExecEvm, PostExecEvmFactoryHooks, PostExecExecutedTx, PostExecTxContext, WarmingState,
    },
    OpEvmContext, OpEvmFactory, OpTx, OpTxError,
};
use op_revm::{xlayer_config::XLayerConfigSnapshot, OpHaltReason, OpSpecId};
use revm::{
    context::{result::EVMError, BlockEnv, DBErrorMarker},
    inspector::NoOpInspector,
    Inspector,
};

/// The node's EVM factory, which the zkVM factory delegates to.
type NodeEvmFactory = OpEvmFactory<OpTx>;

/// Factory producing the node's EVMs for the zkVM.
///
/// The node's [`OpEvmFactory`] builds the EVM (chain context, XLayerConfig snapshot and
/// `XLayerPrecompiles` set); the zkVM factory only wraps the tracked precompiles with
/// cycle-tracker reports.
#[derive(Debug, Clone)]
pub struct ZkvmOpEvmFactory {}

impl ZkvmOpEvmFactory {
    /// Creates a new [`ZkvmOpEvmFactory`].
    pub fn new() -> Self {
        Self {}
    }
}

impl Default for ZkvmOpEvmFactory {
    fn default() -> Self {
        Self::new()
    }
}

/// Bridges `ZkvmOpEvmFactory` into the `PostExecEvmFactoryAdapter` path used by kona's
/// `KonaExecutor`. Delegates to the `PostExecEvm` methods on the concrete `OpEvm`.
impl PostExecEvmFactoryHooks for ZkvmOpEvmFactory {
    fn xlayer_config<DB, I>(evm: &Self::Evm<DB, I>) -> Option<XLayerConfigSnapshot>
    where
        DB: alloy_evm::Database,
        I: revm::Inspector<Self::Context<DB>>,
    {
        PostExecEvm::xlayer_config(evm)
    }

    fn begin_post_exec_tx<DB, I>(evm: &mut Self::Evm<DB, I>, ctx: PostExecTxContext)
    where
        DB: alloy_evm::Database,
        I: revm::Inspector<Self::Context<DB>>,
    {
        evm.begin_post_exec_tx(ctx);
    }

    fn take_last_post_exec_tx_result<DB, I>(evm: &mut Self::Evm<DB, I>) -> PostExecExecutedTx
    where
        DB: alloy_evm::Database,
        I: revm::Inspector<Self::Context<DB>>,
    {
        evm.take_last_post_exec_tx_result()
    }

    fn warming_state<DB, I>(evm: &Self::Evm<DB, I>) -> WarmingState
    where
        DB: alloy_evm::Database,
        I: revm::Inspector<Self::Context<DB>>,
    {
        evm.warming_state()
    }

    fn seed_warming_state<DB, I>(evm: &mut Self::Evm<DB, I>, state: WarmingState)
    where
        DB: alloy_evm::Database,
        I: revm::Inspector<Self::Context<DB>>,
    {
        evm.seed_warming_state(state);
    }
}

impl EvmFactory for ZkvmOpEvmFactory {
    type Evm<DB: Database, I: Inspector<OpEvmContext<DB>>> =
        <NodeEvmFactory as EvmFactory>::Evm<DB, I>;
    type Context<DB: Database> = OpEvmContext<DB>;
    type Tx = OpTx;
    type Error<DBError: DBErrorMarker> = EVMError<DBError, OpTxError>;
    type HaltReason = OpHaltReason;
    type Spec = OpSpecId;
    type BlockEnv = BlockEnv;
    type Precompiles = PrecompilesMap;

    fn create_evm<DB: Database>(
        &self,
        db: DB,
        input: EvmEnv<OpSpecId>,
    ) -> Self::Evm<DB, NoOpInspector> {
        let mut evm = NodeEvmFactory::default().create_evm(db, input);
        track_precompile_cycles(evm.precompiles_mut());
        evm
    }

    fn create_evm_with_inspector<DB: Database, I: Inspector<OpEvmContext<DB>>>(
        &self,
        db: DB,
        input: EvmEnv<OpSpecId>,
        inspector: I,
    ) -> Self::Evm<DB, I> {
        let mut evm = NodeEvmFactory::default().create_evm_with_inspector(db, input, inspector);
        track_precompile_cycles(evm.precompiles_mut());
        evm
    }
}

#[cfg(test)]
mod tests {
    use super::{
        super::tests::{sorted_addresses, ML_DSA, SLH_DSA},
        *,
    };
    use alloc::vec::Vec;
    use alloy_primitives::{Address, B256, U256};
    use op_revm::xlayer_config::{
        record_storage, ConfigRecord, RecordSlots, FEATURE_CONFIG_ENABLED, FEATURE_ML_DSA,
        XLAYER_CONFIG_STATE, XLAYER_DEVNET_CHAIN_ID,
    };
    use revm::{
        context::CfgEnv,
        database::InMemoryDB,
        state::{AccountInfo, Bytecode},
    };

    fn env(chain_id: u64, block: u64) -> EvmEnv<OpSpecId> {
        let mut cfg = CfgEnv::new_with_spec(OpSpecId::KARST);
        cfg.chain_id = chain_id;
        EvmEnv::new(
            cfg,
            BlockEnv { number: U256::from(block), gas_limit: 30_000_000, ..Default::default() },
        )
    }

    /// A state whose `oldConfig` record enables the explicit config with only ML-DSA, effective
    /// from block 1.
    fn ml_dsa_only_config_db() -> InMemoryDB {
        let record = ConfigRecord {
            feature_flags: U256::from(1u8) << FEATURE_CONFIG_ENABLED |
                U256::from(1u8) << FEATURE_ML_DSA,
            feature_configs: Vec::new(),
            effective_block: U256::from(1),
        };
        let mut db = InMemoryDB::default();
        for (slot, value) in record_storage(RecordSlots::old_config(), &record) {
            db.insert_account_storage(XLAYER_CONFIG_STATE, slot, value).unwrap();
        }
        db
    }

    /// The zkVM factory builds the node's EVM: the same chain context (XLayerConfig snapshot),
    /// the same `xlayer_config` post-exec hook result, and the same precompile set.
    #[test]
    fn factory_matches_node_evm() {
        for (db, env, expect_ml, expect_slh) in [
            // No config record: devnet legacy defaults, which include both PQ precompiles.
            (InMemoryDB::default(), env(XLAYER_DEVNET_CHAIN_ID, 1), true, true),
            // Explicit config enabling only ML-DSA.
            (ml_dsa_only_config_db(), env(XLAYER_DEVNET_CHAIN_ID, 1), true, false),
            // Not an X Layer chain: OP baseline only.
            (InMemoryDB::default(), env(10, 1), false, false),
        ] {
            let chain_id = env.cfg_env.chain_id;
            let node = NodeEvmFactory::default().create_evm(db.clone(), env.clone());
            let factory = ZkvmOpEvmFactory::new();
            for zkvm in [
                factory.create_evm(db.clone(), env.clone()),
                factory.create_evm_with_inspector(db.clone(), env.clone(), NoOpInspector {}),
            ] {
                assert_eq!(zkvm.ctx().chain, node.ctx().chain, "{chain_id}");
                assert_eq!(
                    <ZkvmOpEvmFactory as PostExecEvmFactoryHooks>::xlayer_config(&zkvm),
                    <NodeEvmFactory as PostExecEvmFactoryHooks>::xlayer_config(&node),
                    "{chain_id}"
                );
                let precompiles = Evm::precompiles(&zkvm);
                assert_eq!(
                    sorted_addresses(precompiles),
                    sorted_addresses(Evm::precompiles(&node)),
                    "{chain_id}"
                );
                assert_eq!(precompiles.get(&ML_DSA).is_some(), expect_ml, "{chain_id}");
                assert_eq!(precompiles.get(&SLH_DSA).is_some(), expect_slh, "{chain_id}");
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
            f.write_str("injected database failure")
        }
    }

    impl core::error::Error for TestDbError {}
    impl DBErrorMarker for TestDbError {}

    impl revm::Database for FailingDb {
        type Error = TestDbError;

        fn basic(&mut self, _: Address) -> Result<Option<AccountInfo>, Self::Error> {
            Err(TestDbError)
        }

        fn code_by_hash(&mut self, _: B256) -> Result<Bytecode, Self::Error> {
            Err(TestDbError)
        }

        fn storage(&mut self, _: Address, _: U256) -> Result<U256, Self::Error> {
            Err(TestDbError)
        }

        fn block_hash(&mut self, _: u64) -> Result<B256, Self::Error> {
            Err(TestDbError)
        }
    }

    /// When the XLayerConfig state cannot be read (e.g. the witness withholds it), the EVM
    /// rejects every transaction, as on the node, so a prover cannot pick the execution rules
    /// by withholding state.
    #[test]
    fn factory_rejects_transactions_when_xlayer_config_read_fails() {
        let env = env(XLAYER_DEVNET_CHAIN_ID, 1);
        let factory = ZkvmOpEvmFactory::new();
        let mut evms = [
            factory.create_evm(FailingDb, env.clone()),
            factory.create_evm_with_inspector(FailingDb, env, NoOpInspector {}),
        ];
        for evm in &mut evms {
            assert_eq!(evm.ctx().chain.xlayer_config, None);
            let result = evm.transact_raw(OpTx::default());
            assert!(
                matches!(&result, Err(EVMError::Custom(msg)) if msg == "XLayer config state read failed"),
                "{result:?}"
            );
        }
    }
}

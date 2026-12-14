//! [`EvmFactory`] implementation for the EVM in the ZKVM environment.

use super::OpZkvmPrecompiles;
use alloy_evm::{Database, EvmEnv, EvmFactory};
use alloy_op_evm::{
    post_exec::{
        PostExecEvm, PostExecEvmFactoryHooks, PostExecExecutedTx, PostExecTxContext, WarmingState,
    },
    OpEvm, OpEvmContext, OpTx, OpTxError,
};
use alloy_primitives::U256;
use op_revm::{
    xlayer_config::{
        read_config_snapshot, XLayerConfigSnapshot, FEATURE_CONFIG_ENABLED, LEGACY_FEATURE_BITS,
    },
    xlayer_eoa_policy::{XLAYER_DEVNET_CHAIN_ID, XLAYER_MAINNET_CHAIN_ID, XLAYER_TESTNET_CHAIN_ID},
    L1BlockInfo, OpBuilder, OpHaltReason, OpSpecId, OpTransaction,
};
use revm::{
    context::{result::EVMError, BlockEnv, CfgEnv, DBErrorMarker},
    inspector::NoOpInspector,
    Context, Inspector, MainContext,
};

/// Loads the block-scoped `XLayer` chain context exactly as the node's `OpEvmFactory` does
/// (`load_xlayer_evm_config` in alloy-op-evm): X Layer chains read the `XLayerConfig` snapshot from
/// state, falling back to the legacy feature bits while the config is not enabled; a failed read
/// leaves the snapshot unset, which makes every transaction fail as on the node. Other chains keep
/// the default context.
///
/// Keep in sync with alloy-op-evm when bumping the okx/optimism dependency: the proof program must
/// build the same chain context and precompile set as the node, or blocks that use an X Layer
/// precompile replay to a different output root.
pub(crate) fn load_xlayer_evm_config<DB: Database>(db: &mut DB, chain_id: u64) -> L1BlockInfo {
    let mut chain = L1BlockInfo::default();
    if !matches!(
        chain_id,
        XLAYER_DEVNET_CHAIN_ID | XLAYER_TESTNET_CHAIN_ID | XLAYER_MAINNET_CHAIN_ID
    ) {
        return chain;
    }

    let mut snapshot = match read_config_snapshot(db) {
        Ok(snapshot) => snapshot,
        Err(_) => {
            chain.xlayer_config = None;
            return chain;
        }
    };

    if !snapshot.feature_enabled(FEATURE_CONFIG_ENABLED).0 {
        snapshot.feature_words = alloc::vec![U256::from(LEGACY_FEATURE_BITS)];
    }

    chain.xlayer_config = Some(snapshot);
    chain
}

/// Factory producing [`OpEvm`]s for the zkVM: the node's chain context and `XLayer` precompile
/// set, with cycle tracking around precompile calls.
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
    type Evm<DB: Database, I: Inspector<OpEvmContext<DB>>> = OpEvm<DB, I, OpZkvmPrecompiles>;
    type Context<DB: Database> = OpEvmContext<DB>;
    type Tx = OpTx;
    type Error<DBError: DBErrorMarker> = EVMError<DBError, OpTxError>;
    type HaltReason = OpHaltReason;
    type Spec = OpSpecId;
    type BlockEnv = BlockEnv;
    type Precompiles = OpZkvmPrecompiles;

    fn create_evm<DB: Database>(
        &self,
        mut db: DB,
        input: EvmEnv<OpSpecId>,
    ) -> Self::Evm<DB, NoOpInspector> {
        let spec_id = input.cfg_env.spec;
        let chain = load_xlayer_evm_config(&mut db, input.cfg_env.chain_id);
        let precompiles = OpZkvmPrecompiles::new(spec_id, chain.xlayer_config.as_ref());
        OpEvm::new(
            Context::mainnet()
                .with_tx(OpTx(OpTransaction::builder().build_fill()))
                .with_cfg(CfgEnv::new_with_spec(OpSpecId::BEDROCK))
                .with_chain(chain)
                .with_db(db)
                .with_block(input.block_env)
                .with_cfg(input.cfg_env)
                .build_op_with_inspector(NoOpInspector {})
                .with_precompiles(precompiles),
            false,
        )
    }

    fn create_evm_with_inspector<DB: Database, I: Inspector<OpEvmContext<DB>>>(
        &self,
        mut db: DB,
        input: EvmEnv<OpSpecId>,
        inspector: I,
    ) -> Self::Evm<DB, I> {
        let spec_id = input.cfg_env.spec;
        let chain = load_xlayer_evm_config(&mut db, input.cfg_env.chain_id);
        let precompiles = OpZkvmPrecompiles::new(spec_id, chain.xlayer_config.as_ref());
        OpEvm::new(
            Context::mainnet()
                .with_tx(OpTx(OpTransaction::builder().build_fill()))
                .with_cfg(CfgEnv::new_with_spec(OpSpecId::BEDROCK))
                .with_chain(chain)
                .with_db(db)
                .with_block(input.block_env)
                .with_cfg(input.cfg_env)
                .build_op_with_inspector(inspector)
                .with_precompiles(precompiles),
            true,
        )
    }
}

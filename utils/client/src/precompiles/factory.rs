//! [`EvmFactory`] implementation for the EVM in the ZKVM environment.

use super::OpZkvmPrecompiles;
use alloy_evm::{Database, Evm, EvmEnv, EvmFactory};
use alloy_op_evm::{
    post_exec::{
        PostExecEvm, PostExecEvmFactoryHooks, PostExecExecutedTx, PostExecTxContext, WarmingState,
    },
    OpEvm, OpEvmContext, OpEvmFactory, OpTx, OpTxError,
};
use op_revm::{
    xlayer_config::XLayerConfigSnapshot, L1BlockInfo, OpBuilder, OpHaltReason, OpSpecId,
    OpTransaction,
};
use revm::{
    context::{result::EVMError, BlockEnv, CfgEnv, DBErrorMarker},
    inspector::NoOpInspector,
    Context, Inspector, MainContext,
};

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

// Run the node factory to inherit its chain context loading. This builds an extra node EVM
// on each EVM creation, with unmeasured overhead.
fn load_node_chain_context<DB: Database>(db: DB, input: &EvmEnv<OpSpecId>) -> (DB, L1BlockInfo) {
    let node_evm = OpEvmFactory::<OpTx>::default().create_evm(db, input.clone());
    let chain = node_evm.ctx().chain.clone();
    let (db, _) = node_evm.finish();
    (db, chain)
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
        db: DB,
        input: EvmEnv<OpSpecId>,
    ) -> Self::Evm<DB, NoOpInspector> {
        let spec_id = input.cfg_env.spec;
        let (db, chain) = load_node_chain_context(db, &input);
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
        db: DB,
        input: EvmEnv<OpSpecId>,
        inspector: I,
    ) -> Self::Evm<DB, I> {
        let spec_id = input.cfg_env.spec;
        let (db, chain) = load_node_chain_context(db, &input);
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

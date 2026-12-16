---
name: "precompile-correctness"
description: "zkVM precompile correctness pitfalls — gas accounting, status classification, proof/L1 parity"
---
# Precompile Correctness Pitfalls

## Do Not Reimplement the Node's Precompile Execution

[Pitfall] `utils/client/src/precompiles/`: the proof program must execute precompiles exactly as the node. A copied `PrecompileProvider::run` (the former `OpZkvmPrecompiles`) drifted from the node's `PrecompilesMap::run`: it set a top-level precompile error context and mapped fatal errors differently, and every revm / alloy-evm bump required a manual re-sync. Correct approach: `ZkvmOpEvmFactory` builds the EVM with the node's `OpEvmFactory` and only wraps the tracked precompiles via `PrecompilesMap::map_precompiles` (`track_precompile_cycles`). The wrapper must keep the precompile ID and its caching behavior (stateful precompiles such as the XLayer ecrecover policy stay non-cacheable) and return the result unchanged; `tracking_keeps_node_precompiles` and `tracked_execution_matches_node` pin this against the node's map.
- **Module**: `utils/client/src/precompiles/mod.rs`, `utils/client/src/precompiles/factory.rs`
- **Date**: 2026-12-16
- **Hit count**: 2

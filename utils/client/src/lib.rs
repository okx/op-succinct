pub mod boot;
pub use boot::AGGREGATION_OUTPUTS_SIZE;

mod oracle;
pub use oracle::BlobStore;

pub mod precompiles;

pub mod types;

extern crate alloc;

// Linked only to enable libcrux-sha3's SP1 Keccak syscall (`sp1-keccak` feature).
#[cfg(feature = "sp1-keccak")]
use libcrux_sha3 as _;

pub mod client;

pub mod witness;

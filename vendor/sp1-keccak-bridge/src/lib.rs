#![no_std]

#[cfg(target_os = "zkvm")]
#[inline]
pub fn permute(state: &mut [u64; 25]) {
    unsafe extern "C" {
        fn syscall_keccak_permute(state: *mut [u64; 25]);
    }
    // The reference guarantees an initialized and 8-byte-aligned state
    // with exclusive access for the duration of the in-place permutation.
    unsafe { syscall_keccak_permute(state) };
}

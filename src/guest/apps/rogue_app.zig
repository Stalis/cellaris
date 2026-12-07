//! Deliberately forbidden Wasm guest attempting to bypass Cellaris by importing WASI.
//! Used in tests to prove the Cellaris load-time verifier rejects non-Cellaris imports.
extern "wasi_snapshot_preview1" fn fd_write(fd: i32, iovs: i32, iovs_len: i32, nwritten: i32) callconv(.c) i32;

export fn _start() callconv(.c) i32 {
    return fd_write(1, 0, 0, 0);
}

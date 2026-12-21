//! Link options of the C library.

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    // A program may unload the library (PHP does) while a connection attempt still runs on its own
    // thread. The code then has to stay in memory.
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("linux") {
        println!("cargo:rustc-cdylib-link-arg=-Wl,-z,nodelete");
    }
}

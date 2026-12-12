use std::env;

fn main() {
    // This build script will locate binaryninjacore on your system
    // The binaryninja crate handles the linking automatically when using the git dependency

    // Set up any additional environment variables or build configuration if needed
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-env-changed=BINARYNINJADIR");
    println!("cargo:rerun-if-env-changed=BINJA_DIR");
    if let Ok(binja_path) = env::var("BINARYNINJADIR").or_else(|_| env::var("BINJA_DIR")) {
        println!("cargo:rustc-link-search=native={}", binja_path);
    }
}

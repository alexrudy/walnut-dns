use std::path::Path;

fn main() {
    println!("cargo::rerun-if-changed=build.rs");

    if std::env::var_os("CARGO_FEATURE_ADMIN").is_none() {
        return;
    }

    // Rebuild when files are added to or removed from the admin build.
    println!("cargo::rerun-if-changed=../admin/build");

    if !Path::new("../admin/build/index.html").exists() {
        println!(
            "cargo::error=the `admin` feature needs a built admin interface: \
             run `npm --prefix admin ci && npm --prefix admin run build`"
        );
    }
}

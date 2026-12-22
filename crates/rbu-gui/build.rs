fn main() {
    println!("cargo:rerun-if-changed=../../assets/rbu.ico");
    println!("cargo:rerun-if-changed=../../assets/rbu.exe.manifest");
    #[cfg(windows)]
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("windows") {
        embed_resources();
    }
}

#[cfg(windows)]
fn embed_resources() {
    winresource::WindowsResource::new()
        .set_icon("../../assets/rbu.ico")
        .set_manifest_file("../../assets/rbu.exe.manifest")
        .set("ProductName", "RBU - Rust Bulk Uninstaller")
        .set("FileDescription", "RBU - Rust Bulk Uninstaller")
        .set("CompanyName", "RBU contributors")
        .set("LegalCopyright", "Copyright (c) 2026 RBU contributors")
        .set("OriginalFilename", "rbu-gui.exe")
        .compile()
        .expect("compile Windows resources");
}

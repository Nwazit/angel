fn main() {
    // the two programs are embedded (gzip) from here; the package step fills payload/ before building
    println!("cargo:rerun-if-changed=payload/angel-engine.exe.gz");
    println!("cargo:rerun-if-changed=payload/angel-ui.exe.gz");
    println!("cargo:rerun-if-changed=angel.rc");
    println!("cargo:rerun-if-changed=angel-setup.manifest");
    println!("cargo:rerun-if-changed=star.ico");
    embed_resource::compile("angel.rc", embed_resource::NONE).manifest_optional().ok();
}

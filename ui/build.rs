fn main() {
    println!("cargo:rerun-if-changed=../../assets/logo/star.ico");
    println!("cargo:rerun-if-changed=angel.rc");
    embed_resource::compile("angel.rc", embed_resource::NONE).manifest_optional().ok();
}

//! Compiles the canonical CrossConnect Protobuf schema at build time.

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let proto_path = "../proto/crossconnect.proto";
    println!("cargo:rerun-if-changed={proto_path}");
    prost_build::Config::new().compile_protos(&[proto_path], &["../proto"])?;
    Ok(())
}

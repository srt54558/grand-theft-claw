fn main() -> Result<(), Box<dyn std::error::Error>> {
    println!("cargo:rerun-if-changed=../../proto/supervisor_middleware.proto");
    println!("cargo:rerun-if-changed=../../proto/extension.proto");
    tonic_build::configure()
        .build_server(true)
        .build_client(true)
        .compile_protos(
            &[
                "../../proto/supervisor_middleware.proto",
                "../../proto/extension.proto",
            ],
            &["../../proto"],
        )?;
    Ok(())
}

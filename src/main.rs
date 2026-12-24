const MAIN_STACK_BYTES: usize = 8 * 1024 * 1024;

fn main() -> std::process::ExitCode {
    // Windows defaults the main thread to a 1 MiB stack, which debug builds of
    // deeply nested async CLI subcommands can exceed; match Linux/macOS's 8 MiB.
    let handle = std::thread::Builder::new()
        .name("pipe-main".to_string())
        .stack_size(MAIN_STACK_BYTES)
        .spawn(|| {
            let rt = match tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .thread_stack_size(MAIN_STACK_BYTES)
                .on_thread_start(|| {
                    // Apply Linux SSBD to every worker thread spawned by Tokio (per-thread prctl).
                    let _ = pipe_edge::privacy::enable_process_speculation_hardening();
                })
                .build()
            {
                Ok(rt) => rt,
                Err(error) => {
                    eprintln!("failed to initialize async runtime: {error}");
                    return std::process::ExitCode::FAILURE;
                }
            };
            rt.block_on(async {
                pipe_pq::tls::install_default();
                match Box::pin(pipe::run_cli()).await {
                    Ok(()) => std::process::ExitCode::SUCCESS,
                    Err(error) => {
                        eprintln!("{}", pipe::error_message(&error));
                        std::process::ExitCode::from(pipe::exit_status(&error))
                    }
                }
            })
        });

    match handle {
        Ok(join) => match join.join() {
            Ok(code) => code,
            Err(payload) => std::panic::resume_unwind(payload),
        },
        Err(error) => {
            eprintln!("failed to spawn main thread: {error}");
            std::process::ExitCode::FAILURE
        }
    }
}

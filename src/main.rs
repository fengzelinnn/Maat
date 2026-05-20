use bpst::config::{DeploymentConfig, P2PSimConfig};

use bpst::monitoring::criterion::CriterionExportGuard;
use bpst::monitoring::run_metrics::RunMetricsExportGuard;
use bpst::utils::init_logging;

use bpst::simulation::{
    run_deployment, run_node_process_from_args, run_p2p_simulation, run_user_process_from_args,
};
use log::error;

fn main() {
    let _criterion_export_guard = CriterionExportGuard::from_env();
    let _run_metrics_guard = RunMetricsExportGuard::from_env();

    init_logging();

    let mut args = std::env::args();

    let _exe = args.next();

    if let Some(subcommand) = args.next() {
        match subcommand.as_str() {
            "node" => {
                run_node_process_from_args(args);

                return;
            }

            "user" => {
                run_user_process_from_args(args);

                return;
            }
            "deploy" => {
                let config_path = args.next().expect(
                    "missing config path argument, e.g.: bpst deploy ./deployment/config.json",
                );
                let deployment_config = match DeploymentConfig::from_path(&config_path) {
                    Ok(config) => config,
                    Err(err) => {
                        error!("failed to load deployment config {}: {}", config_path, err);
                        std::process::exit(1);
                    }
                };
                if let Err(err) = run_deployment(deployment_config) {
                    error!("deployment failed: {}", err);
                    std::process::exit(1);
                }
                return;
            }

            _ => {}
        }
    }

    let config = P2PSimConfig {
        num_nodes: 7,
        num_file_owners: 2,
        sim_duration_sec: 90000,
        chunk_size: 64,
        min_file_kb: 1,
        max_file_kb: 1,
        min_storage_nodes: 2,
        max_storage_nodes: 5,
        base_port: 62000,
        bobtail_k: 3,
        min_storage_kb: 128,
        max_storage_kb: 256,
        bid_wait_sec: 20,
        min_storage_rounds: 5,
        max_storage_rounds: 7,
    };

    run_p2p_simulation(config);
}

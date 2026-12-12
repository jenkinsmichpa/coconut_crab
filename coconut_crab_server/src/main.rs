use std::{future, io, net::SocketAddr, process::ExitCode, sync::Arc, time::Duration};

use anyhow::Context;
use axum::{
    Router,
    extract::OriginalUri,
    http::{HeaderMap, StatusCode, header},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use axum_server::{Handle, bind, bind_rustls, tls_rustls::RustlsConfig};
use hex::encode;
use purecrypto::rsa::BoxedRsaPrivateKey;
use rust_embed::RustEmbed;
use tokio::signal;
use tracing::{debug, error, info, warn};

mod config;
mod crypto;
mod extract;
mod handlers;
mod models;
mod time;

use coconut_crab_lib::{
    file::current_exe_dir,
    tls,
    web::{
        routes,
        server_tls::{tls_certificate, tls_private_key},
    },
};
use handlers::{announce_completion, download_sym_key, register, upload_sym_key};
use models::Victim;

static MIGRATIONS: toasty::migration::MigrationSet = toasty::embed_migrations!();

fn spawn_shutdown_signal(handle: Handle<SocketAddr>) {
    tokio::spawn(async move {
        let ctrl_c = async {
            if let Err(error) = signal::ctrl_c().await {
                error!(error = ?error, "failed to install Ctrl+C handler");
                future::pending::<()>().await;
            }
        };

        #[cfg(unix)]
        let terminate = async {
            match signal::unix::signal(signal::unix::SignalKind::terminate()) {
                Ok(mut handler) => {
                    handler.recv().await;
                }
                Err(error) => {
                    error!(error = ?error, "failed to install termination signal handler");
                    future::pending::<()>().await;
                }
            }
        };

        #[cfg(not(unix))]
        let terminate = future::pending::<()>();

        tokio::select! {
            () = ctrl_c => {},
            () = terminate => {},
        }

        info!("Received termination signal, starting graceful shutdown");
        handle.graceful_shutdown(Some(Duration::from_secs(30)));
    });
}

fn log_accept_error(addr: Option<&SocketAddr>, error: &io::Error) {
    warn!(?addr, error = ?error, "Failed to accept connection");
}

#[derive(Clone)]
pub(crate) struct AppState {
    db: toasty::Db,
    private_key: Arc<BoxedRsaPrivateKey>,
}

#[derive(RustEmbed)]
#[folder = "assets/public"]
struct AssetPublic;

#[derive(RustEmbed)]
#[folder = "assets/private"]
struct AssetPrivate;

fn embedded_asset(name: &str) -> anyhow::Result<Vec<u8>> {
    AssetPrivate::get(name)
        .map(|asset| asset.data.into_owned())
        .with_context(|| format!("embedded asset {name} is missing"))
}

fn if_none_match_matches(headers: &HeaderMap, etag: &str) -> bool {
    headers
        .get(header::IF_NONE_MATCH)
        .and_then(|value| value.to_str().ok())
        .is_some_and(|value| {
            value.split(',').map(str::trim).any(|candidate| {
                candidate == "*"
                    || candidate
                        .strip_prefix("W/")
                        .unwrap_or(candidate)
                        .trim_matches('"')
                        == etag
            })
        })
}

fn asset_response(path: &str, request_headers: &HeaderMap) -> Response {
    let Some(file) = AssetPublic::get(path) else {
        return StatusCode::NOT_FOUND.into_response();
    };

    let etag = encode(file.metadata.sha256_hash());
    if if_none_match_matches(request_headers, &etag) {
        return StatusCode::NOT_MODIFIED.into_response();
    }

    (
        [
            (header::CONTENT_TYPE, file.metadata.mimetype().to_owned()),
            (header::ETAG, format!("\"{etag}\"")),
        ],
        file.data,
    )
        .into_response()
}

async fn serve_public_asset(OriginalUri(uri): OriginalUri, headers: HeaderMap) -> Response {
    let request_path = uri.path();
    let relative = request_path
        .strip_prefix(routes::DOWNLOAD_DIR.as_str())
        .unwrap_or(request_path)
        .trim_start_matches('/');

    if relative.is_empty() {
        return asset_response("index.html", &headers);
    }

    if relative.ends_with('/') {
        return asset_response(&format!("{relative}index.html"), &headers);
    }

    let index = format!("{relative}/index.html");
    if AssetPublic::get(&index).is_some() {
        let location = format!("{request_path}/");
        return (
            StatusCode::MOVED_PERMANENTLY,
            [(header::LOCATION, location)],
        )
            .into_response();
    }

    asset_response(relative, &headers)
}

#[tokio::main]
async fn main() -> ExitCode {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();

    match run().await {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            error!(error = ?error, "Fatal error");
            ExitCode::FAILURE
        }
    }
}

async fn run() -> anyhow::Result<()> {
    let exe_directory_path = tokio::task::spawn_blocking(current_exe_dir)
        .await
        .context("executable directory lookup task failed")?
        .context("cannot determine executable directory")?;

    let driver = tokio::task::spawn_blocking(move || {
        toasty_driver_sqlite::Sqlite::open(exe_directory_path.join("victims.db"))
    })
    .await
    .context("sqlite driver open task failed")?;
    let db = toasty::Db::builder()
        .models(toasty::models!(Victim))
        .build(driver)
        .await
        .context("failed to connect to SQLite database")?;

    MIGRATIONS
        .apply(&db)
        .await
        .context("failed to apply database migrations")?;
    debug!("Database migrations applied");

    let pem = String::from_utf8(embedded_asset("asym-priv-key.pem")?)
        .context("failed to decode embedded RSA private key as UTF-8")?;
    let private_key = BoxedRsaPrivateKey::from_pkcs1_pem(&pem)
        .context("failed to parse embedded RSA private key")?;
    debug!("RSA private key parsed and cached");

    let shared_state = AppState {
        db,
        private_key: Arc::new(private_key),
    };

    let app = Router::new()
        .route(routes::REGISTER.as_str(), post(register))
        .route(routes::UPLOAD_SYM_KEY.as_str(), post(upload_sym_key))
        .route(
            routes::ANNOUNCE_COMPLETION.as_str(),
            post(announce_completion),
        )
        .route(routes::DOWNLOAD_SYM_KEY.as_str(), post(download_sym_key))
        .nest_service(routes::DOWNLOAD_DIR.as_str(), get(serve_public_asset))
        .with_state(shared_state);

    let handle = Handle::new();
    spawn_shutdown_signal(handle.clone());

    let addr = SocketAddr::from(([0, 0, 0, 0], config::PORT));

    if config::HTTPS {
        tls::install();
        let tls_config = RustlsConfig::from_pem(
            tls_certificate()?.into_owned(),
            tls_private_key()?.into_owned(),
        )
        .await
        .context("failed to configure web server TLS")?;

        let server = bind_rustls(addr, tls_config);
        server
            .handle(handle)
            .first_request_timeout(Some(Duration::from_secs(
                config::FIRST_REQUEST_TIMEOUT_SECONDS,
            )))
            .accept_error_handler(log_accept_error)
            .serve(app.into_make_service())
            .await
            .context("failed to start web server")?;
    } else {
        let server = bind(addr);
        server
            .handle(handle)
            .first_request_timeout(Some(Duration::from_secs(
                config::FIRST_REQUEST_TIMEOUT_SECONDS,
            )))
            .accept_error_handler(log_accept_error)
            .serve(app.into_make_service())
            .await
            .context("failed to start web server")?;
    }
    Ok(())
}

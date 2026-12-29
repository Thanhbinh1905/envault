mod git;
mod pairing;

use std::{error::Error, fs, io, path::PathBuf, sync::Arc};

use axum::{
    Router,
    extract::DefaultBodyLimit,
    http::{StatusCode, header},
    response::{IntoResponse, Response},
    routing::{delete, get, post},
};
use pairing::Server;

struct Failure(StatusCode);

type Result<T> = std::result::Result<T, Failure>;

impl From<std::io::Error> for Failure {
    fn from(error: std::io::Error) -> Self {
        eprintln!("{error}");
        Self(StatusCode::INTERNAL_SERVER_ERROR)
    }
}

impl IntoResponse for Failure {
    fn into_response(self) -> Response {
        if self.0 == StatusCode::UNAUTHORIZED {
            return (
                self.0,
                [(
                    header::WWW_AUTHENTICATE,
                    "Basic realm=\"envault\", charset=\"UTF-8\"",
                )],
            )
                .into_response();
        }
        self.0.into_response()
    }
}

#[tokio::main]
async fn main() -> std::result::Result<(), Box<dyn Error>> {
    let domain = std::env::var("DOMAIN")?;
    let data = PathBuf::from("/data");
    git::init(&data)?;
    let server = Arc::new(Server::open(data, format!("https://{domain}/#"))?);
    let app = Router::new()
        .route("/api/pair", post(pairing::pair))
        .route("/api/links", post(pairing::link))
        .route("/api/computers", get(pairing::computers))
        .route("/api/computers/{name}", delete(pairing::remove))
        .layer(DefaultBodyLimit::max(4096))
        .route("/vault.git/info/refs", get(git::serve))
        .route("/vault.git/git-upload-pack", post(git::serve))
        .route("/vault.git/git-receive-pack", post(git::serve))
        .with_state(server);
    let socket = "/run/envault/vault.sock";
    match fs::remove_file(socket) {
        Ok(()) => (),
        Err(error) if error.kind() == io::ErrorKind::NotFound => (),
        Err(error) => return Err(error.into()),
    }
    axum::serve(tokio::net::UnixListener::bind(socket)?, app).await?;
    Ok(())
}

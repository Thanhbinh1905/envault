use std::{
    collections::BTreeMap,
    fs::File,
    io,
    path::PathBuf,
    sync::{Arc, Mutex},
    time::{SystemTime, UNIX_EPOCH},
};

use axum::{
    Json,
    extract::{Path, State},
    http::{HeaderMap, StatusCode as Status, header},
};
use base64::{
    Engine as _,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

use crate::{Failure, Result};

type Hash = [u8; 32];

pub(crate) struct Server {
    pub data: PathBuf,
    link_prefix: String,
    registry: Mutex<Registry>,
}

#[derive(Clone, Default, Deserialize, Serialize)]
struct Registry {
    first_code: Option<String>,
    links: Vec<(Hash, u64)>,
    computers: BTreeMap<String, Hash>,
}

impl Server {
    pub fn open(data: PathBuf, link_prefix: String) -> io::Result<Self> {
        let registry = match File::open(data.join("computers.json")) {
            Ok(file) => serde_json::from_reader(file)?,
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                let registry = Registry {
                    first_code: Some(random::<12>()?),
                    ..Registry::default()
                };
                registry.save(&data)?;
                File::open(&data)?.sync_all()?;
                registry
            }
            Err(error) => return Err(error),
        };
        if let Some(code) = &registry.first_code {
            println!("Pair the first computer: {link_prefix}{code}");
        }
        Ok(Self {
            data,
            link_prefix,
            registry: Mutex::new(registry),
        })
    }

    fn change<T>(&self, edit: impl FnOnce(&mut Registry) -> Result<T>) -> Result<T> {
        let mut current = self.registry.lock().unwrap();
        let mut next = current.clone();
        let result = edit(&mut next)?;
        next.save(&self.data)?;
        *current = next;
        File::open(&self.data)?.sync_all()?;
        Ok(result)
    }

    pub fn authenticate(&self, headers: &HeaderMap) -> Result<String> {
        self.registry.lock().unwrap().authenticate(headers)
    }
}

impl Registry {
    fn save(&self, data: &std::path::Path) -> io::Result<()> {
        let mut file = tempfile::NamedTempFile::new_in(data)?;
        serde_json::to_writer(&mut file, self)?;
        file.as_file().sync_all()?;
        file.persist(data.join("computers.json"))?;
        Ok(())
    }

    fn authenticate(&self, headers: &HeaderMap) -> Result<String> {
        let credentials = || {
            let (scheme, encoded) = headers
                .get(header::AUTHORIZATION)?
                .to_str()
                .ok()?
                .split_once(' ')?;
            if !scheme.eq_ignore_ascii_case("basic") {
                return None;
            }
            let decoded = STANDARD.decode(encoded).ok()?;
            let (name, token) = std::str::from_utf8(&decoded).ok()?.split_once(':')?;
            let expected = self.computers.get(name)?;
            bool::from(expected.ct_eq(&hash(token))).then(|| name.to_owned())
        };
        credentials().ok_or(Failure(Status::UNAUTHORIZED))
    }
}

fn hash(value: &str) -> Hash {
    Sha256::digest(value.as_bytes()).into()
}

fn random<const N: usize>() -> io::Result<String> {
    let mut bytes = [0; N];
    getrandom::fill(&mut bytes).map_err(io::Error::other)?;
    Ok(URL_SAFE_NO_PAD.encode(bytes))
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

#[derive(Deserialize)]
pub(crate) struct Pair {
    code: String,
    name: String,
}

pub(crate) async fn pair(
    State(server): State<Arc<Server>>,
    Json(pair): Json<Pair>,
) -> Result<Json<Value>> {
    server.change(|registry| {
        let code = hash(&pair.code);
        let first = registry
            .first_code
            .as_ref()
            .is_some_and(|first| bool::from(hash(first).ct_eq(&code)));
        let now = now();
        registry.links.retain(|(_, until)| *until > now);
        let link = registry
            .links
            .iter()
            .position(|(stored, _)| bool::from(stored.ct_eq(&code)));
        if !first && link.is_none() {
            return Err(Failure(Status::FORBIDDEN));
        }
        let name = &pair.name;
        if name.is_empty()
            || name.len() > 80
            || name.trim() != name
            || matches!(name.as_str(), "." | "..")
            || name
                .chars()
                .any(|c| c.is_control() || matches!(c, ':' | '/' | '\\'))
        {
            return Err(Failure(Status::BAD_REQUEST));
        }
        if registry.computers.contains_key(name) {
            return Err(Failure(Status::CONFLICT));
        }
        let token = random::<32>()?;
        if first {
            registry.first_code = None;
        } else if let Some(index) = link {
            registry.links.swap_remove(index);
        }
        registry.computers.insert(pair.name, hash(&token));
        Ok(Json(json!({"token": token})))
    })
}

pub(crate) async fn link(
    State(server): State<Arc<Server>>,
    headers: HeaderMap,
) -> Result<Json<Value>> {
    server.change(|registry| {
        registry.authenticate(&headers)?;
        let code = random::<12>()?;
        let now = now();
        registry.links.retain(|(_, until)| *until > now);
        registry.links.push((hash(&code), now + 600));
        Ok(Json(
            json!({"link": format!("{}{code}", server.link_prefix)}),
        ))
    })
}

pub(crate) async fn computers(
    State(server): State<Arc<Server>>,
    headers: HeaderMap,
) -> Result<Json<Value>> {
    let registry = server.registry.lock().unwrap();
    registry.authenticate(&headers)?;
    Ok(Json(
        json!({"computers": registry.computers.keys().collect::<Vec<_>>() }),
    ))
}

pub(crate) async fn remove(
    State(server): State<Arc<Server>>,
    headers: HeaderMap,
    Path(name): Path<String>,
) -> Result<Status> {
    server.change(|registry| {
        registry.authenticate(&headers)?;
        if !registry.computers.contains_key(&name) {
            return Err(Failure(Status::NOT_FOUND));
        }
        registry.computers.remove(&name);
        Ok(Status::NO_CONTENT)
    })
}

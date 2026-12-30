//! A store named by a server URL instead of a folder: which store a command
//! uses, requests to a `serve` instance, the hook's queue, session uploads.

use std::fs;
use std::io::{BufRead, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, anyhow, bail};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::lock::flock_exclusive;
use crate::sync::HttpStatus;

/// The port `serve` binds when none is given.
const DEFAULT_PORT: u16 = 7117;
// One hook run: half of the 10 s the installed hook is given.
const HOOK_TIMEOUT: Duration = Duration::from_secs(5);
/// Body cap of `/v1/runs/transcript`.
const TRANSCRIPT_LIMIT: usize = 64 * 1024 * 1024;
/// Body cap of `/v1/runs/hook`.
const EVENT_LIMIT: usize = 8 * 1024 * 1024;
const QUEUE_LIMIT: u64 = 64 * 1024 * 1024;

/// A `serve` instance. `url` never holds the token.
pub struct Server {
    pub url: String,
    pub token: Option<String>,
    /// The URL as given carried the token.
    pub token_in_url: bool,
}

pub enum Store {
    Folder(PathBuf),
    Server(Server),
}

pub struct Resolved {
    pub store: Store,
    /// The flag, variable or file that named the store.
    pub source: String,
}

/// The saved default store.
#[derive(Default, Serialize, Deserialize)]
struct Config {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    token: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    db: Option<PathBuf>,
}

fn env(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|v| !v.is_empty())
}

/// `None` when neither a config path nor a home directory is set.
fn config_path() -> Option<PathBuf> {
    if let Some(path) = env("NELEUS_CONFIG") {
        return Some(path.into());
    }
    let base = match env("XDG_CONFIG_HOME") {
        Some(dir) => PathBuf::from(dir),
        None => PathBuf::from(env("HOME")?).join(".config"),
    };
    Some(base.join("neleus").join("config.json"))
}

fn load_config() -> Result<(Config, PathBuf)> {
    let Some(path) = config_path() else {
        return Ok((Config::default(), PathBuf::new()));
    };
    let config = match fs::read(&path) {
        Ok(raw) => serde_json::from_slice(&raw)
            .with_context(|| format!("{} is not a valid config file", path.display()))?,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Config::default(),
        Err(e) => return Err(e).with_context(|| format!("reading {}", path.display())),
    };
    Ok((config, path))
}

/// A base URL and the token it carried, from `http(s)://host[:port][/path]`
/// or `neleus(s)://[token@]host[:port][/path]`. Errors never repeat the input.
fn parse_url(given: &str) -> Result<(String, Option<String>)> {
    let cut = |scheme: &str| given.strip_prefix(scheme);
    let (scheme, rest, connection) = match (cut("neleus://"), cut("neleuss://")) {
        (Some(rest), _) => ("http", rest, true),
        (_, Some(rest)) => ("https", rest, true),
        _ => match (cut("http://"), cut("https://")) {
            (Some(rest), _) => ("http", rest, false),
            (_, Some(rest)) => ("https", rest, false),
            _ => bail!(
                "not a server URL: expected http://, https://, neleus:// or neleuss:// \
                 followed by host[:port]"
            ),
        },
    };
    let rest = rest.trim_end_matches('/');
    let (token, host) = match rest.split_once('@') {
        Some(_) if !connection => bail!(
            "an http:// or https:// URL takes no token: use neleus://token@host or NELEUS_DB_TOKEN"
        ),
        Some((token, host)) => (Some(token).filter(|t| !t.is_empty()), host),
        None => (None, rest),
    };
    let (host, path) = host.split_at(host.find('/').unwrap_or(host.len()));
    if host.is_empty() {
        bail!("the server URL names no host");
    }
    let host = match connection {
        true => crate::sync::with_port(host, DEFAULT_PORT),
        false => host.to_string(),
    };
    Ok((
        format!("{scheme}://{host}{path}"),
        token.map(str::to_string),
    ))
}

/// The store a command uses, first match: `--url`, `--db`, `NELEUS_URL`,
/// `NELEUS_DB`, the config file (`url`, else `db`), `./neleus_db`.
pub fn resolve(url: Option<&str>, db: Option<&Path>) -> Result<Resolved> {
    let server = |given: &str, source: String| -> Result<Resolved> {
        let (url, in_url) = parse_url(given).map_err(|e| anyhow!("{source}: {e}"))?;
        let token_in_url = in_url.is_some();
        let token = match in_url.or_else(|| env("NELEUS_DB_TOKEN")) {
            Some(token) => Some(token),
            // The saved token goes only to the server it was saved for.
            None => {
                let config = load_config()?.0;
                let saved_for = config.url.as_deref().and_then(|u| parse_url(u).ok());
                config
                    .token
                    .filter(|_| saved_for.is_some_and(|s| s.0 == url))
            }
        };
        let server = Server {
            url,
            token,
            token_in_url,
        };
        Ok(Resolved {
            store: Store::Server(server),
            source,
        })
    };
    let folder = |path: PathBuf, source: String| Resolved {
        store: Store::Folder(path),
        source,
    };
    if let Some(url) = url {
        return server(url, "--url".into());
    }
    if let Some(db) = db {
        return Ok(folder(db.to_path_buf(), "--db".into()));
    }
    if let Some(url) = env("NELEUS_URL") {
        return server(&url, "NELEUS_URL".into());
    }
    if let Some(db) = env("NELEUS_DB") {
        return Ok(folder(db.into(), "NELEUS_DB".into()));
    }
    let (config, path) = load_config()?;
    let source = format!("config file {}", path.display());
    match (config.url, config.db) {
        (Some(url), _) => server(&url, source),
        (None, Some(db)) => Ok(folder(db, source)),
        (None, None) => Ok(folder("./neleus_db".into(), "default".into())),
    }
}

/// The folder a command that works only on one takes when the store is a
/// server: `NELEUS_DB`, else the config file's `db`.
pub fn folder() -> Result<Option<PathBuf>> {
    match env("NELEUS_DB") {
        Some(db) => Ok(Some(db.into())),
        None => Ok(load_config()?.0.db),
    }
}

/// Save `target`, a folder or a server URL, as the default store. A token in
/// the URL moves to the `token` key. Returns the store as saved.
pub fn save_default(target: &str) -> Result<Store> {
    let path = config_path().ok_or_else(|| anyhow!("set NELEUS_CONFIG or HOME"))?;
    // Written whole: a token saved for one server is not kept for the next.
    let (config, store) = if target.contains("://") {
        let (url, token) = parse_url(target)?;
        let token_in_url = token.is_some();
        let config = Config {
            url: Some(url.clone()),
            token: token.clone(),
            db: None,
        };
        let server = Server {
            url,
            token,
            token_in_url,
        };
        (config, Store::Server(server))
    } else {
        let db = std::path::absolute(target)?;
        let config = Config {
            db: Some(db.clone()),
            ..Config::default()
        };
        (config, Store::Folder(db))
    };
    crate::atomic::write_atomic_private(&path, &serde_json::to_vec_pretty(&config)?)?;
    Ok(store)
}

/// Forget the saved default store.
pub fn clear_default() -> Result<()> {
    let path = config_path().ok_or_else(|| anyhow!("set NELEUS_CONFIG or HOME"))?;
    match fs::remove_file(&path) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
            Err(e).with_context(|| format!("removing {}", path.display()))
        }
        _ => Ok(()),
    }
}

// The server's own words, as the same failure reads on a folder.
fn refusal(e: anyhow::Error) -> anyhow::Error {
    let said = e.downcast_ref::<HttpStatus>().and_then(|status| {
        let body = serde_json::from_str::<Value>(&status.body).ok()?;
        Some(body["error"].as_str()?.to_string())
    });
    match said {
        Some(said) => anyhow!(said),
        None => e,
    }
}

// The headers naming the head a capture goes to and whose data it holds.
fn named<'a>(head: &'a str, subject: Option<&'a str>) -> Vec<(&'static str, &'a str)> {
    let subject = subject.map(|s| ("x-neleus-subject", s));
    std::iter::once(("x-neleus-head", head))
        .chain(subject)
        .collect()
}

impl Server {
    /// POST `body`, ending by `until` when one is given.
    fn send(
        &self,
        path: &str,
        named: &[(&str, &str)],
        body: &[u8],
        until: Option<Instant>,
    ) -> Result<Vec<u8>> {
        let (url, token, body) = (&self.url, self.token.as_deref(), Some(body));
        match until {
            Some(until) => {
                crate::sync::http_request_until(url, "POST", path, token, named, body, until)
            }
            None => crate::sync::http_request(url, "POST", path, token, named, body),
        }
    }

    /// POST a JSON body; the answer's bytes.
    pub fn post(&self, path: &str, body: &Value) -> Result<Vec<u8>> {
        self.send(path, &[], body.to_string().as_bytes(), None)
            .map_err(refusal)
    }

    /// POST a JSON body; the answer as JSON.
    pub fn post_json(&self, path: &str, body: &Value) -> Result<Value> {
        let raw = self.post(path, body)?;
        serde_json::from_slice(&raw).with_context(|| format!("{path} did not answer in JSON"))
    }
}

/// The queue line that starts `at` bytes in, without its end, and where the
/// next one starts; `None` when nothing waits there.
fn line_at(queue: &Path, at: u64) -> Result<Option<(String, u64)>> {
    let mut file = match fs::File::open(queue) {
        Ok(file) => file,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e.into()),
    };
    file.seek(SeekFrom::Start(at))?;
    let mut line = Vec::new();
    let read = std::io::BufReader::new(file).read_until(b'\n', &mut line)? as u64;
    // Lossy: a line cut short inside a character is still taken off the queue.
    let text = String::from_utf8_lossy(&line).trim_end().to_string();
    Ok((read > 0).then_some((text, at + read)))
}

/// Take the first `sent` bytes off the queue.
fn drop_sent(queue: &Path, sent: u64) -> Result<()> {
    if sent == 0 {
        return Ok(());
    }
    let held = fs::read(queue)?;
    let rest = held.get(sent as usize..).unwrap_or_default();
    if rest.is_empty() {
        return Ok(fs::remove_file(queue)?);
    }
    crate::atomic::write_atomic_private(queue, rest)
}

/// The folder the queues are in, and the name of the one for `server`,
/// `head` and `subject`.
fn queue_of(server: &Server, head: &str, subject: Option<&str>) -> Result<(PathBuf, String)> {
    let config = config_path().ok_or_else(|| anyhow!("set NELEUS_CONFIG or HOME"))?;
    // A queue of its own per subject: a waiting event is sent under the one it came with.
    let named = subject.map(|s| format!("\n{s}")).unwrap_or_default();
    let id = crate::hash::hash_blob(format!("{}\n{head}{named}", server.url).as_bytes());
    Ok((config.with_file_name("queue"), id.to_string()))
}

/// Send what waits for `head` and `subject`, oldest first, each request ending
/// by `until`; `wait` is how long another sender is waited for. `false` when
/// an event still waits: it cannot be sent now, or is turned away for its
/// token, for load, or with a 404. One the server refuses for itself is dropped.
fn drain(
    server: &Server,
    head: &str,
    subject: Option<&str>,
    until: Option<Instant>,
    wait: Duration,
) -> Result<bool> {
    let (dir, id) = queue_of(server, head, subject)?;
    let queue = dir.join(format!("{id}.jsonl"));
    if !queue.exists() {
        return Ok(true);
    }
    // Held only around a read or a write of the queue file, never a request.
    let file_lock = || flock_exclusive(dir.join(format!("{id}.lock")), Duration::from_secs(10));
    // Where the first line not yet dealt with starts; `false` once one must wait.
    let send_from = |at: &mut u64| -> Result<bool> {
        loop {
            let next = {
                let _held = file_lock()?;
                line_at(&queue, *at)?
            };
            let Some((line, end)) = next else {
                return Ok(true);
            };
            let timed = line
                .split_once('\t')
                .filter(|(seen, _)| seen.parse::<u64>().is_ok());
            let sent = match timed {
                Some((seen, event)) => {
                    let mut named = named(head, subject);
                    named.push(("x-neleus-time", seen));
                    server.send("/v1/runs/hook", &named, event.as_bytes(), until)
                }
                // Not a line written whole: a hook was stopped mid-write.
                None => {
                    eprintln!("neleus-db hook: a damaged line in the queue was dropped");
                    Ok(Vec::new())
                }
            };
            if let Err(e) = sent {
                match e.downcast_ref::<HttpStatus>() {
                    // The caller's token, the server's load, or a URL that
                    // does not lead to the route: never the event.
                    Some(s) if [401, 404, 408, 429].contains(&s.status) => {
                        eprintln!("neleus-db hook: event queued: {s}");
                        return Ok(false);
                    }
                    // Sending it again would be refused again.
                    Some(s) if (400..500).contains(&s.status) => {
                        eprintln!("neleus-db hook: event dropped: {s}")
                    }
                    _ => return Ok(false),
                }
            }
            *at = end;
        }
    };
    loop {
        // One sender at a time keeps the order; a busy one sends this event too.
        let Ok(sender) = flock_exclusive(dir.join(format!("{id}.send")), wait) else {
            return Ok(false);
        };
        let mut at = 0;
        let emptied = send_from(&mut at);
        // One rewrite for the lot. A sender stopped before it leaves the lines
        // it sent: sent again, each is stored once.
        {
            let _held = file_lock()?;
            drop_sent(&queue, at)?;
        }
        if !emptied? {
            return Ok(false);
        }
        drop(sender);
        // An event queued while the sender lock was still held has no sender.
        let _held = file_lock()?;
        if line_at(&queue, 0)?.is_none() {
            return Ok(true);
        }
    }
}

/// Send one Claude Code hook event to `/v1/runs/hook`, after any that an
/// earlier failure left queued. An event that cannot be sent now stays in the
/// queue for a later call. Each carries the time it was queued, so one that
/// is sent twice is stored once.
pub fn hook(server: &Server, head: &str, subject: Option<&str>, event: &Value) -> Result<()> {
    // Either would end its header early; queued, the event could never be sent.
    let named = [Some(head), subject];
    if named.iter().flatten().any(|v| v.contains(['\r', '\n'])) {
        bail!("--head and --subject take no line break");
    }
    let until = Instant::now() + HOOK_TIMEOUT;
    let (dir, id) = queue_of(server, head, subject)?;
    let queue = dir.join(format!("{id}.jsonl"));
    let event = event.to_string();
    let line = format!("{}\t{event}\n", crate::clock::now_unix()?);
    {
        let _held = flock_exclusive(dir.join(format!("{id}.lock")), Duration::from_secs(10))?;
        let size = fs::metadata(&queue).map_or(0, |m| m.len());
        // The server takes no event this large: it is not sent at all.
        if event.len() > EVENT_LIMIT {
            eprintln!("neleus-db hook: event dropped: it is over the 8 MiB the server takes");
        } else if size + line.len() as u64 > QUEUE_LIMIT {
            let to = &server.url;
            eprintln!("neleus-db hook: event dropped: the queue for {to} is full");
        } else {
            let mut options = fs::OpenOptions::new();
            options.create(true).append(true).read(true);
            #[cfg(unix)]
            std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
            let mut file = options.open(&queue)?;
            // A hook stopped mid-write leaves a line without its end, which
            // this event must not join.
            let mut last = *b"\n";
            if size > 0 {
                file.seek(SeekFrom::End(-1))?;
                file.read_exact(&mut last)?;
            }
            if last != *b"\n" {
                file.write_all(b"\n")?;
            }
            file.write_all(line.as_bytes())?;
        }
    }
    drain(server, head, subject, Some(until), Duration::ZERO)?;
    Ok(())
}

/// Send Claude Code session files to `/v1/runs/transcript`, oldest first as
/// given, after the hook events queued for the same head and subject. Returns
/// runs added, sessions left out because the hook recorded them, and lines
/// that could not be read.
pub fn import(
    server: &Server,
    head: &str,
    subject: Option<&str>,
    files: &[PathBuf],
) -> Result<(u64, usize, u64)> {
    // A session with events still waiting here would be stored twice: from
    // its file now, and again when they are sent.
    let wait = Duration::from_secs(10);
    if config_path().is_some() && !drain(server, head, subject, None, wait)? {
        bail!(
            "hook events queued for this head have not reached the server; \
             import again once they have, or a session could be stored twice"
        );
    }
    import_within(server, (head, subject), files, TRANSCRIPT_LIMIT)
}

fn import_within(
    server: &Server,
    (head, subject): (&str, Option<&str>),
    files: &[PathBuf],
    limit: usize,
) -> Result<(u64, usize, u64)> {
    let mut hooked = std::collections::BTreeSet::new();
    let (mut added, mut unreadable) = (0, 0);
    let mut upload = |body: &[u8]| -> Result<()> {
        let raw = server
            .send("/v1/runs/transcript", &named(head, subject), body, None)
            .map_err(refusal)?;
        let found: Value = serde_json::from_slice(&raw)?;
        added += found["added"].as_u64().unwrap_or(0);
        unreadable += found["unreadable"].as_u64().unwrap_or(0);
        let sessions = found["hooked"].as_array().into_iter().flatten();
        hooked.extend(sessions.filter_map(|s| s.as_str().map(str::to_string)));
        Ok(())
    };
    let mut too_long = 0;
    for file in files {
        let bytes = fs::read(file).map_err(|e| anyhow!("{}: {e}", file.display()))?;
        if bytes.len() <= limit {
            upload(&bytes)?;
            continue;
        }
        let text = String::from_utf8_lossy(&bytes);
        too_long += crate::ingest::split_transcript(&text, limit, |lines| {
            upload(lines.join("\n").as_bytes())
        })?;
    }
    Ok((added, hooked.len(), unreadable + too_long))
}

/// The request body of a JSON route: `fields` with the head set.
pub fn on_head(head: &str, fields: &Value) -> Value {
    let mut body = match fields {
        Value::Object(_) => fields.clone(),
        _ => json!({}),
    };
    body["head"] = json!(head);
    body
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn a_session_file_over_the_limit_arrives_in_parts_with_its_tool_calls() {
        let tmp = TempDir::new().unwrap();
        crate::db::Database::init(tmp.path().join("db")).unwrap();
        let engine = crate::engine::Engine::open(tmp.path().join("db")).unwrap();
        let config = crate::server::ServerConfig {
            addr: "127.0.0.1:0".into(),
            no_auth: true,
            ..Default::default()
        };
        let handle = crate::server::start(engine, config).unwrap();
        let server = Server {
            url: format!("http://{}", handle.addr),
            token: None,
            token_in_url: false,
        };

        let line = |kind: &str, second: u32, message: Value| {
            json!({"type": kind, "sessionId": "s", "message": message,
                   "timestamp": format!("2026-01-02T03:04:{second:02}.000Z")})
            .to_string()
        };
        let ask = |second: u32| line("user", second, json!({"role": "user", "content": "hi"}));
        let call = json!({"type": "tool_use", "id": "c1", "name": "Read", "input": "a"});
        let result = json!({"type": "tool_result", "tool_use_id": "c1", "content": "read"});
        let lines = [
            line("assistant", 1, json!({"model": "m", "content": [call]})),
            ask(2),
            ask(3),
            ask(4),
            line("user", 5, json!({"role": "user", "content": [result]})),
            ask(6).replace("hi", &"long ".repeat(200)),
        ];
        let file = tmp.path().join("s.jsonl");
        fs::write(&file, lines.join("\n")).unwrap();

        let limit = lines[0].len() + lines[4].len() + 2;
        let to = ("main", None);
        let sent = import_within(&server, to, std::slice::from_ref(&file), limit).unwrap();
        assert_eq!(sent, (4, 0, 1));
        let tools = server
            .post_json("/v1/runs/list", &on_head("main", &json!({"tool": "Read"})))
            .unwrap();
        assert_eq!(tools["matched"], 1, "{tools}");
        let again = import_within(&server, to, &[file], limit).unwrap();
        assert_eq!(again, (0, 0, 1));
        handle.shutdown();
    }
}

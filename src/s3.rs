//! Replication to an S3-compatible bucket through the `aws` CLI. The remote is
//! one pack object, replaced only if unchanged since it was read. The pack
//! carries the database secret, so bucket readers are database admins.

use std::fs;
use std::path::Path;
use std::process::Command;

use anyhow::{Context, Result, anyhow, bail};

use crate::db::Database;
use crate::sync::MergeReport;

pub const SCHEME: &str = "s3://";

fn object(url: &str) -> Result<(&str, &str)> {
    match url.strip_prefix(SCHEME).and_then(|r| r.split_once('/')) {
        Some((bucket, key))
            if !bucket.is_empty()
                && !key.is_empty()
                && !key.ends_with('/')
                && !bucket.starts_with('-')
                && !key.starts_with('-') =>
        {
            Ok((bucket, key))
        }
        _ => bail!("S3 remote must be s3://<bucket>/<object key>: {url}"),
    }
}

// Inner `Err` is the CLI's stderr when it ran and refused.
fn aws(program: &str, args: &[&str]) -> Result<std::result::Result<Vec<u8>, String>> {
    let out = Command::new(program)
        .args(["s3api", "--output", "json"])
        .args(args)
        .output()
        .with_context(|| format!("running `{program}`: s3:// remotes need the AWS CLI"))?;
    Ok(if out.status.success() {
        Ok(out.stdout)
    } else {
        Err(String::from_utf8_lossy(&out.stderr).trim().to_string())
    })
}

fn utf8(path: &Path) -> Result<&str> {
    path.to_str()
        .ok_or_else(|| anyhow!("path is not UTF-8: {}", path.display()))
}

/// Download the remote pack to `out`. Returns its ETag, or `None` when the
/// object does not exist yet.
fn fetch(program: &str, url: &str, out: &Path) -> Result<Option<String>> {
    let (bucket, key) = object(url)?;
    let args = ["get-object", "--bucket", bucket, "--key", key, utf8(out)?];
    match aws(program, &args)? {
        Ok(stdout) => {
            let reply: serde_json::Value = serde_json::from_slice(&stdout)?;
            let etag = reply.get("ETag").and_then(serde_json::Value::as_str);
            Ok(Some(
                etag.ok_or_else(|| anyhow!("{url}: get-object returned no ETag"))?
                    .to_string(),
            ))
        }
        Err(e) if e.contains("NoSuchKey") => Ok(None),
        Err(e) => bail!("reading {url}: {e}"),
    }
}

/// Upload `body` only if the object still has `etag` (`None`: still absent).
fn store(program: &str, url: &str, body: &Path, etag: Option<&str>) -> Result<()> {
    let (bucket, key) = object(url)?;
    let condition = match etag {
        Some(etag) => ["--if-match", etag],
        None => ["--if-none-match", "*"],
    };
    let body = utf8(body)?;
    let mut args = vec![
        "put-object",
        "--bucket",
        bucket,
        "--key",
        key,
        "--body",
        body,
    ];
    args.extend(condition);
    match aws(program, &args)? {
        Ok(_) => Ok(()),
        Err(e) if e.contains("PreconditionFailed") || e.contains("ConditionalRequestConflict") => {
            bail!("{url} changed during the push; run it again")
        }
        Err(e) => bail!("writing {url}: {e}"),
    }
}

fn temp(root: &Path, label: &str) -> Result<std::path::PathBuf> {
    let dir = root.join("meta");
    fs::create_dir_all(&dir)?;
    Ok(dir.join(crate::atomic::build_temp_name(label)?))
}

/// Fetch the bucket's pack and merge it locally.
pub fn pull(
    db: &Database,
    url: &str,
    program: &str,
    gate: &dyn Fn(&str) -> Result<()>,
) -> Result<MergeReport> {
    let tmp = temp(&db.root, "s3-pull")?;
    let result = fetch(program, url, &tmp).and_then(|found| match found {
        Some(_) => crate::sync::merge_pack_file(db, &tmp, gate),
        None => bail!("nothing at {url} yet"),
    });
    let _ = fs::remove_file(&tmp);
    result
}

/// Replace the bucket's pack with this database's. Refused while the bucket
/// holds history this database lacks.
pub fn push(db: &Database, url: &str, program: &str) -> Result<()> {
    let tmp = temp(&db.root, "s3-push")?;
    let result = (|| {
        let etag = fetch(program, url, &tmp)?;
        if etag.is_some() {
            let missing = crate::sync::pack_missing_history(db, &tmp)?;
            if !missing.is_empty() {
                bail!(
                    "refusing to push: {url} holds history this database lacks ({}); \
                     run `db pull` first",
                    missing.join(", ")
                );
            }
        }
        crate::pack::pack(&db.root, &tmp, true)?;
        store(program, url, &tmp, etag.as_deref())
    })();
    let _ = fs::remove_file(&tmp);
    result
}

/// Create a database at `path` as a replica of the bucket's pack.
pub fn clone(path: &Path, url: &str, program: &str) -> Result<MergeReport> {
    let tmp = temp(path, "s3-clone")?;
    let result = fetch(program, url, &tmp).and_then(|found| match found {
        Some(_) => crate::sync::clone_pack(path, &tmp),
        None => bail!("nothing at {url} yet"),
    });
    let _ = fs::remove_file(&tmp);
    result
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use tempfile::TempDir;

    // Stands in for `aws s3api get-object | put-object` over a directory,
    // with the real CLI's ETag output and precondition errors.
    fn fake_aws(dir: &Path) -> String {
        use std::os::unix::fs::PermissionsExt;
        let script = format!(
            r#"#!/bin/sh
root='{}'
[ "$1" = s3api ] || exit 2
shift
while [ $# -gt 0 ]; do
  case "$1" in
    get-object|put-object) op=$1; shift;;
    --bucket) bucket=$2; shift 2;;
    --key) key=$2; shift 2;;
    --body) body=$2; shift 2;;
    --if-match) match=$2; shift 2;;
    --if-none-match) none=$2; shift 2;;
    --output) shift 2;;
    *) out=$1; shift;;
  esac
done
obj="$root/$bucket/$key"
etag() {{ printf '"%s"' "$(cksum < "$obj" | tr ' ' -)"; }}
reply() {{ printf '{{"ETag": "\\"%s\\""}}\n' "$(cksum < "$obj" | tr ' ' -)"; }}
case "$op" in
  get-object)
    if [ ! -f "$obj" ]; then
      echo 'An error occurred (NoSuchKey) when calling the GetObject operation' >&2
      exit 254
    fi
    cp "$obj" "$out" && reply;;
  put-object)
    if {{ [ -n "$none" ] && [ -f "$obj" ]; }} ||
       {{ [ -n "$match" ] && {{ [ ! -f "$obj" ] || [ "$match" != "$(etag)" ]; }}; }}; then
      echo 'An error occurred (PreconditionFailed) when calling the PutObject operation' >&2
      exit 254
    fi
    mkdir -p "$(dirname "$obj")" && cp "$body" "$obj" && reply;;
esac
"#,
            dir.display()
        );
        let path = dir.join("aws");
        fs::write(&path, script).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
        path.to_str().unwrap().to_string()
    }

    fn commit(db: &Database, message: &str) -> crate::hash::Hash {
        db.create_commit_at_head("main", "agent", message, vec![])
            .unwrap()
    }

    const URL: &str = "s3://bucket/team/db.nlpack";
    const OPEN: &dyn Fn(&str) -> Result<()> = &|_| Ok(());

    #[test]
    fn replicas_converge_through_a_bucket_and_divergence_is_refused() {
        let tmp = TempDir::new().unwrap();
        let aws = fake_aws(tmp.path());
        let (a_root, b_root) = (tmp.path().join("a"), tmp.path().join("b"));
        Database::init(&a_root).unwrap();
        let a = Database::open(&a_root).unwrap();

        assert!(pull(&a, URL, &aws, OPEN).is_err(), "bucket starts empty");
        commit(&a, "c1");
        push(&a, URL, &aws).unwrap();

        clone(&b_root, URL, &aws).unwrap();
        let b = Database::open(&b_root).unwrap();
        let c2 = commit(&b, "c2");
        push(&b, URL, &aws).unwrap();
        let behind = push(&a, URL, &aws).unwrap_err().to_string();
        assert!(behind.contains("holds history"), "{behind}");
        let report = pull(&a, URL, &aws, OPEN).unwrap();
        assert_eq!(report.refs_updated, ["main"]);
        assert_eq!(a.refs.head_get("main").unwrap(), Some(c2));

        // Both sides commit; the second pusher would drop the first's commit.
        commit(&b, "c3");
        push(&b, URL, &aws).unwrap();
        commit(&a, "c3'");
        let refused = push(&a, URL, &aws).unwrap_err().to_string();
        assert!(refused.contains("holds history"), "{refused}");
        // The bucket is untouched: a fresh clone still sees b's head.
        let c_root = tmp.path().join("c");
        clone(&c_root, URL, &aws).unwrap();
        let c = Database::open(&c_root).unwrap();
        assert_eq!(
            c.refs.head_get("main").unwrap(),
            b.refs.head_get("main").unwrap()
        );
    }

    #[test]
    fn a_write_based_on_a_stale_read_is_rejected() {
        let tmp = TempDir::new().unwrap();
        let aws = fake_aws(tmp.path());
        let root = tmp.path().join("a");
        Database::init(&root).unwrap();
        let a = Database::open(&root).unwrap();
        commit(&a, "c1");
        push(&a, URL, &aws).unwrap();

        let seen = tmp.path().join("seen");
        let etag = fetch(&aws, URL, &seen).unwrap().unwrap();
        commit(&a, "c2");
        push(&a, URL, &aws).unwrap();

        let stale = store(&aws, URL, &seen, Some(&etag))
            .unwrap_err()
            .to_string();
        assert!(stale.contains("changed during the push"), "{stale}");
        let exists = store(&aws, URL, &seen, None).unwrap_err().to_string();
        assert!(exists.contains("changed during the push"), "{exists}");
        assert!(object("s3://bucket").is_err() && object("http://x/y").is_err());
    }
}

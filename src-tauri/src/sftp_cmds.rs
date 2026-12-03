// The file browser for an SSH session (SFTP): list a folder, download, upload, make a folder, rename, delete. Local files are only ever chosen in
// a dialog opened here, so neither the window nor a web page can name a path on this computer. Closed to the web for the same reason.
use super::*;
use russh_sftp::protocol::FileType;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

async fn sftp_of(st: &App, id: u32) -> Result<Arc<russh_sftp::client::SftpSession>, String> {
    let s = session(st, id).ok_or("That session is gone.")?;
    s.sftp().await.map_err(|e| e.to_string())
}

fn join(dir: &str, name: &str) -> String {
    if dir.ends_with('/') { format!("{dir}{name}") } else { format!("{dir}/{name}") }
}

/// A file name from the other side, kept to its last part so `../../x` cannot walk out of the folder a download or upload targets.
fn leaf(name: &str) -> String {
    name.rsplit(['/', '\\']).next().unwrap_or("").to_string()
}

/// The entries of a folder (folders first), with the folder's full path. An empty path means the login folder.
#[tauri::command]
pub async fn sftp_list(st: State<'_, App>, id: u32, path: String) -> Result<Value, String> {
    let sftp = sftp_of(&st, id).await?;
    let path = if path.trim().is_empty() { ".".to_string() } else { path };
    let full = sftp.canonicalize(path).await.map_err(|e| e.to_string())?;
    let mut entries: Vec<Value> = sftp.read_dir(full.clone()).await.map_err(|e| e.to_string())?
        .filter(|e| { let n = e.file_name(); n != "." && n != ".." })
        .map(|e| {
            let (m, t) = (e.metadata(), e.file_type());
            json!({"name": e.file_name(), "dir": t.is_dir(), "link": matches!(t, FileType::Symlink), "size": m.len(),
                   "modified": m.modified().ok().and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok()).map(|d| d.as_secs())})
        }).collect();
    entries.sort_by_key(|e| (!e["dir"].as_bool().unwrap_or(false), e["name"].as_str().unwrap_or("").to_lowercase()));
    Ok(json!({"path": full, "entries": entries}))
}

/// Save one remote file to a place chosen in a save dialog. Returns the number of bytes, or null if cancelled.
#[tauri::command]
pub async fn sftp_download(app: tauri::AppHandle, st: State<'_, App>, id: u32, remote: String) -> Result<Value, String> {
    let sftp = sftp_of(&st, id).await?;
    let Some(dest) = app.dialog().file().set_file_name(leaf(&remote)).blocking_save_file() else { return Ok(Value::Null) };
    let dest = dest.into_path().map_err(|e| e.to_string())?;
    let mut src = sftp.open(remote).await.map_err(|e| e.to_string())?;
    let mut out = tokio::fs::File::create(&dest).await.map_err(|e| format!("Cannot write {}: {e}", dest.display()))?;
    let n = tokio::io::copy(&mut src, &mut out).await.map_err(|e| e.to_string())?;
    out.flush().await.map_err(|e| e.to_string())?;
    Ok(json!(n))
}

/// Send files chosen in an open dialog into the remote folder `dir`. Returns how many were sent, or null if cancelled.
#[tauri::command]
pub async fn sftp_upload(app: tauri::AppHandle, st: State<'_, App>, id: u32, dir: String) -> Result<Value, String> {
    let sftp = sftp_of(&st, id).await?;
    let Some(files) = app.dialog().file().blocking_pick_files() else { return Ok(Value::Null) };
    let mut sent = 0;
    for f in files {
        let path = f.into_path().map_err(|e| e.to_string())?;
        let name = path.file_name().map(|n| n.to_string_lossy().to_string()).ok_or("That file has no name.")?;
        let mut src = tokio::fs::File::open(&path).await.map_err(|e| format!("Cannot read {}: {e}", path.display()))?;
        let mut dst = sftp.create(join(&dir, &leaf(&name))).await.map_err(|e| e.to_string())?;
        let mut buf = vec![0u8; 64 * 1024];
        loop {
            let n = src.read(&mut buf).await.map_err(|e| e.to_string())?;
            if n == 0 { break; }
            dst.write_all(&buf[..n]).await.map_err(|e| e.to_string())?;
        }
        dst.shutdown().await.map_err(|e| e.to_string())?;
        sent += 1;
    }
    Ok(json!(sent))
}

#[tauri::command]
pub async fn sftp_mkdir(st: State<'_, App>, id: u32, path: String) -> Result<(), String> {
    sftp_of(&st, id).await?.create_dir(path).await.map_err(|e| e.to_string())
}

#[tauri::command]
pub async fn sftp_rename(st: State<'_, App>, id: u32, from: String, to: String) -> Result<(), String> {
    sftp_of(&st, id).await?.rename(from, to).await.map_err(|e| e.to_string())
}

/// Delete a file, or an empty folder (`dir`). A folder with things in it is refused by the device, not emptied here.
#[tauri::command]
pub async fn sftp_remove(st: State<'_, App>, id: u32, path: String, dir: bool) -> Result<(), String> {
    let sftp = sftp_of(&st, id).await?;
    if dir { sftp.remove_dir(path).await } else { sftp.remove_file(path).await }.map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_are_kept_to_their_last_part() {
        assert_eq!(leaf("../../etc/passwd"), "passwd");
        assert_eq!(leaf("C:\\x\\y.txt"), "y.txt");
        assert_eq!(leaf("plain.cfg"), "plain.cfg");
        assert_eq!(join("/tmp", "a"), "/tmp/a");
        assert_eq!(join("/", "a"), "/a");
    }
}

// Roles (viewer, operator, admin), which commands each may send over the web, and which events each may see.
use super::*;

// ---------- roles ----------

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Role {
    Viewer,
    Operator,
    Admin,
}

impl Role {
    pub fn name(self) -> &'static str {
        match self { Role::Viewer => "viewer", Role::Operator => "operator", Role::Admin => "admin" }
    }
    pub fn parse(s: &str) -> Option<Role> {
        match s { "viewer" => Some(Role::Viewer), "operator" => Some(Role::Operator), "admin" => Some(Role::Admin), _ => None }
    }
}

/// Every command the window can send, and the least role that may send it over the web. A command that is not here is refused,
/// so a command added to the app later is closed to the web until someone decides. None = never over the web.
///  viewer   sees the sessions' output and the saved sessions
///  operator also opens sessions, types into them, runs plugins
///  admin    everything else: settings, saved sessions, vault, NetBox, plugins' code, AI switches, the local terminal, users
pub fn required_role(cmd: &str) -> Option<Role> {
    use Role::*;
    Some(match cmd {
        "config_load" | "mcp_status" | "vault_status" | "hc_status" | "plugin_list" | "ssh_list" | "ssh_snapshot" | "policy_get" | "policy_test" | "policy_summary" | "policy_preset" | "web_me" | "app_info" => Viewer,
        "ssh_connect" | "serial_connect" | "tcp_connect" | "serial_ports" | "serial_break" | "ssh_write" | "ssh_resize" | "ssh_close" | "ssh_rename"
        | "set_active" | "set_pager" | "plugin_run" | "plugin_read" | "secret_resolve" | "vault_list" | "vault_touch" => Operator,
        "config_save" | "ssh_forget_host_key" | "ssh_send_login" | "log_start" | "log_stop" | "policy_set" | "set_app_control" | "set_review_timeout" | "app_reply" | "app_claim"
        | "vault_create" | "vault_unlock" | "vault_lock" | "vault_change_password" | "vault_save_credential" | "vault_delete_credential"
        | "vault_reveal" | "vault_netbox_get" | "vault_netbox_set" | "vault_set_idle" | "netbox_test" | "netbox_fetch"
        | "plugin_write" | "plugin_remove" | "plugin_sync" | "hc_defaults" | "hc_login" | "hc_use_cli" | "hc_logout" | "secret_list" | "secret_set"
        | "secret_delete" | "secret_sync" | "secret_layout" | "prompt_info" | "prompt_use_default" | "prompt_reset" | "prompt_read"
        | "prompt_write" | "pty_start" | "pty_write" | "pty_resize" | "pty_kill" | "pty_list" | "pty_snapshot" | "shells"
        | "web_users_list" | "web_users_add" | "web_users_set" | "web_users_delete" | "web_audit" => Admin,
        // these open a file dialog or an editor on the computer the app runs on, or end the app
        "quit" | "vault_bio_status" | "vault_bio_enable" | "vault_bio_disable" | "vault_unlock_bio" | "startup_session" | "session_shortcut" | "export_sessions" | "export_netbox" | "import_sessions" | "import_securecrt" | "window_open" | "sftp_list" | "sftp_download" | "sftp_upload" | "sftp_mkdir" | "sftp_rename" | "sftp_remove" | "vault_backup" | "prompt_choose" | "prompt_open" => return None,
        _ => return None,
    })
}

/// Who may see an event the app emits.
pub fn event_visible(role: Role, event: &str) -> bool {
    match event {
        "ssh-data" | "ssh-closed" | "ssh-opened" | "ssh-renamed" | "ssh-health" | "log-error" | "web-resync" | "config-changed" | "policy-changed" | "scope-changed" => true,
        "vault-locked" | "prompt-problem" => role >= Role::Operator,
        "pty-data" | "pty-exit" | "pty-opened" | "app-request" => role >= Role::Admin,
        _ => false,
    }
}

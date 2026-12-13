// NetBox client. Read-only: fetches devices (and optionally virtual machines) and flattens each into a simple record
// that the UI filters and templates (ui/netbox-sync.js). The token stays in this process; the UI never sees it.
use serde_json::{json, Map, Value};
use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

pub struct Conn {
    pub url: String,
    pub token: String,
}

const PAGE: usize = 1000;
const CAP: usize = 25_000; // stop here rather than pull an unbounded inventory

pub(crate) fn agent() -> Result<ureq::Agent, String> {
    // The operating system's certificate store, so a NetBox signed by an internal CA works once the OS trusts that CA.
    let tls = native_tls::TlsConnector::new().map_err(|e| format!("Could not set up TLS: {e}"))?;
    Ok(ureq::AgentBuilder::new()
        .tls_connector(Arc::new(tls))
        .timeout_connect(Duration::from_secs(10))
        .timeout(Duration::from_secs(120))
        .build())
}

/// NetBox 4.x "v2" tokens start with nbt_ and use Bearer; older tokens use the Token scheme.
fn auth(token: &str) -> String {
    if token.starts_with("nbt_") { format!("Bearer {token}") } else { format!("Token {token}") }
}

fn get(agent: &ureq::Agent, conn: &Conn, path: &str) -> Result<Value, String> {
    let url = format!("{}{}", conn.url.trim_end_matches('/'), path);
    match agent.get(&url).set("Authorization", &auth(&conn.token)).set("Accept", "application/json").call() {
        // Read up to 256 MB a page: a broken or hostile server could otherwise send an endless body. Far above a real page.
        Ok(r) => serde_json::from_reader(std::io::Read::take(r.into_reader(), 256 << 20)).map_err(|e| format!("NetBox sent something that is not JSON: {e}")),
        Err(ureq::Error::Status(code, r)) => Err(match code {
            // the token is not sent along a redirect (http to https, say), so the new address answers as if it had none
            401 | 403 if !r.get_url().eq_ignore_ascii_case(&url) => format!("NetBox sent the request on to {}, and the token is not sent along. Enter that address under NetBox address.",
                                                     r.get_url().split("/api/").next().unwrap_or("")),
            401 | 403 => "NetBox refused the token. Check that it is correct and allowed to read devices and sites.".to_string(),
            404 => "NetBox answered 404. The address should be the base URL, such as https://netbox.example.com.".to_string(),
            400 => "NetBox rejected the query. Check the filters under What to sync.".to_string(),
            c => format!("NetBox answered HTTP {c}."),
        }),
        Err(ureq::Error::Transport(t)) => Err(format!(
            "Could not reach NetBox: {t}. Check the address and that this computer can reach it. If this mentions a certificate, the operating system must trust NetBox's certificate."
        )),
    }
}

/// The path-and-query of a "next page" link, so it is always requested from the address the user configured
/// (NetBox behind a proxy may report a different host in its links, and the token must only go to the configured one).
fn api_path(next: &str) -> Option<String> {
    next.find("/api/").map(|i| next[i..].to_string())
}

fn get_all(agent: &ureq::Agent, conn: &Conn, first: &str) -> Result<Vec<Value>, String> {
    let (mut out, mut next) = (Vec::new(), Some(first.to_string()));
    while let Some(path) = next.take() {
        let page = get(agent, conn, &path)?;
        match page["results"].as_array() {
            Some(rows) if !rows.is_empty() => out.extend(rows.iter().cloned()),
            _ => break, // an empty page that still links on would loop for ever
        }
        if out.len() > CAP {
            return Err(format!("More than {CAP} items matched. Narrow the query under What to sync."));
        }
        next = page["next"].as_str().and_then(api_path);
    }
    Ok(out)
}

/// Extra API filters typed by the user, such as `status=active&site=main`. Only characters that belong in a query.
fn clean_query(q: &str) -> Result<String, String> {
    let q = q.trim().trim_start_matches(['?', '&']);
    if q.chars().any(|c| !(c.is_ascii_alphanumeric() || "_-=&.,:%+*~!".contains(c))) {
        return Err("The query may only use letters, digits and _ - = & . , : % + with no spaces. Example: status=active&site=main".into());
    }
    for part in q.split('&') {
        let key = part.split('=').next().unwrap_or("");
        if matches!(key, "limit" | "offset" | "cursor" | "brief" | "fields" | "omit" | "format") {
            return Err(format!("Remove {key}= from the query; the app sets it itself."));
        }
    }
    Ok(q.to_string())
}

/// Text from NetBox, which becomes session names, hosts and folders the AI and approval boxes show: control, bidi and
/// zero-width characters become spaces.
fn s(v: &Value) -> String {
    text(v.as_str().unwrap_or(""))
}
fn text(t: &str) -> String {
    t.chars().map(|c| if crate::connlog::hidden(c) { ' ' } else { c }).collect()
}
fn nm(v: &Value) -> String {
    s(&v["name"])
}
fn sl(v: &Value) -> String {
    s(&v["slug"])
}

/// The first address NetBox knows for the device, without the prefix length.
fn address(d: &Value) -> String {
    for key in ["primary_ip4", "primary_ip", "oob_ip", "primary_ip6"] {
        let a = s(&d[key]["address"]);
        if let Some(host) = a.split('/').next().filter(|h| !h.is_empty()) {
            return host.to_string();
        }
    }
    String::new()
}

fn custom_fields(d: &Value) -> Value {
    let mut out = Map::new();
    if let Some(cf) = d["custom_fields"].as_object() {
        for (k, v) in cf {
            let text = match v {
                Value::String(x) => text(x),
                Value::Number(n) => n.to_string(),
                Value::Bool(b) => b.to_string(),
                _ => continue, // null, lists and objects are not useful in a template
            };
            out.insert(k.clone(), Value::String(text));
        }
    }
    Value::Object(out)
}

#[derive(Default, Clone)]
struct Site {
    region: (String, String),
    group: (String, String),
    tenant: (String, String),
}

fn name_slug(v: &Value) -> (String, String) {
    (nm(v), sl(v))
}

fn sites_by_id(rows: &[Value]) -> HashMap<i64, Site> {
    rows.iter()
        .filter_map(|r| {
            Some((r["id"].as_i64()?, Site { region: name_slug(&r["region"]), group: name_slug(&r["group"]), tenant: name_slug(&r["tenant"]) }))
        })
        .collect()
}

fn record(kind: &str, d: &Value, sites: &HashMap<i64, Site>) -> Value {
    let site = sites.get(&d["site"]["id"].as_i64().unwrap_or(-1)).cloned().unwrap_or_default();
    let role = if d["role"].is_object() { &d["role"] } else { &d["device_role"] }; // 4.x: role, 3.x: device_role
    let tenant = if d["tenant"].is_object() { name_slug(&d["tenant"]) } else { site.tenant.clone() };
    let tag_list = d["tags"].as_array().cloned().unwrap_or_default();
    let id = d["id"].as_i64().unwrap_or(0);
    let name = Some(s(&d["name"])).filter(|n| !n.is_empty()).unwrap_or_else(|| format!("{kind}-{id}"));
    json!({
        "kind": kind, "id": id, "name": name,
        "status": s(&d["status"]["value"]),
        "role": nm(role), "role_slug": sl(role),
        "device_type": s(&d["device_type"]["model"]), "manufacturer": nm(&d["device_type"]["manufacturer"]),
        "platform": nm(&d["platform"]), "platform_slug": sl(&d["platform"]),
        "site": nm(&d["site"]), "site_slug": sl(&d["site"]),
        "site_group": site.group.0, "site_group_slug": site.group.1,
        "region": site.region.0, "region_slug": site.region.1,
        "tenant": tenant.0, "tenant_slug": tenant.1,
        "location": nm(&d["location"]), "rack": nm(&d["rack"]),
        "ip": address(d), "serial": s(&d["serial"]), "description": s(&d["description"]),
        "tags": tag_list.iter().map(nm).collect::<Vec<_>>(), "tag_slugs": tag_list.iter().map(sl).collect::<Vec<_>>(),
        "cf": custom_fields(d),
    })
}

/// NetBox's version, which also proves the address and token work.
pub fn version(conn: &Conn) -> Result<String, String> {
    let status = get(&agent()?, conn, "/api/status/")?;
    Ok(s(&status["netbox-version"]))
}

/// Only what can appear in a hostname, IP address or device name, so it is safe inside a query string.
fn plain(v: &str) -> bool {
    !v.is_empty() && v.len() <= 253 && v.chars().all(|c| c.is_ascii_alphanumeric() || "-_.:".contains(c))
}

/// Percent-encoding for one query value.
fn enc(s: &str) -> String {
    s.bytes().map(|b| if b.is_ascii_alphanumeric() || b"-_.~".contains(&b) { (b as char).to_string() } else { format!("%{b:02X}") }).collect()
}

/// {"platform": ["ios", "nxos"], "has_primary_ip": true} as `has_primary_ip=true&platform=ios&platform=nxos`. A list repeats the name.
fn query_string(q: &Value) -> Result<String, String> {
    let o = match q {
        Value::Null => return Ok(String::new()),
        Value::Object(o) => o,
        _ => return Err("\"query\" must be an object such as {\"tag\": \"scan\"}.".into()),
    };
    let mut parts = vec![];
    for (k, v) in o {
        if k.is_empty() || !k.chars().all(|c| c.is_ascii_alphanumeric() || "_-.".contains(c)) {
            return Err(format!("{k:?} is not a valid query name."));
        }
        if matches!(k.as_str(), "limit" | "offset" | "cursor" | "brief" | "fields" | "omit" | "format") {
            return Err(format!("Remove {k} from the query; the app sets it itself (use \"fields\" on the request to trim results)."));
        }
        for x in v.as_array().map(|a| a.iter().collect()).unwrap_or_else(|| vec![v]) {
            let text = match x {
                Value::String(s) => s.clone(),
                Value::Number(n) => n.to_string(),
                Value::Bool(b) => b.to_string(),
                _ => return Err(format!("The value of {k} must be text, a number, true/false, or a list of those.")),
            };
            parts.push(format!("{k}={}", enc(&text)));
        }
    }
    Ok(parts.join("&"))
}

/// Keep only `fields` ("name", "primary_ip4.address", "custom_fields.*") of an object, or of every object in a list.
/// A field the object lacks comes back as null, so a plugin never trips over a different NetBox version.
fn project(v: &Value, fields: &[&str]) -> Value {
    if let Value::Array(a) = v {
        return Value::Array(a.iter().map(|x| project(x, fields)).collect());
    }
    let mut out = json!({});
    for f in fields {
        put(&mut out, &f.split('.').collect::<Vec<_>>(), v);
    }
    out
}

fn put(out: &mut Value, parts: &[&str], src: &Value) {
    let (head, rest) = (parts[0], &parts[1..]);
    if head == "*" {
        if let (Some(o), Some(s)) = (out.as_object_mut(), src.as_object()) {
            o.extend(s.iter().map(|(k, x)| (k.clone(), x.clone())));
        }
        return;
    }
    let child = src.get(head).cloned().unwrap_or(Value::Null);
    if rest.is_empty() {
        out[head] = child;
    } else {
        if !out[head].is_object() {
            out[head] = json!({});
        }
        put(&mut out[head], rest, &child);
    }
}

/// A NetBox device (the full record) found by IP address or by name: the first of `by` that matches.
fn lookup_device(agent: &ureq::Agent, conn: &Conn, by: &[Value]) -> Result<Value, String> {
    let wanted: Vec<&str> = by.iter().filter_map(|b| b.as_str()).filter(|b| plain(b)).collect();
    for t in &wanted {
        if t.parse::<std::net::IpAddr>().is_ok() {
            let ips = get(agent, conn, &format!("/api/ipam/ip-addresses/?address={}", enc(t)))?;
            if let Some(id) = ips["results"].as_array().and_then(|r| r.iter().find_map(|ip| ip["assigned_object"]["device"]["id"].as_i64())) {
                return get(agent, conn, &format!("/api/dcim/devices/{id}/"));
            }
        } else if let Some(d) = get(agent, conn, &format!("/api/dcim/devices/?name={}", enc(t)))?["results"].get(0).filter(|d| d.is_object()) {
            return Ok(d.clone());
        }
    }
    Err(format!("NetBox has no device matching {}.", if wanted.is_empty() { "(nothing to look for)".to_string() } else { wanted.join(" or ") }))
}

/// One data request for a plugin, already filled in. Read-only by construction: only GET, only under /api/ of the configured
/// NetBox, every query value encoded, results paged and capped. Either {"lookup": "device", "by": [ip or name, ...]} or
/// {"path": "/api/...", "query": {...}}, plus optional "fields" to trim the result. Returns the object, or the list of objects.
pub fn fetch_entry(conn: &Conn, e: &Value) -> Result<Value, String> {
    let agent = agent()?;
    let raw = match (e["lookup"].as_str(), e["path"].as_str()) {
        (Some("device"), _) => lookup_device(&agent, conn, e["by"].as_array().map(|a| a.as_slice()).unwrap_or(&[]))?,
        (Some(other), _) => return Err(format!("Unknown lookup {other:?}. The one that exists is \"device\".")),
        (None, Some(path)) => {
            if !path.starts_with("/api/") || path.contains("..") || !path.chars().all(|c| c.is_ascii_alphanumeric() || "-_./".contains(c)) {
                return Err(format!("{path:?} is not allowed: a path must start with /api/ and use only letters, digits and - _ . /"));
            }
            let q = query_string(&e["query"])?;
            let first = get(&agent, conn, &format!("{path}?{}limit={PAGE}", if q.is_empty() { String::new() } else { format!("{q}&") }))?;
            match first["results"].as_array() {
                None => first, // a single object (a detail endpoint)
                Some(rows) => {
                    let (mut out, mut next) = (rows.clone(), first["next"].as_str().and_then(api_path));
                    while let Some(n) = next.take() {
                        let page = get(&agent, conn, &n)?;
                        match page["results"].as_array() {
                            Some(rows) if !rows.is_empty() => out.extend(rows.iter().cloned()),
                            _ => break, // as in get_all
                        }
                        if out.len() > CAP {
                            return Err(format!("More than {CAP} items matched. Narrow the query."));
                        }
                        next = page["next"].as_str().and_then(api_path);
                    }
                    Value::Array(out)
                }
            }
        }
        _ => return Err("A NetBox request needs a \"path\" (with an optional \"query\") or a \"lookup\".".into()),
    };
    Ok(match e["fields"].as_array() {
        Some(f) => project(&raw, &f.iter().filter_map(|x| x.as_str()).collect::<Vec<_>>()),
        None => raw,
    })
}

/// One "console" record per cabled console-server port: the device on the other end of the cable (its site and role), but
/// reached through the console server's address, with the port number in `console_port`. Both devices must be in `records`.
fn console_records(ports: &[Value], records: &[Value]) -> Vec<Value> {
    let by_id: HashMap<i64, &Value> = records.iter().filter(|r| r["kind"] == "device").filter_map(|r| Some((r["id"].as_i64()?, r))).collect();
    ports
        .iter()
        .filter_map(|p| {
            let peer = by_id.get(&p["link_peers"][0]["device"]["id"].as_i64()?)?;
            let server = by_id.get(&p["device"]["id"].as_i64()?)?;
            let n: u32 = s(&p["name"]).trim_start_matches(|c: char| !c.is_ascii_digit()).parse().ok()?; // "Port 12" -> 12
            let ip = s(&server["ip"]);
            if ip.is_empty() {
                return None;
            }
            let mut r = (*peer).clone();
            r["kind"] = json!("console");
            r["id"] = p["id"].clone();
            r["ip"] = json!(ip);
            r["console_port"] = json!(n);
            r["console_server"] = server["name"].clone();
            r["console_server_role"] = server["role"].clone();
            r["console_server_role_slug"] = server["role_slug"].clone();
            Some(r)
        })
        .collect()
}

/// Devices (and optionally virtual machines) as flat records. `query` and `vm_query` are extra NetBox API filters.
pub fn fetch(conn: &Conn, query: &str, include_vms: bool, vm_query: &str) -> Result<Value, String> {
    let (agent, query, vm_query) = (agent()?, clean_query(query)?, clean_query(vm_query)?);
    let more = |q: &str| if q.is_empty() { String::new() } else { format!("&{q}") };
    // Region and site group live on the site, not on the device, so the sites come first.
    let sites = sites_by_id(&get_all(&agent, conn, &format!("/api/dcim/sites/?limit={PAGE}"))?);
    let devices = get_all(&agent, conn, &format!("/api/dcim/devices/?limit={PAGE}{}", more(&query)))?;
    let mut records: Vec<Value> = devices.iter().map(|d| record("device", d, &sites)).collect();
    let mut vms = 0;
    if include_vms {
        let rows = get_all(&agent, conn, &format!("/api/virtualization/virtual-machines/?limit={PAGE}{}", more(&vm_query)))?;
        vms = rows.len();
        records.extend(rows.iter().map(|d| record("virtual_machine", d, &sites)));
    }
    let ports = get_all(&agent, conn, &format!("/api/dcim/console-server-ports/?limit={PAGE}&cabled=true"))?;
    let consoles = console_records(&ports, &records);
    records.extend(consoles);
    Ok(json!({"records": records, "devices": devices.len(), "vms": vms, "sites": sites.len()}))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::sync::Mutex;

    fn device_4x() -> Value {
        json!({
            "id": 42, "name": "EC-2H4-9300S-4", "status": {"value": "active", "label": "Active"},
            "role": {"name": "Access Switch", "slug": "access-switch"},
            "device_type": {"model": "C9300-48P", "manufacturer": {"name": "Cisco", "slug": "cisco"}},
            "platform": {"name": "IOS-XE", "slug": "ios-xe"},
            "site": {"id": 7, "name": "East Campus", "slug": "ec"},
            "tenant": null, "location": {"name": "MDF"}, "rack": null,
            "primary_ip4": {"address": "10.12.4.21/24"}, "primary_ip": {"address": "10.12.4.21/24"},
            "tags": [{"name": "Managed", "slug": "managed"}, {"name": "Core Ring", "slug": "core-ring"}],
            "custom_fields": {"zone": "a", "https": true, "uptime": 12, "gone": null, "nested": {"x": 1}},
            "serial": "FOC123", "description": "",
        })
    }

    fn sites() -> HashMap<i64, Site> {
        sites_by_id(&[json!({"id": 7, "name": "East Campus", "region": {"name": "West", "slug": "west"},
            "group": {"name": "Hospitals", "slug": "hospitals"}, "tenant": {"name": "ExampleCo", "slug": "exampleco"}})])
    }

    #[test]
    fn a_device_is_flattened_with_site_details() {
        let r = record("device", &device_4x(), &sites());
        assert_eq!(r["name"], "EC-2H4-9300S-4");
        assert_eq!(r["kind"], "device");
        assert_eq!((r["role"].as_str(), r["role_slug"].as_str()), (Some("Access Switch"), Some("access-switch")));
        assert_eq!((r["manufacturer"].as_str(), r["device_type"].as_str()), (Some("Cisco"), Some("C9300-48P")));
        assert_eq!(r["platform"], "IOS-XE");
        assert_eq!((r["region"].as_str(), r["site_group"].as_str()), (Some("West"), Some("Hospitals")));
        assert_eq!(r["tenant"], "ExampleCo", "falls back to the site's tenant when the device has none");
        assert_eq!(r["ip"], "10.12.4.21", "the prefix length is removed");
        assert_eq!(r["location"], "MDF");
        assert_eq!(r["rack"], "");
        assert_eq!(r["tags"], json!(["Managed", "Core Ring"]));
        assert_eq!(r["tag_slugs"], json!(["managed", "core-ring"]));
        assert_eq!(r["cf"], json!({"zone": "a", "https": "true", "uptime": "12"}), "only simple custom fields, as text");
    }

    #[test]
    fn older_netbox_and_sparse_devices_do_not_break_it() {
        let old = json!({"id": 5, "name": "x", "device_role": {"name": "Core", "slug": "core"}, "site": {"id": 999}, "tags": []});
        let r = record("device", &old, &sites());
        assert_eq!(r["role"], "Core");
        assert_eq!((r["region"].as_str(), r["ip"].as_str(), r["status"].as_str()), (Some(""), Some(""), Some("")));
        let unnamed = record("device", &json!({"id": 9, "name": null}), &HashMap::new());
        assert_eq!(unnamed["name"], "device-9");
        let vm = record("virtual_machine", &json!({"id": 3, "name": "vm3", "primary_ip4": {"address": "10.1.1.3/32"}}), &sites());
        assert_eq!((vm["kind"].as_str(), vm["ip"].as_str()), (Some("virtual_machine"), Some("10.1.1.3")));
    }

    #[test]
    fn the_address_falls_back_through_the_ip_fields() {
        assert_eq!(address(&json!({"oob_ip": {"address": "192.0.2.5/24"}})), "192.0.2.5");
        assert_eq!(address(&json!({"primary_ip6": {"address": "2001:db8::1/64"}})), "2001:db8::1");
        assert_eq!(address(&json!({})), "");
    }

    #[test]
    fn query_filters_are_checked() {
        assert_eq!(clean_query("  ?status=active&site=main ").unwrap(), "status=active&site=main");
        assert_eq!(clean_query("").unwrap(), "");
        assert!(clean_query("status=active site=x").is_err(), "spaces");
        assert!(clean_query("status=a#b").is_err(), "fragment");
        assert!(clean_query("a=b\r\nHost: evil").is_err(), "header injection");
        assert!(clean_query("limit=5").unwrap_err().contains("limit"));
        assert!(clean_query("x=1&offset=9").is_err());
    }

    #[test]
    fn token_scheme_follows_the_token_style() {
        assert_eq!(auth("abc123"), "Token abc123");
        assert_eq!(auth("nbt_key.secret"), "Bearer nbt_key.secret");
    }

    #[test]
    fn next_links_are_reduced_to_a_path_on_the_configured_server() {
        assert_eq!(api_path("https://other.host/api/dcim/devices/?limit=1&offset=1").as_deref(), Some("/api/dcim/devices/?limit=1&offset=1"));
        assert_eq!(api_path("http://x/netbox/api/dcim/devices/?offset=2").as_deref(), Some("/api/dcim/devices/?offset=2"));
        assert_eq!(api_path("not a link"), None);
    }

    /// A one-shot fake NetBox: answers each request from `routes` (matched by path prefix), records what it was asked.
    fn fake_netbox(routes: Vec<(&'static str, u16, String)>) -> (String, Arc<Mutex<Vec<String>>>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = format!("http://{}", listener.local_addr().unwrap());
        let seen = Arc::new(Mutex::new(Vec::new()));
        let log = seen.clone();
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut st) = stream else { break };
                let mut buf = [0u8; 4096];
                let n = st.read(&mut buf).unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]).to_string();
                let path = req.lines().next().unwrap_or("").split(' ').nth(1).unwrap_or("").to_string();
                let auth = req.lines().find(|l| l.to_lowercase().starts_with("authorization:")).unwrap_or("").to_string();
                log.lock().unwrap().push(format!("{path} | {auth}"));
                let (code, body) = routes.iter().find(|(p, _, _)| path.starts_with(p)).map(|(_, c, b)| (*c, b.clone())).unwrap_or((404, "{}".into()));
                let (moved, body) = if (300..400).contains(&code) { (format!("Location: {body}\r\n"), String::new()) } else { (String::new(), body) }; // a redirect's body is where to
                let reply = format!("HTTP/1.1 {code} X\r\n{moved}Content-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
                let _ = st.write_all(reply.as_bytes());
            }
        });
        (addr, seen)
    }

    #[test]
    fn fetch_pages_through_results_sends_the_token_and_stays_on_the_configured_server() {
        let page1 = json!({"results": [device_4x()], "next": "http://elsewhere.invalid/api/dcim/devices/?limit=1000&offset=1&status=active"});
        let page2 = json!({"results": [{"id": 43, "name": "EC-core-1", "site": {"id": 7}, "primary_ip4": {"address": "10.12.0.1/24"}}], "next": null});
        let site_rows = json!({"results": [{"id": 7, "name": "East Campus", "region": {"name": "West", "slug": "west"}}], "next": null});
        let (url, seen) = fake_netbox(vec![
            ("/api/dcim/sites/", 200, site_rows.to_string()),
            ("/api/dcim/console-server-ports/", 200, json!({"results": [], "next": null}).to_string()),
            ("/api/dcim/devices/?limit=1000&offset=1", 200, page2.to_string()),
            ("/api/dcim/devices/", 200, page1.to_string()),
        ]);
        let out = fetch(&Conn { url, token: "tok123".into() }, "status=active", false, "").unwrap();
        assert_eq!(out["devices"], 2);
        let names: Vec<&str> = out["records"].as_array().unwrap().iter().map(|r| r["name"].as_str().unwrap()).collect();
        assert_eq!(names, ["EC-2H4-9300S-4", "EC-core-1"]);
        assert_eq!(out["records"][1]["region"], "West", "site details reach devices on a later page too");
        let log = seen.lock().unwrap().clone();
        assert_eq!(log.len(), 4, "sites, two pages of devices, console ports, nothing sent to the other host: {log:?}");
        assert!(log.iter().all(|l| l.to_lowercase().contains("authorization: token tok123")), "{log:?}");
        assert!(log[1].starts_with("/api/dcim/devices/?limit=1000&status=active"), "the user's filter is sent: {log:?}");
    }

    #[test]
    fn a_cabled_console_port_becomes_a_record_of_the_device_on_the_other_end() {
        let rec = |id: i64, name: &str, ip: &str, role: &str| json!({"kind": "device", "id": id, "name": name, "ip": ip, "role": role, "role_slug": role.to_lowercase()});
        let records = [rec(1, "oob-01", "10.0.0.5", "Console Server"), rec(2, "core-1", "10.0.1.1", "Core"), rec(3, "nomgmt", "", "Console Server")];
        let port = |id: i64, srv: i64, name: &str, peer: i64| json!({"id": id, "name": name, "device": {"id": srv}, "link_peers": [{"device": {"id": peer}}]});
        let ports = [port(10, 1, "Port 3", 2), port(11, 1, "Port X", 2), port(12, 3, "Port 1", 2), port(13, 1, "Port 4", 99)];
        let out = console_records(&ports, &records);
        assert_eq!(out.len(), 1, "no number, no console-server address, or an unknown device: skipped");
        assert_eq!((out[0]["kind"].as_str(), out[0]["name"].as_str(), out[0]["role"].as_str()), (Some("console"), Some("core-1"), Some("Core")));
        assert_eq!((out[0]["console_server"].as_str(), out[0]["console_server_role"].as_str()), (Some("oob-01"), Some("Console Server")));
        assert_eq!((out[0]["id"].as_i64(), out[0]["ip"].as_str(), out[0]["console_port"].as_i64()), (Some(10), Some("10.0.0.5"), Some(3)));
    }

    #[test]
    fn a_bad_token_and_a_wrong_address_are_explained() {
        let (url, _) = fake_netbox(vec![("/api/status/", 401, "{}".into())]);
        let err = version(&Conn { url, token: "bad".into() }).unwrap_err();
        assert!(err.contains("refused the token"), "{err}");
        let (url, _) = fake_netbox(vec![]);
        assert!(version(&Conn { url, token: "t".into() }).unwrap_err().contains("404"));
        let down = version(&Conn { url: "http://127.0.0.1:1".into(), token: "t".into() }).unwrap_err();
        assert!(down.contains("Could not reach NetBox"), "{down}");
        // a redirect (http to https, say): the token is not sent along, which must not read as a wrong token
        let (url, seen) = fake_netbox(vec![("/api/status/", 301, "/new/api/status/".into()), ("/new/", 401, "{}".into())]);
        let err = version(&Conn { url: url.clone(), token: "t".into() }).unwrap_err();
        assert!(err.contains(&format!("on to {url}/new,")) && !err.contains("refused"), "{err}");
        assert!(seen.lock().unwrap()[1].ends_with("| "), "no token to the new address: {:?}", seen.lock().unwrap());
    }

    #[test]
    fn queries_repeat_lists_encode_values_and_refuse_odd_names() {
        let q = query_string(&json!({"has_primary_ip": true, "platform": ["ios", "iosxe", "nxos"], "name": "a b&c"})).unwrap();
        assert_eq!(q, "has_primary_ip=true&name=a%20b%26c&platform=ios&platform=iosxe&platform=nxos");
        assert_eq!(query_string(&Value::Null).unwrap(), "");
        assert!(query_string(&json!({"limit": 5})).unwrap_err().contains("limit"));
        assert!(query_string(&json!({"a=b&c": "x"})).is_err());
        assert!(query_string(&json!({"a": {"x": 1}})).is_err());
        assert!(query_string(&json!(["x"])).is_err());
    }

    #[test]
    fn fields_are_trimmed_and_missing_ones_are_null() {
        let d = json!({"name": "sw1", "primary_ip4": {"address": "10.1.1.1/24", "id": 9}, "platform": null, "custom_fields": {"dns": ["a"], "x": 1}, "big": "drop"});
        let f = ["name", "primary_ip4.address", "platform.slug", "custom_fields.*", "nothing", "site.id"];
        assert_eq!(project(&d, &f), json!({"name": "sw1", "primary_ip4": {"address": "10.1.1.1/24"}, "platform": {"slug": null},
            "custom_fields": {"dns": ["a"], "x": 1}, "nothing": null, "site": {"id": null}}));
        assert_eq!(project(&json!([d.clone(), d]), &["name"]), json!([{"name": "sw1"}, {"name": "sw1"}]), "every item of a list");
    }

    #[test]
    fn a_tagged_list_is_fetched_with_the_filters_paged_and_trimmed() {
        let page = json!({"results": [{"address": "10.0.0.1/32", "id": 1, "tags": []}, {"address": "10.0.0.2/32", "id": 2}], "next": null});
        let (url, seen) = fake_netbox(vec![("/api/ipam/ip-addresses/", 200, page.to_string())]);
        let e = json!({"path": "/api/ipam/ip-addresses/", "query": {"tag": "scan"}, "fields": ["address"]});
        assert_eq!(fetch_entry(&Conn { url, token: "t".into() }, &e).unwrap(), json!([{"address": "10.0.0.1/32"}, {"address": "10.0.0.2/32"}]));
        assert_eq!(seen.lock().unwrap()[0].split(" | ").next().unwrap(), "/api/ipam/ip-addresses/?tag=scan&limit=1000");
    }

    #[test]
    fn a_device_list_can_filter_on_several_platforms_and_a_detail_path_returns_one_object() {
        let (url, seen) = fake_netbox(vec![
            ("/api/dcim/devices/", 200, json!({"results": [{"name": "a"}], "next": null}).to_string()),
            ("/api/dcim/sites/7/", 200, json!({"id": 7, "name": "CHN", "custom_fields": {"dns": ["1.1.1.1"]}}).to_string()),
        ]);
        let c = Conn { url, token: "t".into() };
        fetch_entry(&c, &json!({"path": "/api/dcim/devices/", "query": {"platform": ["ios", "iosxe", "nxos"], "has_primary_ip": "true"}})).unwrap();
        let log = seen.lock().unwrap().clone();
        assert!(log[0].contains("platform=ios&platform=iosxe&platform=nxos") && log[0].contains("has_primary_ip=true"), "{log:?}");
        let site = fetch_entry(&c, &json!({"path": "/api/dcim/sites/7/", "fields": ["name", "custom_fields.*"]})).unwrap();
        assert_eq!(site, json!({"name": "CHN", "custom_fields": {"dns": ["1.1.1.1"]}}));
    }

    #[test]
    fn only_get_requests_under_api_are_possible() {
        let c = Conn { url: "http://127.0.0.1:1".into(), token: "t".into() }; // never reached: these are refused first
        for bad in ["/admin/", "api/x/", "/api/../admin/", "/api/x?y=1", "/api/x/#f", "https://evil/api/x/", "/api/x y/"] {
            let e = fetch_entry(&c, &json!({"path": bad})).unwrap_err();
            assert!(e.contains("not allowed"), "{bad}: {e}");
        }
        assert!(fetch_entry(&c, &json!({"path": "/api/x/", "query": {"limit": 1}})).unwrap_err().contains("limit"));
        assert!(fetch_entry(&c, &json!({})).unwrap_err().contains("needs a"));
        assert!(fetch_entry(&c, &json!({"lookup": "site"})).unwrap_err().contains("Unknown lookup"));
    }

    #[test]
    fn a_device_is_found_by_ip_then_by_name_and_odd_text_is_never_sent() {
        let ips = json!({"results": [{"assigned_object": null}, {"assigned_object": {"device": {"id": 42}}}]});
        let dev = json!({"id": 42, "name": "sw1", "site": {"id": 7}});
        let none = json!({"results": []});
        let (url, seen) = fake_netbox(vec![
            ("/api/ipam/ip-addresses/?address=10.1.1.1", 200, ips.to_string()),
            ("/api/ipam/ip-addresses/?address=10.9.9.9", 200, none.to_string()),
            ("/api/dcim/devices/42/", 200, dev.to_string()),
            ("/api/dcim/devices/?name=sw2", 200, json!({"results": [{"id": 1, "name": "sw2"}]}).to_string()),
        ]);
        let c = Conn { url, token: "t".into() };
        let by = |v: &[&str]| json!({"lookup": "device", "by": v, "fields": ["name", "site.id"]});
        assert_eq!(fetch_entry(&c, &by(&["10.1.1.1", "sw1"])).unwrap(), json!({"name": "sw1", "site": {"id": 7}}));
        assert_eq!(fetch_entry(&c, &by(&["10.9.9.9", "sw2"])).unwrap()["name"], "sw2", "falls through to the name");
        let n = seen.lock().unwrap().len();
        assert!(fetch_entry(&c, &by(&["a b&x=1", ""])).unwrap_err().contains("nothing to look for"));
        assert_eq!(seen.lock().unwrap().len(), n, "unsafe text never reaches NetBox");
    }

    #[test]
    fn an_empty_page_that_links_on_ends_the_paging() {
        let looping = json!({"results": [], "next": "http://x/api/dcim/sites/?limit=1000"}).to_string();
        let (url, seen) = fake_netbox(vec![("/api/dcim/sites/", 200, looping.clone()), ("/api/dcim/", 200, looping)]);
        let c = Conn { url, token: "t".into() };
        assert_eq!(fetch(&c, "", false, "").unwrap()["records"], json!([]));
        assert_eq!(fetch_entry(&c, &json!({"path": "/api/dcim/sites/"})).unwrap(), json!([]));
        assert_eq!(seen.lock().unwrap().len(), 5, "sites, devices, console ports, the plugin's two pages: not for ever");
    }

    #[test]
    fn hidden_characters_in_netbox_text_become_spaces() {
        let d = json!({"id": 1, "name": "sw1\r\nfake line\u{202e}x", "custom_fields": {"note": "a\u{200b}b\tc"}, "tags": [{"name": "t\u{2028}"}]});
        let r = record("device", &d, &HashMap::new());
        assert_eq!(r["name"], "sw1  fake line x");
        assert_eq!(r["cf"]["note"], "a b c");
        assert_eq!(r["tags"][0], "t ");
    }

    #[test]
    fn the_version_comes_from_the_status_endpoint() {
        let (url, _) = fake_netbox(vec![("/api/status/", 200, json!({"netbox-version": "4.3.4"}).to_string())]);
        assert_eq!(version(&Conn { url, token: "t".into() }).unwrap(), "4.3.4");
    }

    #[test]
    fn virtual_machines_use_their_own_filter() {
        let empty = json!({"results": [], "next": null}).to_string();
        let vm = json!({"results": [{"id": 1, "name": "vm1", "primary_ip4": {"address": "10.5.5.5/24"}}], "next": null}).to_string();
        let (url, seen) = fake_netbox(vec![
            ("/api/dcim/sites/", 200, empty.clone()), ("/api/dcim/devices/", 200, empty.clone()),
            ("/api/dcim/console-server-ports/", 200, empty),
            ("/api/virtualization/virtual-machines/", 200, vm),
        ]);
        let out = fetch(&Conn { url, token: "t".into() }, "status=active", true, "cluster=a").unwrap();
        assert_eq!((out["devices"].as_i64(), out["vms"].as_i64()), (Some(0), Some(1)));
        let log = seen.lock().unwrap().clone();
        assert!(log.iter().any(|l| l.starts_with("/api/virtualization/virtual-machines/?limit=1000&cluster=a")), "{log:?}");
        assert!(!log.iter().any(|l| l.contains("virtual-machines") && l.contains("status=active")), "device filters are not sent to VMs: {log:?}");
    }
}

//! RHEL 10 Anaconda-style LAN Web Installer (`http://0.0.0.0:8080`) embedded directly in `kiri-initd`.
//!
//! Runs simultaneously alongside the local `/dev/fb0` graphical installer (and `/dev/tty0` TUI)
//! whenever Kiri Linux boots in install mode (`kiri.install=1`). Shares the exact same
//! `Arc<Mutex<InstallerState>>` so changes and progress update live on both the monitor and browser.

use crate::installer::{InstallStep, InstallerState, NetworkMode, WorkloadMode};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::{Arc, Mutex};
use std::time::Duration;

const DESKTOP_INSTALLER_HTML: &str = include_str!("../assets/desktop-installer.html");

const INSTALLER_HTML: &str = r##"<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Kiri Linux Installer</title>
<style>
:root{--bg:#0F1419;--side:#121920;--surface:#171D24;--s2:#1E252D;--line:#2A313A;--ls:#36404C;--ink:#F2F0EB;--t2:#C9CDD2;--m:#98A1AC;--blue:#0D6EFD;--bh:#2B7FFF;--bt:#6EA8FE;--bs:rgba(13,110,253,.16);--mark:#E0B420;--moss:#3FB68B;--ms:rgba(63,182,139,.14);--crit:#F87171;--cs:rgba(248,113,113,.14);color-scheme:dark}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--t2);font:14px/1.5 -apple-system,BlinkMacSystemFont,"Segoe UI",sans-serif}
code,.mono{font-family:ui-monospace,SFMono-Regular,Menlo,monospace}
header{height:54px;padding:0 22px;display:flex;align-items:center;justify-content:space-between;background:var(--side);border-bottom:1px solid var(--line)}
.brand{display:flex;align-items:center;gap:10px;color:var(--ink);font-weight:600;font-size:15px}
.brand svg{width:24px;height:24px}
.badge{font:500 11px/1 ui-monospace,monospace;padding:4px 7px;border-radius:4px;border:1px solid var(--ls);background:var(--surface);color:var(--m)}
.badge.blue{border-color:var(--blue);background:var(--bs);color:var(--bt)}
.badge.moss{border-color:var(--moss);background:var(--ms);color:var(--moss)}
.wrap{max-width:980px;margin:24px auto;padding:0 16px}
.card{border:1px solid var(--ls);border-radius:8px;background:var(--surface);overflow:hidden}
.body{display:grid;grid-template-columns:220px minmax(0,1fr);min-height:460px}
.rail{border-right:1px solid var(--line);background:var(--side);padding:14px 0}
.st{display:flex;align-items:center;gap:10px;width:100%;padding:11px 16px;border:0;background:transparent;color:var(--m);text-align:left;cursor:pointer;font-size:13.5px}
.st.on{background:var(--s2);color:var(--ink);box-shadow:inset 3px 0 0 var(--blue)}
.st .n{width:22px;height:22px;border-radius:50%;border:1px solid var(--ls);display:inline-grid;place-items:center;font:600 11px/1 ui-monospace,monospace}
.st.on .n{background:var(--blue);border-color:var(--blue);color:#fff}
.st.done .n{background:var(--moss);border-color:var(--moss);color:#091A12}
main{padding:24px 26px;display:flex;flex-direction:column;gap:16px}
h2{margin:0;color:var(--ink);font-size:19px}
p.sub{margin:0;color:var(--m);font-size:13px}
.opt{display:flex;align-items:center;justify-content:space-between;gap:12px;width:100%;padding:12px 14px;border:1px solid var(--ls);border-radius:6px;background:var(--bg);color:var(--ink);text-align:left;cursor:pointer}
.opt.sel{border-color:var(--blue);background:var(--bs)}
.opt:disabled{opacity:.45;cursor:not-allowed}
.opt small{display:block;color:var(--m);font-size:12px;margin-top:2px}
.grid{display:grid;grid-template-columns:1fr 1fr;gap:12px}
label{display:block;font-size:12px;color:var(--m);margin-bottom:4px}
input{width:100%;height:34px;padding:0 10px;border:1px solid var(--ls);border-radius:5px;background:var(--bg);color:var(--ink);font-family:ui-monospace,monospace}
.warn{padding:11px 14px;border:1px solid var(--crit);border-left:3px solid var(--crit);border-radius:6px;background:var(--cs);color:#FCA5A5;font-size:13px}
.ok{padding:11px 14px;border:1px solid var(--moss);border-left:3px solid var(--moss);border-radius:6px;background:var(--ms);color:#9CE6C8;font-size:13px}
.prog{height:14px;border-radius:4px;background:var(--bg);border:1px solid var(--ls);overflow:hidden}
.prog i{display:block;height:100%;background:var(--blue);width:0%}
pre{margin:0;padding:12px;border-radius:6px;background:#070B10;border:1px solid var(--line);font:12px/1.6 ui-monospace,monospace;max-height:180px;overflow:auto;color:#C9CDD2}
.foot{margin-top:auto;padding-top:16px;border-top:1px solid var(--line);display:flex;justify-content:space-between}
.btn{height:34px;padding:0 14px;border-radius:6px;border:1px solid var(--ls);background:var(--s2);color:var(--ink);font-weight:600;cursor:pointer}
.btn.p{background:var(--blue);border-color:var(--blue);color:#fff}
.btn.p:hover:not(:disabled){background:var(--bh)}
.btn:disabled{opacity:.45;cursor:not-allowed}
@media(max-width:720px){.body{grid-template-columns:1fr}.rail{display:flex;overflow:auto;border-right:0;border-bottom:1px solid var(--line);padding:0}.grid{grid-template-columns:1fr}}
</style>
</head>
<body>
<header>
  <div class="brand">
    <svg viewBox="0 0 64 64"><g transform="translate(4 0) skewX(-8)"><rect x="12" y="10" width="44" height="34" rx="10" fill="#E0B420"/><rect x="22" y="20" width="24" height="13" rx="6.5" fill="#0F1419"/><circle cx="29.5" cy="26.5" r="2.8" fill="#E0B420"/><circle cx="38.5" cy="26.5" r="2.8" fill="#E0B420"/></g><rect x="13" y="50" width="36" height="5.5" rx="2.75" fill="#E0B420"/></svg>
    <span>Kiri Linux Live Installer</span>
    <span class="badge blue">PID 1 · Live LAN Setup</span>
  </div>
  <span class="badge moss" id="live-ip">Connected</span>
</header>
<div class="wrap"><div class="card"><div class="body"><aside class="rail" id="rail"></aside><main id="main">Loading installer state...</main></div></div></div>
<script>
let S=null, confirmTxt="";
const STEPS=[["disk","Target Disk"],["network","Network"],["workload","Workload"],["review","Review"],["installing","Install"]];
async function load(){const r=await fetch("/api/state");S=await r.json();document.getElementById("live-ip").textContent=S.live_ip;render();}
async function patch(body){await fetch("/api/config",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify(body)});await load();}
async function doInstall(){await fetch("/api/install",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({confirm:confirmTxt})});await load();}
async function doReboot(){await fetch("/api/reboot",{method:"POST"});document.getElementById("main").innerHTML='<div class="ok">Rebooting server into Kiri Linux...</div>';}
function idxOf(st){return st==="done"?4:STEPS.findIndex(x=>x[0]===st);}
function render(){
  const cur=idxOf(S.step);
  document.getElementById("rail").innerHTML=STEPS.map((x,i)=>`<button class="st ${i===cur?"on":(i<cur||S.step==="done"?"done":"")}" onclick="${i<cur&&S.step!=="installing"&&S.step!=="done"?`patch({step:'${x[0]}'})`:""}"><span class="n">${i+1}</span><span>${x[1]}</span></button>`).join("");
  const m=document.getElementById("main");
  let h="";
  if(S.step==="disk"){
    h=`<h2>Select Target Disk</h2><p class="sub">Choose the drive to partition with Kiri A/B GPT layout. Live boot media is protected.</p>`+
      S.disks.map((d,i)=>`<button class="opt ${i===S.selected_disk?"sel":""}" ${d.protected?"disabled":""} onclick="patch({selected_disk:${i}})"><div><b>${d.dev} - ${d.model}</b><small>${d.transport} · ${d.note}</small></div><span class="badge ${d.protected?"":"blue"}">${d.size}</span></button>`).join("");
  } else if(S.step==="network"){
    h=`<h2>Hostname &amp; Network</h2><p class="sub">Static IP changes are guarded by the 90-second automatic rollback watchdog.</p>
      <div class="grid"><div><label>Hostname</label><input id="i-h" value="${S.hostname}"></div><div><label>Interface</label><input id="i-if" value="${S.interface}"></div></div>
      <div style="display:flex;gap:8px"><button class="btn ${S.net_mode==="dhcp"?"p":""}" onclick="patch({net_mode:'dhcp'})">DHCP</button><button class="btn ${S.net_mode==="static"?"p":""}" onclick="patch({net_mode:'static'})">Static IPv4</button></div>`+
      (S.net_mode==="static"?`<div class="grid"><div><label>IPv4 CIDR</label><input id="i-cidr" value="${S.static_cidr}"></div><div><label>Gateway</label><input id="i-gw" value="${S.gateway}"></div></div>`:"");
  } else if(S.step==="workload"){
    const ms=[["fleet","Join Kiri Fleet","CA-pinned TLS :8443 + WireGuard mesh"],["kubernetes","Kubernetes (Kiri CRI + k3s)","Single-node or HA embedded etcd"],["containers","Standalone Containers","Kiri CRI + Docker API (0 kubelet)"]];
    h=`<h2>Workload &amp; Fleet</h2>`+ms.map(x=>`<button class="opt ${S.workload===x[0]?"sel":""}" onclick="patch({workload:'${x[0]}'})"><div><b>${x[1]}</b><small>${x[2]}</small></div></button>`).join("")+
      (S.workload==="fleet"?`<div class="grid"><div><label>Fleet URL</label><input id="i-fu" value="${S.fleet_url}"></div><div><label>Join Token</label><input id="i-ft" value="${S.join_token}"></div></div><div><label>CA SHA-256</label><input id="i-fp" value="${S.ca_fp}"></div>`:"");
  } else if(S.step==="review"){
    const d=S.disks[S.selected_disk]||{dev:"none",model:""};
    h=`<h2>Review &amp; Confirm</h2><div class="warn"><b>WARNING:</b> All data on <code>${d.dev}</code> (${d.model}) will be permanently erased. Hostname: <b>${S.hostname}</b> · Mode: <b>${S.workload}</b>.</div>
      <div><label>Type <b>INSTALL</b> to unlock:</label><input id="i-cf" value="${confirmTxt}" oninput="confirmTxt=this.value;document.getElementById('btn-go').disabled=this.value.trim().toUpperCase()!=='INSTALL'"></div>`;
  } else {
    h=`<h2>${S.step==="done"?"Installation Complete":"Installing Kiri Linux..."}</h2><div class="prog"><i style="width:${S.progress_pct}%"></i></div><pre>${S.logs.join("\n")}</pre>`+
      (S.step==="done"?`<div class="ok">Installed cleanly! Remove USB/ISO media and click Reboot Server.</div>`:"");
  }
  if(S.error) h+=`<div class="warn">${S.error}</div>`;
  const prevStep=cur>0?STEPS[cur-1][0]:null;
  const nextStep=cur<3?STEPS[cur+1][0]:null;
  h+=`<div class="foot"><button class="btn" ${!prevStep||S.step==="installing"||S.step==="done"?"disabled":""} onclick="patch({step:'${prevStep||"disk"}'})">Back</button>`+
    (S.step==="review"?`<button id="btn-go" class="btn p" ${confirmTxt.trim().toUpperCase()!=="INSTALL"?"disabled":""} onclick="doInstall()">Wipe &amp; Install</button>`:
     S.step==="done"?`<button class="btn p" onclick="doReboot()">Reboot Server</button>`:
     S.step==="installing"?`<button class="btn p" disabled>Installing...</button>`:
     `<button class="btn p" onclick="saveAndNext('${nextStep}')">Continue</button>`)+`</div>`;
  m.innerHTML=h;
}
async function saveAndNext(next){
  const body={step:next};
  const g=id=>document.getElementById(id);
  if(g("i-h")) body.hostname=g("i-h").value;
  if(g("i-if")) body.interface=g("i-if").value;
  if(g("i-cidr")) body.static_cidr=g("i-cidr").value;
  if(g("i-gw")) body.gateway=g("i-gw").value;
  if(g("i-fu")) body.fleet_url=g("i-fu").value;
  if(g("i-ft")) body.join_token=g("i-ft").value;
  if(g("i-fp")) body.ca_fp=g("i-fp").value;
  await patch(body);
}
load();
setInterval(()=>{if(S&&S.step==="installing")load();},700);
</script>
</body>
</html>
"##;

fn step_str(s: InstallStep) -> &'static str {
    match s {
        InstallStep::Disk => "disk",
        InstallStep::Network => "network",
        InstallStep::Workload => "workload",
        InstallStep::Review => "review",
        InstallStep::Installing => "installing",
        InstallStep::Done => "done",
    }
}

fn state_to_json(st: &InstallerState) -> serde_json::Value {
    let disks: Vec<serde_json::Value> = st
        .disks
        .iter()
        .map(|d| {
            serde_json::json!({
                "dev": d.dev,
                "model": d.model,
                "size": d.size_human(),
                "transport": d.transport,
                "protected": d.protected,
                "note": d.note,
            })
        })
        .collect();
    serde_json::json!({
        "step": step_str(st.step),
        "disks": disks,
        "selected_disk": st.selected_disk,
        "hostname": st.hostname,
        "interface": st.interface,
        "net_mode": if st.net_mode == NetworkMode::Dhcp { "dhcp" } else { "static" },
        "static_cidr": st.static_cidr,
        "gateway": st.gateway,
        "dns": st.dns,
        "workload": match st.workload {
            WorkloadMode::Fleet => "fleet",
            WorkloadMode::Kubernetes => "kubernetes",
            WorkloadMode::Containers => "containers",
        },
        "fleet_url": st.fleet_url,
        "ca_fp": st.ca_fp,
        "join_token": st.join_token,
        "progress_pct": st.progress_pct,
        "logs": st.logs,
        "error": st.error,
        "live_ip": st.live_ip,
        "desktop_mode": st.desktop_mode,
        "desktop_edition": st.desktop_edition,
        "desktop_user": st.desktop_user,
        "desktop_theme": st.desktop_theme,
        "desktop_autologin": st.desktop_autologin,
        "desktop_flatpak": st.desktop_flatpak,
        "desktop_kiri_runtime": st.desktop_kiri_runtime,
        "desktop_nix": st.desktop_nix,
        "desktop_timezone": st.desktop_timezone,
        "desktop_keyboard": st.desktop_keyboard,
    })
}

fn write_http(stream: &mut TcpStream, code: u16, reason: &str, ctype: &str, body: &[u8]) {
    let hdr = format!(
        "HTTP/1.1 {code} {reason}\r\nContent-Type: {ctype}\r\nContent-Length: {}\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n",
        body.len()
    );
    let _ = stream.write_all(hdr.as_bytes());
    let _ = stream.write_all(body);
    let _ = stream.flush();
}

fn handle_conn<F, R>(
    mut stream: TcpStream,
    shared: &Arc<Mutex<InstallerState>>,
    on_install: &Arc<F>,
    on_reboot: &Arc<R>,
) where
    F: Fn() + Send + Sync + 'static,
    R: Fn() + Send + Sync + 'static,
{
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let Ok(cloned) = stream.try_clone() else {
        return;
    };
    let mut reader = BufReader::new(cloned);
    let mut req_line = String::new();
    if reader.read_line(&mut req_line).unwrap_or(0) == 0 {
        return;
    }
    let parts: Vec<&str> = req_line.split_whitespace().collect();
    if parts.len() < 2 {
        write_http(&mut stream, 400, "Bad Request", "text/plain", b"bad request");
        return;
    }
    let method = parts[0];
    let path = parts[1].split('?').next().unwrap_or(parts[1]);

    let mut content_len = 0usize;
    loop {
        let mut line = String::new();
        if reader.read_line(&mut line).unwrap_or(0) == 0 {
            break;
        }
        let t = line.trim();
        if t.is_empty() {
            break;
        }
        if let Some((k, v)) = t.split_once(':')
            && k.eq_ignore_ascii_case("content-length")
        {
            content_len = v.trim().parse::<usize>().unwrap_or(0).min(64 * 1024);
        }
    }
    let mut body = vec![0u8; content_len];
    if content_len > 0 {
        let _ = reader.read_exact(&mut body);
    }

    match (method, path) {
        ("GET", "/") | ("GET", "/index.html") => {
            let is_desktop = shared.lock().unwrap().desktop_mode;
            let page = if is_desktop { DESKTOP_INSTALLER_HTML } else { INSTALLER_HTML };
            write_http(&mut stream, 200, "OK", "text/html; charset=utf-8", page.as_bytes());
        }
        ("GET", "/desktop") | ("GET", "/desktop/") => {
            write_http(
                &mut stream,
                200,
                "OK",
                "text/html; charset=utf-8",
                DESKTOP_INSTALLER_HTML.as_bytes(),
            );
        }
        ("GET", "/server") => {
            write_http(&mut stream, 200, "OK", "text/html; charset=utf-8", INSTALLER_HTML.as_bytes());
        }
        ("GET", "/api/state") => {
            let json = {
                let st = shared.lock().unwrap();
                serde_json::to_vec(&state_to_json(&st)).unwrap_or_default()
            };
            write_http(&mut stream, 200, "OK", "application/json", &json);
        }
        ("POST", "/api/config") => {
            let Ok(v) = serde_json::from_slice::<serde_json::Value>(&body) else {
                write_http(&mut stream, 400, "Bad Request", "application/json", br#"{"error":"invalid json"}"#);
                return;
            };
            let mut st = shared.lock().unwrap();
            if st.step == InstallStep::Installing || st.step == InstallStep::Done {
                write_http(&mut stream, 409, "Conflict", "application/json", br#"{"error":"install active"}"#);
                return;
            }
            if let Some(i) = v.get("selected_disk").and_then(|x| x.as_u64()) {
                let idx = i as usize;
                if idx < st.disks.len() && !st.disks[idx].protected {
                    st.selected_disk = idx;
                }
            }
            if let Some(s) = v.get("hostname").and_then(|x| x.as_str()) {
                st.hostname = s.trim().to_string();
            }
            if let Some(s) = v.get("interface").and_then(|x| x.as_str()) {
                st.interface = s.trim().to_string();
            }
            if let Some(s) = v.get("net_mode").and_then(|x| x.as_str()) {
                st.net_mode = if s == "static" { NetworkMode::Static } else { NetworkMode::Dhcp };
            }
            if let Some(s) = v.get("static_cidr").and_then(|x| x.as_str()) {
                st.static_cidr = s.trim().to_string();
            }
            if let Some(s) = v.get("gateway").and_then(|x| x.as_str()) {
                st.gateway = s.trim().to_string();
            }
            if let Some(s) = v.get("workload").and_then(|x| x.as_str()) {
                st.workload = match s {
                    "kubernetes" => WorkloadMode::Kubernetes,
                    "containers" => WorkloadMode::Containers,
                    _ => WorkloadMode::Fleet,
                };
            }
            if let Some(s) = v.get("fleet_url").and_then(|x| x.as_str()) {
                st.fleet_url = s.trim().to_string();
            }
            if let Some(s) = v.get("ca_fp").and_then(|x| x.as_str()) {
                st.ca_fp = s.trim().to_string();
            }
            if let Some(s) = v.get("join_token").and_then(|x| x.as_str()) {
                st.join_token = s.trim().to_string();
            }
            if let Some(b) = v.get("desktop_mode").and_then(|x| x.as_bool()) {
                st.desktop_mode = b;
            }
            if let Some(s) = v.get("desktop_edition").and_then(|x| x.as_str()) {
                let e = s.trim();
                if e == "gnome" || e == "studio" {
                    st.desktop_edition = e.to_string();
                }
            }
            if let Some(s) = v.get("desktop_user").and_then(|x| x.as_str()) {
                let u = s.trim();
                if !u.is_empty() {
                    st.desktop_user = u.to_string();
                }
            }
            if let Some(s) = v.get("desktop_theme").and_then(|x| x.as_str()) {
                let t = s.trim();
                if !t.is_empty() {
                    st.desktop_theme = t.to_string();
                }
            }
            if let Some(b) = v.get("desktop_autologin").and_then(|x| x.as_bool()) {
                st.desktop_autologin = b;
            }
            if let Some(b) = v.get("desktop_flatpak").and_then(|x| x.as_bool()) {
                st.desktop_flatpak = b;
            }
            if let Some(b) = v.get("desktop_kiri_runtime").and_then(|x| x.as_bool()) {
                st.desktop_kiri_runtime = b;
            }
            if let Some(b) = v.get("desktop_nix").and_then(|x| x.as_bool()) {
                st.desktop_nix = b;
            }
            if let Some(s) = v.get("desktop_timezone").and_then(|x| x.as_str()) {
                let tz = s.trim();
                if !tz.is_empty() {
                    st.desktop_timezone = tz.to_string();
                }
            }
            if let Some(s) = v.get("desktop_keyboard").and_then(|x| x.as_str()) {
                let kb = s.trim();
                if !kb.is_empty() {
                    st.desktop_keyboard = kb.to_string();
                }
            }
            if let Some(s) = v.get("step").and_then(|x| x.as_str()) {
                st.step = match s {
                    "disk" => InstallStep::Disk,
                    "network" => InstallStep::Network,
                    "workload" => InstallStep::Workload,
                    "review" => InstallStep::Review,
                    _ => st.step,
                };
            }
            st.error = None;
            let json = serde_json::to_vec(&state_to_json(&st)).unwrap_or_default();
            drop(st);
            write_http(&mut stream, 200, "OK", "application/json", &json);
        }
        ("POST", "/api/install") => {
            let confirm = serde_json::from_slice::<serde_json::Value>(&body)
                .ok()
                .and_then(|v| v.get("confirm").and_then(|x| x.as_str()).map(str::to_string))
                .unwrap_or_default();
            let mut st = shared.lock().unwrap();
            st.confirm_input = confirm;
            if !st.can_confirm_install() {
                st.error = Some("Type INSTALL to confirm erasing target disk.".into());
                write_http(&mut stream, 400, "Bad Request", "application/json", br#"{"error":"confirm required"}"#);
                return;
            }
            st.step = InstallStep::Installing;
            st.progress_pct = 5;
            st.logs.clear();
            st.error = None;
            drop(st);
            on_install();
            write_http(&mut stream, 202, "Accepted", "application/json", br#"{"started":true}"#);
        }
        ("POST", "/api/reboot") => {
            write_http(&mut stream, 200, "OK", "application/json", br#"{"rebooting":true}"#);
            on_reboot();
        }
        _ => write_http(&mut stream, 404, "Not Found", "text/plain", b"not found"),
    }
}

/// Spawns the LAN Web Installer HTTP server on `bind_addr` (e.g. `0.0.0.0:8080`).
pub fn spawn_web_installer<F, R>(
    bind_addr: &str,
    shared: Arc<Mutex<InstallerState>>,
    on_install: F,
    on_reboot: R,
) -> Result<SocketAddr, String>
where
    F: Fn() + Send + Sync + 'static,
    R: Fn() + Send + Sync + 'static,
{
    let listener = TcpListener::bind(bind_addr)
        .map_err(|e| format!("bind web installer on {bind_addr}: {e}"))?;
    let addr = listener.local_addr().map_err(|e| e.to_string())?;
    let on_install = Arc::new(on_install);
    let on_reboot = Arc::new(on_reboot);
    std::thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            let st = Arc::clone(&shared);
            let oi = Arc::clone(&on_install);
            let or = Arc::clone(&on_reboot);
            std::thread::spawn(move || handle_conn(stream, &st, &oi, &or));
        }
    });
    Ok(addr)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::installer::DiskCandidate;
    use std::sync::atomic::{AtomicBool, Ordering};

    #[test]
    fn lan_web_installer_serves_ui_updates_state_and_gates_install() {
        let state = Arc::new(Mutex::new(InstallerState::new(
            vec![DiskCandidate {
                dev: "/dev/nvme0n1".into(),
                model: "Test NVMe".into(),
                size_bytes: 64 * 1024 * 1024 * 1024,
                transport: "NVMe".into(),
                protected: false,
                note: "Empty".into(),
            }],
            "192.168.1.42".into(),
        )));
        let started = Arc::new(AtomicBool::new(false));
        let started_c = Arc::clone(&started);
        let addr = spawn_web_installer(
            "127.0.0.1:0",
            Arc::clone(&state),
            move || {
                started_c.store(true, Ordering::SeqCst);
            },
            || {},
        )
        .expect("spawn web installer");

        let req = |raw: &str| -> String {
            let mut s = TcpStream::connect(addr).unwrap();
            s.write_all(raw.as_bytes()).unwrap();
            let mut out = String::new();
            s.read_to_string(&mut out).unwrap();
            out
        };

        let html = req("GET / HTTP/1.1\r\nHost: localhost\r\n\r\n");
        assert!(html.contains("Kiri Linux Live Installer"));
        assert!(html.contains("#E0B420")); // Yellow Visor Bot logo
        assert!(html.contains("#0D6EFD")); // Kiri Blue buttons

        let cfg_body = r#"{"hostname":"rack-node-9","workload":"kubernetes","step":"review"}"#;
        let post = format!(
            "POST /api/config HTTP/1.1\r\nHost: localhost\r\nContent-Length: {}\r\n\r\n{cfg_body}",
            cfg_body.len()
        );
        let resp = req(&post);
        assert!(resp.contains("rack-node-9"));
        assert!(resp.contains("kubernetes"));

        // Wrong confirm rejected
        let bad = r#"{"confirm":"NO"}"#;
        let bad_resp = req(&format!(
            "POST /api/install HTTP/1.1\r\nHost: localhost\r\nContent-Length: {}\r\n\r\n{bad}",
            bad.len()
        ));
        assert!(bad_resp.contains("400 Bad Request"));
        assert!(!started.load(Ordering::SeqCst));

        // Exact INSTALL accepted
        let good = r#"{"confirm":"INSTALL"}"#;
        let ok_resp = req(&format!(
            "POST /api/install HTTP/1.1\r\nHost: localhost\r\nContent-Length: {}\r\n\r\n{good}",
            good.len()
        ));
        assert!(ok_resp.contains("202 Accepted"));
        assert!(started.load(Ordering::SeqCst));
    }

    #[test]
    fn desktop_web_installer_serves_ubuntu_style_ui_and_updates_stack_toggles() {
        let state = Arc::new(Mutex::new(InstallerState::new_desktop(
            vec![DiskCandidate {
                dev: "/dev/nvme0n1".into(),
                model: "Test NVMe".into(),
                size_bytes: 64 * 1024 * 1024 * 1024,
                transport: "NVMe".into(),
                protected: false,
                note: "Empty".into(),
            }],
            "127.0.0.1".into(),
        )));
        let addr = spawn_web_installer("127.0.0.1:0", Arc::clone(&state), || {}, || {})
            .expect("spawn desktop web installer");

        let req = |raw: &str| -> String {
            let mut s = TcpStream::connect(addr).unwrap();
            s.write_all(raw.as_bytes()).unwrap();
            let mut out = String::new();
            s.read_to_string(&mut out).unwrap();
            out
        };

        let html = req("GET /desktop HTTP/1.1\r\nHost: localhost\r\n\r\n");
        assert!(html.contains("Kiri Linux Desktop"));
        assert!(html.contains("Nix Developer Shells"));
        assert!(html.contains("Flatpak &amp; Flathub Apps"));

        let cfg = r#"{"desktop_user":"maya","desktop_theme":"kiri-blue","desktop_nix":true,"desktop_keyboard":"gb"}"#;
        let resp = req(&format!(
            "POST /api/config HTTP/1.1\r\nHost: localhost\r\nContent-Length: {}\r\n\r\n{cfg}",
            cfg.len()
        ));
        assert!(resp.contains(r#""desktop_user":"maya""#), "{resp}");
        assert!(resp.contains(r#""desktop_nix":true"#), "{resp}");
        assert!(resp.contains(r#""desktop_keyboard":"gb""#), "{resp}");
    }
}

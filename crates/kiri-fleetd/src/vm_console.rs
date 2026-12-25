//! The page behind a console ticket: `GET /console/{vm_id}?ticket=...`.
//!
//! This controller does not carry a VM's screen. With `KIRI_VIEWER_URL` set, a valid ticket sends
//! the browser on to that Kiri Viewer. Without it, the page shows what the controller does know
//! about the VM and says plainly that there is no live screen here.

use crate::http::HttpResponse;
use crate::state::FleetStore;
use ring::rand::SystemRandom;

const PAGE: &str = include_str!("../assets/vm-console.html");

fn escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(c),
        }
    }
    out
}

/// `body` is HTML; `title` is text.
fn page(status: u16, title: &str, body: &str) -> HttpResponse {
    let Ok(nonce) = crate::state::random_hex(&SystemRandom::new(), 16) else {
        return HttpResponse::error(500, "could not generate random bytes");
    };
    // The body goes in last, so nothing in it is taken for a placeholder.
    let html = PAGE
        .replace("__NONCE__", &nonce)
        .replace("__TITLE__", &escape(title))
        .replacen("__BODY__", body, 1);
    HttpResponse::text(status, "text/html; charset=utf-8", html)
        .with_header("X-Frame-Options", "DENY")
        .with_header("X-Content-Type-Options", "nosniff")
        .with_header("Referrer-Policy", "no-referrer")
        .with_header(
            "Content-Security-Policy",
            format!(
                "default-src 'none'; script-src 'nonce-{nonce}'; style-src 'nonce-{nonce}'; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
            ),
        )
}

/// Percent-encodes a query value.
fn encode_query(s: &str) -> String {
    s.bytes()
        .map(|b| match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => char::from(b).to_string(),
            _ => format!("%{b:02X}"),
        })
        .collect()
}

/// Uses up `ticket` and answers with the console page of `vm_id`, or a redirect to `viewer_url`.
pub(crate) fn respond(store: &FleetStore, vm_id: &str, ticket: &str, viewer_url: Option<&str>) -> HttpResponse {
    let vm = match store.redeem_console_ticket(vm_id, ticket) {
        Ok(vm) => vm,
        Err((status, why)) => {
            let (title, text) = if status == 401 {
                (
                    "This console link does not work",
                    "It was already used, has expired or is not valid. A link works once, for one minute. Open the console again from the virtual machine in the fleet console to get a new one.".to_string(),
                )
            } else {
                ("The console could not be opened", why)
            };
            let body = format!(
                "<header><h1>{title}</h1></header><section><p>{}</p><p><a href=\"/\">Fleet console</a></p></section>",
                escape(&text)
            );
            return page(status, title, &body);
        }
    };

    if let Some(viewer) = viewer_url
        .map(|u| u.trim().trim_end_matches('/'))
        .filter(|u| u.starts_with("https://") || u.starts_with("http://"))
    {
        // The viewer signs people in and issues its own tickets, so ours is not passed on.
        return HttpResponse::text(303, "text/plain; charset=utf-8", "Opening Kiri Viewer\n".into())
            .with_header("Location", format!("{viewer}/?vm={}", encode_query(&vm.id)))
            .with_header("Referrer-Policy", "no-referrer");
    }

    let host = store.get_machine(&vm.machine_id).map_or_else(|_| vm.machine_id.clone(), |m| m.hostname);
    let mentions = |line: &str| line.contains(&vm.id) || line.contains(&vm.name);
    let mut log: Vec<String> = store
        .get_machine_logs(&vm.machine_id)
        .unwrap_or_default()
        .into_iter()
        .flat_map(|(unit, lines)| lines.into_iter().map(move |l| (unit.clone(), l)))
        .chain(
            store
                .query_machine_logs(&vm.machine_id, None, 2_000)
                .unwrap_or_default()
                .into_iter()
                .map(|l| (l.unit, l.message)),
        )
        .filter(|(_, line)| mentions(line))
        .map(|(unit, line)| format!("{unit}  {line}"))
        .collect();
    log.drain(..log.len().saturating_sub(200));
    let log = if log.is_empty() {
        "No log line from this host mentions this virtual machine.".to_string()
    } else {
        log.join("\n")
    };
    let or_unknown = |s: &str| if s.is_empty() { "Not reported".to_string() } else { escape(s) };
    let body = format!(
        r#"<div id="vm" data-id="{id}" data-host="{machine}">
<header><h1>{name}</h1><span class="pill" id="status" role="status">{status}</span></header>
<section>
<h2>No live screen on this controller</h2>
<p>This page shows what the fleet controller knows about the virtual machine. To see its screen and use its keyboard, open it in Kiri Viewer on a computer that can reach {host}.</p>
<p class="dim">Set <code>KIRI_VIEWER_URL</code> on the controller to go straight to your Kiri Viewer from here.</p>
</section>
<section>
<h2>Virtual machine</h2>
<dl>
<dt>Host</dt><dd>{host}</dd>
<dt>Address</dt><dd id="ip">{ip}</dd>
<dt>Guest</dt><dd>{guest}</dd>
<dt>Size</dt><dd>{vcpus} vCPU, {memory} MB memory, {disk} GB disk</dd>
<dt>ID</dt><dd>{id}</dd>
</dl>
<p class="dim" id="detail">{detail}</p>
</section>
<section>
<div class="row"><h2>Host log lines about this machine</h2><button type="button" id="refresh">Refresh</button></div>
<pre id="log" tabindex="0">{log}</pre>
<p class="dim" id="note" role="status"></p>
</section>
<p><a href="/">Fleet console</a></p>
</div>"#,
        id = escape(&vm.id),
        machine = escape(&vm.machine_id),
        name = escape(&vm.name),
        status = escape(&vm.status),
        host = escape(&host),
        ip = or_unknown(&vm.ip_address),
        guest = or_unknown(&vm.guest_os),
        vcpus = vm.vcpus,
        memory = vm.memory_mb,
        disk = vm.disk_gb,
        detail = escape(&vm.status_detail),
        log = escape(&log),
    );
    page(200, &format!("{} console", vm.name), &body)
}

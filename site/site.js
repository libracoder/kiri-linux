/* os.runkiri.com interactive helpers: theme switch, mobile nav, safe copy buttons, Option B installer. */
(function () {
  var root = document.documentElement;

  // Theme toggle
  var themeBtn = document.getElementById("theme-toggle");
  if (themeBtn) {
    themeBtn.addEventListener("click", function () {
      var dark = root.getAttribute("data-theme")
        ? root.getAttribute("data-theme") === "dark"
        : window.matchMedia("(prefers-color-scheme: dark)").matches;
      var next = dark ? "light" : "dark";
      root.setAttribute("data-theme", next);
      try { localStorage.setItem("kiri-os-theme", next); } catch (e) {}
    });
  }

  // Mobile nav toggle
  var nav = document.querySelector(".nav");
  var menuBtn = document.getElementById("menu-toggle");
  if (nav && menuBtn) {
    menuBtn.addEventListener("click", function () {
      var open = nav.classList.toggle("open");
      menuBtn.setAttribute("aria-expanded", open ? "true" : "false");
    });
  }

  // Top nav dropdowns (Platform, Install)
  var dropdowns = Array.prototype.slice.call(document.querySelectorAll(".nav-dd"));
  function closeDropdowns(except) {
    dropdowns.forEach(function (dd) {
      if (dd === except) return;
      dd.classList.remove("open");
      var btn = dd.querySelector(".nav-dd-btn");
      if (btn) btn.setAttribute("aria-expanded", "false");
    });
  }
  dropdowns.forEach(function (dd) {
    var btn = dd.querySelector(".nav-dd-btn");
    if (!btn) return;
    btn.addEventListener("click", function (e) {
      e.stopPropagation();
      var opening = !dd.classList.contains("open");
      closeDropdowns(dd);
      dd.classList.toggle("open", opening);
      btn.setAttribute("aria-expanded", opening ? "true" : "false");
    });
  });
  document.addEventListener("click", function () { closeDropdowns(null); });
  document.addEventListener("keydown", function (e) {
    if (e.key === "Escape") closeDropdowns(null);
  });

  // Sticky subnav active section highlight
  var subLinks = Array.prototype.slice.call(document.querySelectorAll(".subnav a[href^='#']"));
  if (subLinks.length && "IntersectionObserver" in window) {
    var sections = subLinks
      .map(function (a) { return document.querySelector(a.getAttribute("href")); })
      .filter(Boolean);
    var io = new IntersectionObserver(function (entries) {
      entries.forEach(function (entry) {
        if (!entry.isIntersecting) return;
        var id = "#" + entry.target.id;
        subLinks.forEach(function (a) {
          a.classList.toggle("active", a.getAttribute("href") === id);
        });
      });
    }, { rootMargin: "-25% 0px -65% 0px" });
    sections.forEach(function (s) { io.observe(s); });
  }

  // Extract only prompted `$ ` shell commands (and their `\` continuation lines), never output or comments.
  function extractPromptCommands(text) {
    var lines = text.split("\n");
    var out = [];
    var continuing = false;
    for (var i = 0; i < lines.length; i++) {
      var line = lines[i];
      if (line.indexOf("$ ") === 0) {
        var cmd = line.slice(2);
        out.push(cmd);
        continuing = /\\\s*$/.test(cmd);
      } else if (continuing) {
        out.push(line);
        continuing = /\\\s*$/.test(line);
      }
    }
    return out.join("\n");
  }

  // Copy buttons on .term blocks (prefer explicit data-copy-text, else extract prompted commands only)
  document.querySelectorAll("[data-copy-target]").forEach(function (btn) {
    btn.addEventListener("click", function () {
      var explicit = btn.getAttribute("data-copy-text");
      var txt = explicit || "";
      if (!txt) {
        var pre = document.getElementById(btn.getAttribute("data-copy-target"));
        if (!pre) return;
        txt = extractPromptCommands(pre.textContent);
      }
      if (txt && navigator.clipboard) navigator.clipboard.writeText(txt);
      var old = btn.textContent;
      btn.textContent = "Copied";
      setTimeout(function () { btn.textContent = old; }, 1300);
    });
  });

  // Option B Grouped Left-Rail + Push-Out Active Tab Installer
  var rail = document.getElementById("kl-rail");
  if (!rail) return;

  var ICONS = {
    local: '<svg viewBox="0 0 24 24" aria-hidden="true"><rect x="3" y="4" width="18" height="12" rx="1.5"/><path d="M2 20h20M8 20l1-4M16 20l-1-4"/></svg>',
    cli: '<svg viewBox="0 0 24 24" aria-hidden="true"><rect x="3" y="4" width="18" height="16" rx="1.5"/><path d="M7 9l3 3-3 3M13 15h4"/></svg>',
    controller: '<svg viewBox="0 0 24 24" aria-hidden="true"><rect x="3" y="3" width="18" height="7" rx="1.5"/><rect x="3" y="14" width="18" height="7" rx="1.5"/><circle cx="7" cy="6.5" r="1" fill="currentColor" stroke="none"/><circle cx="7" cy="17.5" r="1" fill="currentColor" stroke="none"/></svg>',
    cloud: '<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M17.5 19H7a4.5 4.5 0 0 1-.5-8.97A6 6 0 0 1 18.2 9a4 4 0 0 1-.7 10z"/></svg>',
    baremetal: '<svg viewBox="0 0 24 24" aria-hidden="true"><rect x="6" y="3" width="12" height="18" rx="1.5"/><path d="M9 7h6M9 11h6"/><circle cx="12" cy="16.5" r="1.2" fill="currentColor" stroke="none"/></svg>',
    vm: '<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M12 3l9 4.5-9 4.5-9-4.5L12 3z"/><path d="M3 12l9 4.5 9-4.5"/><path d="M3 16.5L12 21l9-4.5"/></svg>'
  };

  var TARGETS = [
    {
      id: "local",
      group: "Try locally",
      title: "Local Cluster",
      badge: "Zero QEMU",
      short: "macOS & Linux via Kiri Runtime or Docker",
      note: "<strong>Try Kiri Linux + Kubernetes on macOS or Linux (zero QEMU):</strong> auto-detects Kiri Runtime, Docker, OrbStack, or Podman and runs privileged container nodes with <code>k3s</code> as PID 1, Kiri CRI, and <code>kiri-initd</code> mTLS on <code>:7443</code> (~5s with a cached image).",
      foot: "Multi-arch ghcr.io/libracoder/kiri-linux:v0.2.0-beta.2 (arm64 + amd64) · macOS & Linux",
      copyLabel: "Copy create command",
      copy: "kirictl cluster create demo --nodes 2 --runtime kiri",
      code: "<span class=\"c\"># 1. Install kirictl (macOS Homebrew, or curl -fsSL https://os.runkiri.com/install.sh | sh)</span>\n<span class=\"p\">$</span> brew install libracoder/kiri/kirictl\n\n<span class=\"c\"># 2. Boot a 2-node Kiri Linux + Kubernetes cluster on Kiri CRI</span>\n<span class=\"p\">$</span> kirictl cluster create demo --nodes 2 --runtime kiri\n\n<span class=\"c\"># 3. Inspect over mTLS (scale later with `kirictl cluster join demo`, delete with `destroy`)</span>\n<span class=\"p\">$</span> kirictl status -c demo"
    },
    {
      id: "cli",
      group: "Try locally",
      title: "Laptop CLI (kirictl)",
      badge: "macOS · Linux",
      short: "Single Rust binary for clusters, nodes, and fleets",
      note: "<strong>Your workstation (macOS or Linux):</strong> installs <code>kirictl</code> to <code>/usr/local/bin</code> (or <code>~/.local/bin</code> when non-root) after verifying the tarball against <code>SHA256SUMS</code>.",
      foot: "macOS (arm64 & amd64) and Linux musl (amd64 & arm64) · 1.3 - 1.5 MiB tarball",
      copyLabel: "Copy install command",
      copy: "curl -fsSL https://os.runkiri.com/install.sh | sh",
      code: "<span class=\"c\"># macOS and Linux (downloads, verifies SHA256SUMS, installs to /usr/local/bin or ~/.local/bin)</span>\n<span class=\"p\">$</span> curl -fsSL https://os.runkiri.com/install.sh | sh\n\n<span class=\"c\"># Alternative on macOS via Homebrew</span>\n<span class=\"p\">$</span> brew install libracoder/kiri/kirictl\n\n<span class=\"c\"># After starting a Fleet Controller, save your pinned credentials (mode 0600)</span>\n<span class=\"p\">$</span> kirictl login https://&lt;CONTROLLER_IP&gt;:8443 --ca-fp &lt;SHA256&gt; --token kfa_..."
    },
    {
      id: "controller",
      group: "Deploy to servers",
      title: "Fleet Controller",
      badge: "systemd · :8443",
      short: "Start kiri-fleetd + Web Console on any Linux host",
      note: "<strong>Control-plane host (Linux with <code>systemd</code> and <code>openssl</code>):</strong> installs <code>kiri-fleetd</code> + <code>kirictl</code>, stages the A/B release bundle, starts <code>kiri-fleetd.service</code>, and prints your Console URL, CA fingerprint, and login command.",
      foot: "Linux x86_64 or arm64 · requires systemd + openssl · opens HTTPS :8443",
      copyLabel: "Copy controller command",
      copy: "curl -fsSL https://os.runkiri.com/install.sh | sh -s -- controller",
      code: "<span class=\"c\"># Run on the Linux server hosting your Fleet Controller &amp; Web Console</span>\n<span class=\"p\">$</span> curl -fsSL https://os.runkiri.com/install.sh | sh -s -- controller\n\n<span class=\"c\"># Optional: pass an explicit public hostname or IP instead of auto-detection</span>\n<span class=\"p\">$</span> curl -fsSL https://os.runkiri.com/install.sh | sh -s -- controller --public-url https://fleet.example.com:8443"
    },
    {
      id: "cloud",
      group: "Deploy to servers",
      title: "Cloud / Rescue",
      badge: "Hetzner · Rescue",
      short: "Flash /dev/sda in Rescue Mode and enroll in Fleet",
      note: "<strong>Recommended server install (Hetzner or Linux Rescue Mode):</strong> boot with Fleet enrollment parameters (or provision direct mTLS credentials with <code>--pki-dir</code> + <code>--config</code>). Note: <code>kirictl node join-cmd</code> in beta.2 prints the legacy <code>runkiri.com/kiri-linux/install.sh</code> URL, which redirects here.",
      foot: "Wipes target disk (/dev/sda, /dev/vda, /dev/nvme0n1) and reboots · pass --no-reboot to stay",
      copyLabel: "Copy disk flash template",
      copy: "curl -fsSL https://os.runkiri.com/install.sh | sudo sh -s -- disk /dev/sda --fleet https://<CONTROLLER>:8443 --ca-fp <SHA256> --join kjt_...",
      code: "<span class=\"c\"># 1. On the target server in Rescue Mode: flash /dev/sda and enroll in Kiri Fleet</span>\n<span class=\"p\">$</span> curl -fsSL https://os.runkiri.com/install.sh | sudo sh -s -- disk /dev/sda \\\n    --fleet https://&lt;CONTROLLER&gt;:8443 --ca-fp &lt;SHA256&gt; --join kjt_...\n\n<span class=\"c\"># 2. From your laptop: compare console pairing code with `kirictl node ls`, then approve</span>\n<span class=\"p\">$</span> kirictl node ls\n<span class=\"p\">$</span> kirictl node approve \"$NODE_ID\"\n\n<span class=\"c\"># 3. Create a Fleet cluster on approved nodes and fetch kubeconfig</span>\n<span class=\"p\">$</span> kirictl cluster create prod --provisioner fleet --runtime kiri\n<span class=\"p\">$</span> kirictl kubeconfig prod -o ./kubeconfig"
    },
    {
      id: "baremetal",
      group: "Deploy to servers",
      title: "Bare Metal (Rescue / ISO)",
      badge: "Raw GPT · ISO",
      short: "Flash internal NVMe/SATA from Linux Rescue or USB",
      note: "<strong>Physical servers (IPMI, iDRAC, iLO, or live Linux USB):</strong> do not use the <code>v0.2.0-beta.2</code> ISO disk-install menu (the shipped beta.2 ISO initramfs lacks <code>mkfs.vfat</code>/<code>mkfs.ext4</code>). Instead, boot any live Linux/Rescue image and flash the verified raw GPT image via <code>install.sh disk /dev/nvme0n1</code> with Fleet parameters.",
      foot: "Published v0.2.0-beta.2 disk images support Fleet enrollment · zero private keys inside image",
      copyLabel: "Copy download command",
      copy: "curl -fsSL https://os.runkiri.com/install.sh | sh -s -- cloud --version v0.2.0-beta.2",
      code: "<span class=\"c\"># Recommended: from any live Linux USB or IPMI Rescue shell, flash internal NVMe/SATA</span>\n<span class=\"p\">$</span> curl -fsSL https://os.runkiri.com/install.sh | sudo sh -s -- disk /dev/nvme0n1 \\\n    --fleet https://&lt;CONTROLLER&gt;:8443 --ca-fp &lt;SHA256&gt; --join kjt_...\n\n<span class=\"c\"># Or download the verified v0.2.0-beta.2 raw GPT image directly (276.0 MiB .raw.gz)</span>\n<span class=\"p\">$</span> curl -fsSL https://os.runkiri.com/install.sh | sh -s -- cloud --version v0.2.0-beta.2\n<span class=\"p\">$</span> gunzip kiri-linux-v0.2.0-beta.2-x86_64-cloud.raw.gz\n<span class=\"c\"># Linux dd example (macOS uses bs=4m without conv=fsync)</span>\n<span class=\"p\">$</span> sudo dd if=kiri-linux-v0.2.0-beta.2-x86_64-cloud.raw of=/dev/sdX bs=4M status=progress conv=fsync"
    },
    {
      id: "vm",
      group: "Deploy to servers",
      title: "Proxmox / KVM",
      badge: "Raw GPT",
      short: "SeaBIOS & OVMF UEFI raw GPT image with VirtIO",
      note: "<strong>Hypervisors &amp; homelabs:</strong> download the pre-partitioned <code>v0.2.0-beta.2</code> raw GPT disk image, import it to your VM, and supply Fleet enrollment kernel args (<code>kiri.fleet</code>, <code>kiri.ca_fp</code>, <code>kiri.join</code>) in GRUB or provision direct mTLS credentials before first boot.",
      foot: "Works with SeaBIOS and OVMF UEFI · VirtIO SCSI, block, and net modules built in",
      copyLabel: "Copy cloud image command",
      copy: "curl -fsSL https://os.runkiri.com/install.sh | sh -s -- cloud --version v0.2.0-beta.2",
      code: "<span class=\"c\"># Download and SHA-256 verify the v0.2.0-beta.2 raw GPT image (276.0 MiB)</span>\n<span class=\"p\">$</span> curl -fsSL https://os.runkiri.com/install.sh | sh -s -- cloud --version v0.2.0-beta.2\n<span class=\"p\">$</span> gunzip kiri-linux-v0.2.0-beta.2-x86_64-cloud.raw.gz\n\n<span class=\"c\"># Or flash directly inside a Linux VM running Rescue Mode with Fleet enrollment args</span>\n<span class=\"p\">$</span> curl -fsSL https://os.runkiri.com/install.sh | sudo sh -s -- disk /dev/vda \\\n    --fleet https://&lt;CONTROLLER&gt;:8443 --ca-fp &lt;SHA256&gt; --join kjt_..."
    }
  ];

  var dockIc = document.getElementById("kl-dock-ic");
  var dockTitle = document.getElementById("kl-dock-title");
  var dockBadge = document.getElementById("kl-dock-badge");
  var pre = document.getElementById("kl-pre");
  var note = document.getElementById("kl-note");
  var foot = document.getElementById("kl-foot-left");
  var cp = document.getElementById("kl-copy");
  var btns = [];
  var activeTarget = TARGETS[0];

  function select(t) {
    activeTarget = t;
    dockIc.innerHTML = ICONS[t.id];
    dockTitle.textContent = t.title;
    dockBadge.textContent = t.badge;
    note.innerHTML = t.note;
    pre.innerHTML = t.code;
    foot.textContent = t.foot;
    if (cp) cp.textContent = t.copyLabel || "Copy command";
    for (var k = 0; k < btns.length; k++) {
      btns[k].setAttribute("aria-selected", btns[k].getAttribute("data-kl-tab") === t.id ? "true" : "false");
    }
  }

  var lastGroup = "";
  for (var i = 0; i < TARGETS.length; i++) {
    (function (t) {
      if (t.group !== lastGroup) {
        var g = document.createElement("div");
        g.className = "kl-group";
        g.textContent = t.group;
        rail.appendChild(g);
        lastGroup = t.group;
      }
      var b = document.createElement("button");
      b.type = "button";
      b.className = "kl-item";
      b.setAttribute("role", "tab");
      b.setAttribute("data-kl-tab", t.id);
      b.innerHTML = '<span class="kl-item-ic">' + ICONS[t.id] + '</span>' +
        '<span class="kl-item-copy"><span class="kl-item-row"><b>' + t.title + '</b><em>' + t.badge + '</em></span><small>' + t.short + '</small></span>';
      b.onclick = function () { select(t); };
      rail.appendChild(b);
      btns.push(b);
    })(TARGETS[i]);
  }

  if (cp) {
    cp.onclick = function () {
      var txt = activeTarget.copy || extractPromptCommands(pre.textContent);
      if (txt && navigator.clipboard) navigator.clipboard.writeText(txt);
      var label = activeTarget.copyLabel || "Copy command";
      cp.textContent = "Copied";
      setTimeout(function () { cp.textContent = label; }, 1400);
    };
  }

  select(TARGETS[0]);
})();

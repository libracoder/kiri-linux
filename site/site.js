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
      note: "<strong>Zero QEMU on macOS &amp; Linux:</strong> runs container nodes on Kiri Runtime, Docker, OrbStack, or Podman (~5s cached).",
      foot: "Multi-arch ghcr.io/libracoder/kiri-linux:v0.2.0-beta.5 (arm64 + amd64) · macOS & Linux",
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
      note: "<strong>macOS &amp; Linux CLI:</strong> verifies <code>SHA256SUMS</code> and installs <code>kirictl</code> to <code>/usr/local/bin</code> or <code>~/.local/bin</code>.",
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
      note: "<strong>Self-hosted Fleet server:</strong> installs <code>kiri-fleetd</code> + Web Console on Linux (<code>systemd</code>) and prints your login command.",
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
      note: "<strong>Rescue Mode install:</strong> flashes target disk and enrolls in Fleet. Run <code>kirictl node join-cmd</code> for your exact flags.",
      foot: "Wipes target disk (/dev/sda, /dev/vda, /dev/nvme0n1) and reboots · pass --no-reboot to stay",
      copyLabel: "Copy disk flash template",
      copy: "curl -fsSL https://os.runkiri.com/install.sh | sudo sh -s -- disk /dev/sda --fleet https://<CONTROLLER>:8443 --ca-fp <SHA256> --join kjt_...",
      code: "<span class=\"c\"># 1. On the target server in Rescue Mode: flash /dev/sda and enroll in Kiri Fleet</span>\n<span class=\"p\">$</span> curl -fsSL https://os.runkiri.com/install.sh | sudo sh -s -- disk /dev/sda \\\n    --fleet https://&lt;CONTROLLER&gt;:8443 --ca-fp &lt;SHA256&gt; --join kjt_...\n\n<span class=\"c\"># 2. From your laptop: compare console pairing code with `kirictl node ls`, then approve</span>\n<span class=\"p\">$</span> kirictl node ls\n<span class=\"p\">$</span> kirictl node approve \"$NODE_ID\"\n\n<span class=\"c\"># 3. Create a Fleet cluster on approved nodes and fetch kubeconfig</span>\n<span class=\"p\">$</span> kirictl cluster create prod --fleet --runtime kiri\n<span class=\"p\">$</span> kirictl kubeconfig prod -o ./kubeconfig"
    },
    {
      id: "baremetal",
      group: "Deploy to servers",
      title: "Bare Metal (USB / IPMI)",
      badge: "104.5 MiB ISO",
      short: "Hybrid BIOS + UEFI ISO with NVMe/SATA disk installer",
      note: "<strong>Physical servers (USB / IPMI):</strong> write the <code>104.5 MiB</code> hybrid BIOS+UEFI ISO or flash NVMe from Rescue Mode.",
      foot: "Hybrid BIOS + UEFI x86_64 ISO (104.5 MiB) · mkfs.vfat + mkfs.ext4 bundled · zero private keys",
      copyLabel: "Copy ISO download",
      copy: "curl -fsSL https://os.runkiri.com/install.sh | sh -s -- iso --version v0.2.0-beta.5",
      code: "<span class=\"c\"># 1. Download and SHA-256 verify the v0.2.0-beta.5 UEFI Secure Boot ISO (x86_64 33.8 MiB / arm64 57.9 MiB)</span>\n<span class=\"p\">$</span> curl -fsSL https://os.runkiri.com/install.sh | sh -s -- iso --version v0.2.0-beta.5\n\n<span class=\"c\"># 2. Write to USB on Linux (on macOS use bs=4m without conv=fsync)</span>\n<span class=\"p\">$</span> sudo dd if=kiri-linux-v0.2.0-beta.5-x86_64.iso of=/dev/sdX bs=4M status=progress conv=fsync\n\n<span class=\"c\"># 3. Or from any live Linux / Rescue shell, flash NVMe directly with Fleet enrollment</span>\n<span class=\"p\">$</span> curl -fsSL https://os.runkiri.com/install.sh | sudo sh -s -- disk /dev/nvme0n1 \\\n    --fleet https://&lt;CONTROLLER&gt;:8443 --ca-fp &lt;SHA256&gt; --join kjt_..."
    },
    {
      id: "vm",
      group: "Deploy to servers",
      title: "Proxmox / KVM",
      badge: "ISO · Raw GPT",
      short: "SeaBIOS & OVMF UEFI images with VirtIO drivers",
      note: "<strong>Hypervisors &amp; homelabs:</strong> boot the <code>242.2 MiB</code> raw GPT image or hybrid ISO on SeaBIOS or OVMF UEFI.",
      foot: "Works with SeaBIOS and OVMF UEFI · VirtIO SCSI, block, and net modules built in",
      copyLabel: "Copy cloud image command",
      copy: "curl -fsSL https://os.runkiri.com/install.sh | sh -s -- iso --version v0.2.0-beta.5",
      code: "<span class=\"c\"># Download the v0.2.0-beta.5 UEFI Secure Boot ISO (OVMF / VirtualBox / Proxmox)</span>\n<span class=\"p\">$</span> curl -fsSL https://os.runkiri.com/install.sh | sh -s -- iso --version v0.2.0-beta.5\n\n<span class=\"c\"># Or start PXE / iPXE Netboot from Kiri Fleet (zero USB sticks)</span>\n<span class=\"p\">$</span> kiri-fleetd --netboot --releases-dir ./releases\n\n<span class=\"c\"># Or flash directly inside a Linux VM running Rescue Mode with Fleet enrollment args</span>\n<span class=\"p\">$</span> curl -fsSL https://os.runkiri.com/install.sh | sudo sh -s -- disk /dev/vda \\\n    --fleet https://&lt;CONTROLLER&gt;:8443 --ca-fp &lt;SHA256&gt; --join kjt_..."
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

(function () {
  var demo = document.getElementById("fc-demo");
  if (!demo) return;

  var navBtns = demo.querySelectorAll("[data-fc-tab]");
  var views = demo.querySelectorAll("[data-fc-view]");
  var approveBtn = document.getElementById("fc-approve-btn");
  var resetBtn = document.getElementById("fc-reset");
  var waitBody = document.getElementById("fc-wait-body");
  var waitSub = document.getElementById("fc-wait-sub");
  var approvedBanner = document.getElementById("fc-approved-banner");
  var machRows = document.getElementById("fc-mach-rows");
  var allCount = document.getElementById("fc-all-count");
  var badgeMach = document.getElementById("fc-badge-mach");
  var homeSub = document.getElementById("fc-home-sub");
  var needsN = document.getElementById("fc-needs-n");
  var needsBody = document.getElementById("fc-needs-body");
  var approved = false;

  function showView(name) {
    navBtns.forEach(function (b) {
      b.setAttribute("aria-selected", String(b.getAttribute("data-fc-tab") === name));
    });
    views.forEach(function (v) {
      v.hidden = v.getAttribute("data-fc-view") !== name;
    });
  }

  navBtns.forEach(function (b) {
    b.addEventListener("click", function () {
      showView(b.getAttribute("data-fc-tab"));
    });
  });

  demo.querySelectorAll("[data-fc-jump]").forEach(function (b) {
    b.addEventListener("click", function () {
      showView(b.getAttribute("data-fc-jump"));
    });
  });

  var mSearch = document.getElementById("fc-m-search");
  var mStatus = document.getElementById("fc-m-status");
  var mMeta = document.getElementById("fc-m-meta");
  var mediaBoot = document.getElementById("fc-media-boot");
  var mediaArch = document.getElementById("fc-media-arch");
  var mediaCmd = document.getElementById("fc-media-cmd");
  var selBoot = "iso";
  var selArch = "x86_64";

  function filterMachines() {
    if (!machRows) return;
    var q = mSearch ? mSearch.value.trim().toLowerCase() : "";
    var st = mStatus ? mStatus.value : "";
    var rows = machRows.querySelectorAll("tr");
    var shown = 0;
    rows.forEach(function (tr) {
      var okQ = !q || tr.textContent.toLowerCase().indexOf(q) !== -1;
      var okS = !st || tr.getAttribute("data-status") === st;
      tr.hidden = !(okQ && okS);
      if (!tr.hidden) shown++;
    });
    if (mMeta) mMeta.textContent = shown + " shown";
  }

  function updateMediaCmd() {
    if (!mediaCmd) return;
    if (selBoot === "pxe") {
      mediaCmd.textContent =
        "# Serve ProxyDHCP + TFTP + HTTP iPXE for " + selArch + ":\n" +
        "kiri-fleetd --netboot --releases-dir ./releases\n" +
        "# Boot any LAN machine with F12 -> Network Boot (iPXE)";
    } else {
      mediaCmd.textContent =
        "kiri.install=1 kiri.fleet=https://fleet.internal:8443 \\\n" +
        "  kiri.ca_fp=9c4e7f2a...4b10d8e3 \\\n" +
        "  kiri.join=kjt_8f31a9... \\\n" +
        "  kiri.encrypt_state=1  # " + selArch + " UEFI Secure Boot";
    }
  }

  if (mSearch) mSearch.addEventListener("input", filterMachines);
  if (mStatus) mStatus.addEventListener("change", filterMachines);
  if (mediaBoot) {
    mediaBoot.querySelectorAll("button").forEach(function (b) {
      b.addEventListener("click", function () {
        selBoot = b.getAttribute("data-boot") || "iso";
        mediaBoot.querySelectorAll("button").forEach(function (x) {
          x.setAttribute("aria-pressed", String(x === b));
        });
        updateMediaCmd();
      });
    });
  }
  if (mediaArch) {
    mediaArch.querySelectorAll("button").forEach(function (b) {
      b.addEventListener("click", function () {
        selArch = b.getAttribute("data-arch") || "x86_64";
        mediaArch.querySelectorAll("button").forEach(function (x) {
          x.setAttribute("aria-pressed", String(x === b));
        });
        updateMediaCmd();
      });
    });
  }

  function setApproved(next) {
    approved = next;
    if (waitBody) waitBody.hidden = next;
    if (approvedBanner) approvedBanner.hidden = !next;
    if (resetBtn) resetBtn.hidden = !next;
    if (waitSub) {
      waitSub.textContent = next
        ? "No machines waiting"
        : "Check that the code matches the machine's screen";
    }
    if (badgeMach) {
      badgeMach.textContent = next ? "0" : "1";
      badgeMach.classList.toggle("warn", !next);
      badgeMach.hidden = next;
    }
    if (allCount) {
      allCount.textContent = next ? "7 total" : "6 total";
    }
    if (homeSub) {
      homeSub.textContent = next
        ? "6 in clusters · 1 free · 0 waiting"
        : "6 in clusters · 0 free · 1 waiting";
    }
    if (needsN) needsN.textContent = next ? "0" : "1";
    if (needsBody) {
      if (next) {
        needsBody.innerHTML = 'Everything looks calm. <code>rack2-gpu-01</code> is approved and ready to join a cluster.';
      } else {
        needsBody.innerHTML = '<b style="color:#F2F0EB">1 machine is waiting for approval.</b> Check pairing code <code>7K4-M9P</code> on <code>rack2-gpu-01</code>, then approve.<div style="margin-top:10px"><button class="fc-btn" type="button" data-fc-jump="machines">Review in Machines</button></div>';
        var jb = needsBody.querySelector("[data-fc-jump]");
        if (jb) jb.addEventListener("click", function () { showView("machines"); });
      }
    }
    var added = document.getElementById("fc-added-row");
    if (next && !added && machRows) {
      var tr = document.createElement("tr");
      tr.id = "fc-added-row";
      tr.setAttribute("data-status", "free");
      tr.innerHTML = '<td><b>rack2-gpu-01</b></td><td><span class="fc-st ok">Free</span></td><td><span style="color:#98A1AC">unassigned</span></td><td><code>0.2.0-beta.5</code></td><td><span class="fc-slots"><span class="run">A</span><span>B</span></span></td><td>16c · 64 GiB</td><td><code>100.88.0.18</code></td><td>site=fsn</td>';
      machRows.insertBefore(tr, machRows.firstChild);
    } else if (!next && added && added.parentNode) {
      added.parentNode.removeChild(added);
    }
    filterMachines();
  }

  if (approveBtn) {
    approveBtn.addEventListener("click", function () { setApproved(true); });
  }
  if (resetBtn) {
    resetBtn.addEventListener("click", function () { setApproved(false); });
  }
})();

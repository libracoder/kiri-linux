(function () {
  var root = document.documentElement;
  var themeBtn = document.getElementById("theme-toggle");
  themeBtn.addEventListener("click", function () {
    var next = root.dataset.theme === "dark" ? "light" : "dark";
    root.dataset.theme = next;
    try { localStorage.setItem("kiri-os-theme", next); } catch {}
  });

  var nav = document.querySelector(".nav");
  var menuBtn = document.getElementById("menu-toggle");
  function toggleMenu(open) {
    nav.classList.toggle("open", open);
    menuBtn.setAttribute("aria-expanded", String(open));
  }
  menuBtn.addEventListener("click", function () { toggleMenu(!nav.classList.contains("open")); });
  document.addEventListener("click", function (event) {
    if (!menuBtn.contains(event.target)) toggleMenu(false);
  });
  document.addEventListener("keydown", function (event) {
    if (event.key === "Escape" && nav.classList.contains("open")) {
      toggleMenu(false);
      menuBtn.focus();
    }
  });

  function labelRows(table) {
    var headings = table.tHead.rows[0].cells;
    table.querySelectorAll("td").forEach(function (cell) {
      cell.dataset.label = headings[cell.cellIndex].textContent;
    });
  }
  document.querySelectorAll("table").forEach(labelRows);

  function enableTabs(list, buttons, panels) {
    list.setAttribute("role", "tablist");
    buttons.forEach(function (button, index) {
      var panel = panels[index] || panels[0];
      button.setAttribute("role", "tab");
      button.setAttribute("aria-controls", panel.id);
      panel.setAttribute("role", "tabpanel");
      panel.tabIndex = 0;
      button.addEventListener("keydown", function (event) {
        var next;
        switch (event.key) {
          case "ArrowDown": case "ArrowRight": next = (index + 1) % buttons.length; break;
          case "ArrowUp": case "ArrowLeft": next = (index + buttons.length - 1) % buttons.length; break;
          case "Home": next = 0; break;
          case "End": next = buttons.length - 1; break;
          default: return;
        }
        event.preventDefault();
        buttons[next].focus();
        buttons[next].click();
      });
    });
  }

  function copyButton(button, text) {
    var label = button.textContent;
    button.addEventListener("click", async function () {
      button.disabled = true;
      try {
        await navigator.clipboard.writeText(text);
        button.textContent = "Copied";
      } catch {
        button.textContent = "Copy failed";
      }
      setTimeout(function () {
        button.textContent = label;
        button.disabled = false;
      }, 1400);
    });
  }
  document.querySelectorAll("[data-copy-text]").forEach(function (button) {
    copyButton(button, button.dataset.copyText);
  });

  function buildInstaller(rail) {
    var ICONS = {
      local: '<svg viewBox="0 0 24 24" aria-hidden="true"><rect x="3" y="4" width="18" height="12" rx="1.5"/><path d="M2 20h20M8 20l1-4M16 20l-1-4"/></svg>',
      cli: '<svg viewBox="0 0 24 24" aria-hidden="true"><rect x="3" y="4" width="18" height="16" rx="1.5"/><path d="M7 9l3 3-3 3M13 15h4"/></svg>',
      controller: '<svg viewBox="0 0 24 24" aria-hidden="true"><rect x="3" y="3" width="18" height="7" rx="1.5"/><rect x="3" y="14" width="18" height="7" rx="1.5"/><circle cx="7" cy="6.5" r="1" fill="currentColor" stroke="none"/><circle cx="7" cy="17.5" r="1" fill="currentColor" stroke="none"/></svg>',
      cloud: '<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M17.5 19H7a4.5 4.5 0 0 1-.5-8.97A6 6 0 0 1 18.2 9a4 4 0 0 1-.7 10z"/></svg>',
      baremetal: '<svg viewBox="0 0 24 24" aria-hidden="true"><rect x="6" y="3" width="12" height="18" rx="1.5"/><path d="M9 7h6M9 11h6"/><circle cx="12" cy="16.5" r="1.2" fill="currentColor" stroke="none"/></svg>',
      vm: '<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M12 3l9 4.5-9 4.5-9-4.5L12 3z"/><path d="M3 12l9 4.5 9-4.5"/><path d="M3 16.5L12 21l9-4.5"/></svg>'
    };
    var install = "curl -fsSL https://os.runkiri.com/install.sh | sh";
    var flash = "curl -fsSL https://os.runkiri.com/install.sh | sudo sh -s -- disk ";
    var enroll = " --fleet https://<CONTROLLER>:8443 --ca-fp <SHA256> --join kjt_...";
    var targets = [
      {
        id: "local", title: "Local cluster", badge: "macOS & Linux",
        note: "Use Kiri Runtime, Docker, OrbStack or Podman. No QEMU required.",
        steps: [
          ["Install kirictl", install],
          ["Create two nodes (~5s cached)", "kirictl cluster create demo --nodes 2 --runtime kiri"],
          ["Check status over mTLS", "kirictl status -c demo"]
        ],
        foot: "arm64 + amd64 · ghcr.io/libracoder/kiri-linux:v0.2.0-beta.3"
      },
      {
        id: "cli", title: "CLI only", badge: "kirictl",
        note: "Installs a single Rust binary in /usr/local/bin or ~/.local/bin after SHA-256 verification.",
        steps: [
          ["Install on macOS or Linux", install],
          ["Or use Homebrew on macOS", "brew install libracoder/kiri/kirictl"],
          ["Optional: log in to Fleet (credentials saved with mode 0600)", "kirictl login https://<CONTROLLER_IP>:8443 --ca-fp <SHA256> --token kfa_..."]
        ],
        foot: "macOS and Linux musl · arm64 + amd64 · 1.3 - 1.5 MiB tarball"
      },
      {
        id: "controller", title: "Fleet controller", badge: "HTTPS :8443",
        note: "Installs kiri-fleetd with its web console and prints your login command.",
        steps: [
          ["Install on Linux with automatic IP detection", install + " -s -- controller"],
          ["Or specify the public hostname or IP", install + " -s -- controller --public-url https://fleet.example.com:8443"]
        ],
        foot: "Linux x86_64 or arm64 · requires systemd and openssl"
      },
      {
        id: "cloud", title: "Cloud rescue", badge: "Hetzner · Rescue",
        note: "Erases the target disk and reboots. Use kirictl node join-cmd for your exact flags.",
        steps: [
          ["Flash from rescue mode (replace placeholders)", flash + "/dev/sda" + enroll],
          ["From your laptop, compare the pairing code", "kirictl node ls"],
          ["Approve only the matching node", 'kirictl node approve "$NODE_ID"'],
          ["Create a cluster on approved nodes", "kirictl cluster create prod --fleet --runtime kiri"],
          ["Fetch kubeconfig", "kirictl kubeconfig prod -o ./kubeconfig"]
        ],
        foot: "Check /dev/sda, /dev/vda or /dev/nvme0n1 first. Pass --no-reboot to stay."
      },
      {
        id: "baremetal", title: "Bare metal", badge: "USB / IPMI",
        note: "Boot the 104.5 MiB hybrid BIOS + UEFI ISO or flash an NVMe drive from rescue mode.",
        steps: [
          ["Download and verify the x86_64 ISO", install + " -s -- iso --version v0.2.0-beta.3"],
          ["Write USB on Linux (erases /dev/sdX). On macOS use bs=4m without conv=fsync.", "sudo dd if=kiri-linux-v0.2.0-beta.3-x86_64.iso of=/dev/sdX bs=4M status=progress conv=fsync"],
          ["Or flash from live Linux with Fleet (erases /dev/nvme0n1)", flash + "/dev/nvme0n1" + enroll]
        ],
        foot: "NVMe and SATA · mkfs.vfat + mkfs.ext4 included · no private keys"
      },
      {
        id: "vm", title: "Proxmox / KVM", badge: "Raw GPT / ISO",
        note: "Boot the 242.2 MiB raw GPT image or hybrid ISO with SeaBIOS or OVMF UEFI.",
        steps: [
          ["Download and verify the cloud image", install + " -s -- cloud --version v0.2.0-beta.3"],
          ["Unpack the disk image", "gunzip kiri-linux-v0.2.0-beta.3-x86_64-cloud.raw.gz"],
          ["Or flash from rescue mode with Fleet (erases /dev/vda)", flash + "/dev/vda" + enroll]
        ],
        foot: "VirtIO SCSI, block and network modules included"
      }
    ];
    var panel = document.getElementById("kl-panel");
    var commands = document.getElementById("kl-pre");
    var buttons = targets.map(function (target) {
      var tab = document.createElement("button");
      tab.type = "button";
      tab.className = "kl-item";
      tab.dataset.klTab = target.id;
      tab.id = "kl-tab-" + target.id;
      tab.innerHTML = ICONS[target.id] + target.title;
      rail.appendChild(tab);
      tab.addEventListener("click", function () {
        buttons.forEach(function (button) {
          button.setAttribute("aria-selected", String(button === tab));
          button.tabIndex = button === tab ? 0 : -1;
        });
        panel.setAttribute("aria-labelledby", tab.id);
        document.getElementById("kl-dock-title").textContent = target.title;
        document.getElementById("kl-dock-badge").textContent = target.badge;
        document.getElementById("kl-note").textContent = target.note;
        document.getElementById("kl-foot-left").textContent = target.foot;
        commands.replaceChildren();
        target.steps.forEach(function (step, index) {
          var row = document.createElement("div");
          var label = document.createElement("span");
          var command = document.createElement("code");
          var copy = document.createElement("button");
          label.textContent = step[0];
          command.textContent = step[1];
          copy.type = "button";
          copy.className = "cp-sm";
          copy.textContent = "Copy";
          copy.setAttribute("aria-label", "Copy: " + step[0]);
          if (index === 0) copy.id = "kl-copy";
          copyButton(copy, step[1]);
          row.append(label, command, copy);
          commands.appendChild(row);
        });
      });
      return tab;
    });
    enableTabs(rail, buttons, [panel]);
    buttons[0].click();
  }
  var rail = document.getElementById("kl-rail");
  if (rail) buildInstaller(rail);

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
  var panels = Array.from(navBtns, function (button) {
    var name = button.dataset.fcTab;
    var panel = demo.querySelector('[data-fc-view="' + name + '"]');
    button.id = "fc-tab-" + name;
    panel.id = "fc-panel-" + name;
    panel.setAttribute("aria-labelledby", button.id);
    return panel;
  });
  enableTabs(demo.querySelector(".fc-side"), navBtns, panels);
  showView("machines");

  function showView(name) {
    navBtns.forEach(function (button) {
      button.setAttribute("aria-selected", String(button.dataset.fcTab === name));
      button.tabIndex = button.dataset.fcTab === name ? 0 : -1;
    });
    views.forEach(function (view) {
      view.hidden = view.dataset.fcView !== name;
    });
  }

  navBtns.forEach(function (button) {
    button.addEventListener("click", function () {
      showView(button.dataset.fcTab);
    });
  });

  demo.addEventListener("click", function (event) {
    var jump = event.target.closest("[data-fc-jump]");
    if (jump) {
      showView(jump.dataset.fcJump);
      document.getElementById("fc-tab-" + jump.dataset.fcJump).focus();
    }
  });

  function setApproved(next) {
    if (waitBody) waitBody.hidden = next;
    if (approvedBanner) approvedBanner.hidden = !next;
    if (resetBtn) resetBtn.hidden = !next;
    if (waitSub) {
      waitSub.textContent = next
        ? "No machines waiting"
        : "Check that the code matches the machine's screen";
    }
    if (badgeMach) {
      badgeMach.classList.toggle("warn", !next);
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
        needsBody.innerHTML = '<code>rack2-gpu-01</code> is approved and ready to join a cluster.';
      } else {
        needsBody.innerHTML = '<b style="color:#F6F2EA">1 machine is waiting for approval.</b> Check pairing code <code>7K4-M9P</code> on <code>rack2-gpu-01</code>, then approve.<div style="margin-top:10px"><button class="fc-btn" type="button" data-fc-jump="machines">Review in Machines</button></div>';
      }
    }
    var added = document.getElementById("fc-added-row");
    if (next && !added && machRows) {
      var tr = document.createElement("tr");
      tr.id = "fc-added-row";
      tr.innerHTML = '<td><b>rack2-gpu-01</b></td><td><span class="fc-st ok">Free</span></td><td><span style="color:#9AA3AE">unassigned</span></td><td><code>0.2.0-beta.3</code></td><td><span class="fc-slots"><span class="run">A</span><span>B</span></span></td><td><code>100.88.0.18</code></td><td>site=fsn</td>';
      machRows.insertBefore(tr, machRows.firstChild);
      labelRows(machRows.closest("table"));
    } else if (!next && added && added.parentNode) {
      added.parentNode.removeChild(added);
    }
  }

  if (approveBtn) {
    approveBtn.addEventListener("click", function () { setApproved(true); });
  }
  if (resetBtn) {
    resetBtn.addEventListener("click", function () { setApproved(false); });
  }

  // Declarative kiri.node/v1 config switcher
  var specBar = document.getElementById("spec-tabs");
  var specPre = document.getElementById("spec-pre");
  var specFile = document.getElementById("spec-file");
  var specCopy = document.getElementById("spec-copy");
  if (specBar && specPre) {
    var SPECS = {
      ha: {
        file: "KIRI_STATE/state/node.toml · 3-node HA Kubernetes on Kiri CRI",
        raw: 'schema = "kiri.node/v1"\n\n[node]\nhostname = "cp-eu-01"\nimage = "Kiri Linux 0.2.0"\n\n# Supervise Kiri CRI in its own leaf cgroup (/run/kiri/cri.sock)\n[workloads.runtime]\nengine = "kiri"\ndocker_api = false\n\n# 3-node embedded etcd bound to WireGuard wg0 (100.88.0.x)\n[workloads.kubernetes]\nenabled = true\nrole = "control-plane"\nha = true\n\n[debug]\nbreak_glass_enabled = true',
        html: '<span class="k-hl">schema</span> = "kiri.node/v1"\n\n<span class="k-hl">[node]</span>\nhostname = "cp-eu-01"\nimage = "Kiri Linux 0.2.0"\n\n<span class="c"># Supervise Kiri CRI in its own leaf cgroup (/run/kiri/cri.sock)</span>\n<span class="k-hl">[workloads.runtime]</span>\nengine = <span class="g">"kiri"</span>\ndocker_api = false\n\n<span class="c"># 3-node embedded etcd bound to WireGuard wg0 (100.88.0.x)</span>\n<span class="k-hl">[workloads.kubernetes]</span>\nenabled = <span class="g">true</span>\nrole = <span class="g">"control-plane"</span>\nha = <span class="g">true</span>\n\n<span class="k-hl">[debug]</span>\nbreak_glass_enabled = true'
      },
      standalone: {
        file: "KIRI_STATE/state/node.toml · Standalone Containers & Inference Host",
        raw: 'schema = "kiri.node/v1"\n\n[node]\nhostname = "ai-infer-01"\nimage = "Kiri Linux 0.2.0"\n\n# Expose /run/kiri/docker.sock (API 1.47) + /run/kiri/cri.sock\n[workloads.runtime]\nengine = "kiri"\ndocker_api = true\n\n# Zero kubelet, zero etcd; standalone CNI bridge 10.88.0.0/16\n[workloads.kubernetes]\nenabled = false\n\n[debug]\nbreak_glass_enabled = true',
        html: '<span class="k-hl">schema</span> = "kiri.node/v1"\n\n<span class="k-hl">[node]</span>\nhostname = "ai-infer-01"\nimage = "Kiri Linux 0.2.0"\n\n<span class="c"># Expose /run/kiri/docker.sock (API 1.47) + /run/kiri/cri.sock</span>\n<span class="k-hl">[workloads.runtime]</span>\nengine = <span class="g">"kiri"</span>\ndocker_api = <span class="g">true</span>\n\n<span class="c"># Zero kubelet, zero etcd; standalone CNI bridge 10.88.0.0/16</span>\n<span class="k-hl">[workloads.kubernetes]</span>\nenabled = <span class="k-del">false</span>\n\n<span class="k-hl">[debug]</span>\nbreak_glass_enabled = true'
      },
      diff: {
        file: "kirictl apply --dry-run · Non-mutating diff + lockdown",
        raw: 'kirictl apply -f node-lockdown.toml -n km-1e928e1ea5af --dry-run',
        html: '<span class="p">$</span> kirictl apply -f node-lockdown.toml -n km-1e928e1ea5af --dry-run\n<span class="c">--- current (KIRI_STATE/state/node.toml · secrets redacted)</span>\n<span class="c">+++ desired (node-lockdown.toml)</span>\n  [workloads.runtime]\n  engine = "kiri"\n  [debug]\n<span class="k-del">- break_glass_enabled = true</span>\n<span class="k-add">+ break_glass_enabled = false</span>\n\n<span class="g">dry-run ok:</span> 1 key changed · reboot_required = false · no state mutated'
      }
    };
    var specRaw = SPECS.ha.raw;
    var specBtns = Array.from(specBar.querySelectorAll("[data-spec-tab]"));
    function showSpec(key) {
      var item = SPECS[key] || SPECS.ha;
      specRaw = item.raw;
      if (specFile) specFile.textContent = item.file;
      specPre.innerHTML = item.html;
      specBtns.forEach(function (b) {
        var on = b.dataset.specTab === key;
        b.setAttribute("aria-selected", String(on));
        b.tabIndex = on ? 0 : -1;
      });
    }
    specBtns.forEach(function (b) {
      b.addEventListener("click", function () { showSpec(b.dataset.specTab); });
    });
    enableTabs(specBar, specBtns, [specPre]);
    if (specCopy) {
      specCopy.addEventListener("click", async function () {
        var old = specCopy.textContent;
        specCopy.disabled = true;
        try {
          await navigator.clipboard.writeText(specRaw);
          specCopy.textContent = "Copied";
        } catch {
          specCopy.textContent = "Copy failed";
        }
        setTimeout(function () { specCopy.textContent = old; specCopy.disabled = false; }, 1400);
      });
    }
    showSpec("ha");
  }

  // Interactive A/B Upgrade & GRUB Watchdog state machine
  var abBar = document.getElementById("ab-steps");
  var abPre = document.getElementById("ab-pre");
  var abStatus = document.getElementById("ab-status");
  var abFailBtn = document.getElementById("ab-sim-fail");
  if (abBar && abPre) {
    var AB_STATES = {
      stage: {
        status: "Slot A committed · verifying 89.4 MiB bundle SHA-256",
        fail: false,
        html: '<span class="c"># 1. kiri-initd streams bundle.tar.gz to KIRI_BOOT/staging/</span>\n<span class="k-hl">[kiri-initd]</span> sha256 verified: <span class="g">f35b7d47cea46d3f...</span> (89.4 MiB)\n<span class="k-hl">[kiri-initd]</span> archive guard: 0 symlinks, 0 device nodes, kernel+initramfs ok\n\n<span class="c"># KIRI_BOOT/boot.json (unchanged until unpack completes)</span>\n{\n  "committed_slot": <span class="g">"a"</span>,\n  "trial_slot": null,\n  "active_version": "Kiri Linux 0.2.0-beta.2"\n}'
      },
      swap: {
        status: "Slot B unpacked · GRUB armed with set fallback=\"1\"",
        fail: false,
        html: '<span class="c"># 2. Atomic directory swap: slot-b.new -> slot-b, persist boot.json first</span>\n<span class="k-hl">[kiri-initd]</span> wrote KIRI_BOOT/boot.json (trial_slot="b", max_attempts=1)\n<span class="k-hl">[kiri-initd]</span> wrote EFI/BOOT/grub.cfg &amp; boot/grub/grub.cfg\n\n<span class="c"># GRUB boot order (default=0 tries Slot B; fallback=1 reverts to Slot A)</span>\nset default="0"\n<span class="k-add">set fallback="1"</span>\nmenuentry "Kiri Linux Slot B (trial)" { linux /kiri/slot-b/vmlinuz kiri.slot=b }\nmenuentry "Kiri Linux Slot A (safe)"  { linux /kiri/slot-a/vmlinuz kiri.slot=a }'
      },
      drain: {
        status: "Canary max_unavailable=1 · Kubernetes cordon + drain",
        fail: false,
        html: '<span class="c"># 3. Fleet advances one node at a time (control plane first)</span>\n<span class="k-hl">[kiri-initd]</span> writing KIRI_STATE/fleet/drained-for-upgrade\n<span class="k-hl">[kiri-initd]</span> kubectl cordon cp-eu-02 &amp;&amp; drain (preserving HA etcd quorum)\n<span class="k-hl">[kiri-initd]</span> syncfs(KIRI_BOOT, KIRI_STATE) -> reboot(LINUX_REBOOT_CMD_RESTART)\n\n<span class="c"># KIRI_BOOT/boot.json</span>\n{\n  "committed_slot": "a",\n  "trial_slot": <span class="k-hl">"b"</span>,\n  "boot_attempts": 1\n}'
      },
      verify: {
        status: "Trial boot in Slot B · 90s watchdog running",
        fail: false,
        html: '<span class="c"># 4. Booted kernel cmdline: kiri.slot=b · watchdog verifies health</span>\n<span class="k-hl">[kiri-initd]</span> /etc/kiri/os-version = <span class="g">0.2.0-beta.3</span> (matches Slot B)\n<span class="k-hl">[kiri-initd]</span> mTLS :7443 ready · wg0 mesh peers synced · Kiri CRI healthy\n<span class="k-hl">[kiri-initd]</span> k3s Ready -> uncordoning cp-eu-02 (spec.unschedulable=false)\n<span class="k-hl">[watchdog]</span>   trial health checks passed in 14.2s (deadline 90s)'
      },
      commit: {
        status: "Slot B committed · Fleet advances to next canary node",
        fail: false,
        html: '<span class="c"># 5. Trial confirmed; Slot B becomes the new committed baseline</span>\n<span class="k-add">[kiri-initd]</span> confirm_trial idempotent ack -> KIRI_BOOT/boot.json committed\n<span class="k-add">[kiri-fleetd]</span> cp-eu-02 complete (3/3 Ready); advancing rollout wave\n\n<span class="c"># KIRI_BOOT/boot.json</span>\n{\n  "committed_slot": <span class="g">"b"</span>,\n  "trial_slot": null,\n  "active_version": "Kiri Linux 0.2.0-beta.3"\n}'
      },
      rollback: {
        status: "Simulated boot failure -> GRUB auto-reverted to Slot A",
        fail: true,
        html: '<span class="k-del">[watchdog]</span>   Slot B failed to reach healthy state before 90s deadline\n<span class="k-del">[GRUB]</span>       boot attempt exhausted -> triggering set fallback="1" (Slot A)\n<span class="k-hl">[kiri-initd]</span> booted kiri.slot=a while trial_slot="b" was pending\n<span class="k-add">[kiri-initd]</span> restored GRUB default to Slot A; wrote KIRI_STATE/fleet/failed-upgrade\n<span class="k-add">[kiri-fleetd]</span> rollout paused automatically (max_unavailable=1 preserved; zero SSH needed)'
      }
    };
    var abBtns = Array.from(abBar.querySelectorAll("[data-ab-step]"));
    function showAb(key) {
      var s = AB_STATES[key] || AB_STATES.stage;
      abPre.innerHTML = s.html;
      if (abStatus) {
        abStatus.textContent = s.status;
        abStatus.classList.toggle("fail", Boolean(s.fail));
      }
      abBtns.forEach(function (b) {
        var on = b.dataset.abStep === key;
        b.setAttribute("aria-selected", String(on));
        b.tabIndex = on ? 0 : -1;
      });
      if (abFailBtn) {
        abFailBtn.setAttribute("aria-selected", String(key === "rollback"));
      }
    }
    abBtns.forEach(function (b) {
      b.addEventListener("click", function () { showAb(b.dataset.abStep); });
    });
    if (abFailBtn) {
      abFailBtn.addEventListener("click", function () { showAb("rollback"); });
    }
    enableTabs(abBar, abBtns, [abPre]);
    showAb("stage");
  }
})();

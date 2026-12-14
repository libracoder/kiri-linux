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
})();

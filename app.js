(function () {
  "use strict";

  const SAMPLES = {
    bridge: {
      command:
        'python3 autonomous_bridge.py --prompt "Check device health, baseline drift, and hash chain integrity."',
      json: {
        ok: true,
        mode: "gemini_function_calling",
        model: "gemini-3.5-flash-lite",
        turns: 2,
        tool_calls: [
          { turn: 1, name: "check_device_health", ok: true, error: null },
          { turn: 1, name: "check_baseline_drift", ok: true, error: null },
          { turn: 1, name: "verify_audit_chain", ok: true, error: null },
        ],
        response_text:
          "Device health checked (low-storage alert flagged below 5 GB), baseline drift analyzed across audit history, and SHA-256 hash chain verified intact.",
      },
    },
    dryrun: {
      command: "python3 agent.py --dry-run",
      json: {
        dry_run: true,
        timestamp_utc: "2026-12-27T08:00:00+00:00",
        event_type: "security_audit",
        host_node: "android-arm64-node",
        payload: {
          throttled_low_battery: false,
          storage: {
            free_gb: 14.8,
            total_gb: 109.27,
            used_pct: 86.5,
            threshold_gb: 5.0,
            low_storage_warning: false,
          },
          interfaces: [
            { interface: "lo", state: "UP", source: "ifconfig" },
            { interface: "wlan0", state: "UP", source: "ifconfig" },
          ],
          binaries_detected: ["curl", "git", "nc", "nmap", "python3", "sqlite3", "ssh"],
        },
      },
    },
    drift: {
      command: "python3 agent.py --diff-baseline",
      json: {
        has_baseline: true,
        drift_detected: true,
        previous_event_id: 1,
        latest_event_id: 2,
        binaries_added: [],
        binaries_removed: [],
        interfaces_added: ["lo", "wlan0"],
        interfaces_removed: [],
        sockets_added: [],
        sockets_removed: [],
      },
    },
  };

  function escapeHtml(raw) {
    return raw
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;");
  }

  function highlightJson(obj) {
    const pretty = JSON.stringify(obj, null, 2);
    const escaped = escapeHtml(pretty);
    return escaped.replace(
      /("(\\u[a-zA-Z0-9]{4}|\\[^u]|[^\\"])*"(\s*:)?|\b(true|false|null)\b|-?\d+(?:\.\d*)?(?:[eE][+-]?\d+)?)/g,
      function (match) {
        if (/^"/.test(match)) {
          if (/:$/.test(match)) {
            return '<span class="k">' + match + "</span>";
          }
          return '<span class="s">' + match + "</span>";
        }
        if (/true|false|null/.test(match)) {
          return '<span class="b">' + match + "</span>";
        }
        return '<span class="n">' + match + "</span>";
      }
    );
  }

  const cmdEl = document.getElementById("sample-command-text");
  const outEl = document.getElementById("sample-output-pre");
  const copyCmdBtn = document.getElementById("copy-sample-cmd");
  const tabBtns = document.querySelectorAll(".tab-btn[data-sample]");
  let activeSampleKey = "bridge";

  function renderSample(key) {
    const sample = SAMPLES[key] || SAMPLES.bridge;
    activeSampleKey = key;
    if (cmdEl) cmdEl.textContent = sample.command;
    if (outEl) outEl.innerHTML = highlightJson(sample.json);
    tabBtns.forEach(function (btn) {
      btn.setAttribute("aria-selected", btn.getAttribute("data-sample") === key ? "true" : "false");
    });
  }

  tabBtns.forEach(function (btn) {
    btn.addEventListener("click", function () {
      renderSample(btn.getAttribute("data-sample"));
    });
  });

  if (copyCmdBtn) {
    copyCmdBtn.addEventListener("click", function () {
      const cmd = SAMPLES[activeSampleKey].command;
      if (navigator.clipboard && navigator.clipboard.writeText) {
        navigator.clipboard.writeText(cmd).then(function () {
          copyCmdBtn.textContent = "Copied";
          window.setTimeout(function () {
            copyCmdBtn.textContent = "Copy cmd";
          }, 1600);
        });
      }
    });
  }

  renderSample("bridge");

  // Interactive Scope / Inquiry Brief Builder
  const trackEl = document.getElementById("brief-track");
  const envEl = document.getElementById("brief-env");
  const notesEl = document.getElementById("brief-notes");
  const briefOutEl = document.getElementById("brief-output");
  const copyBriefBtn = document.getElementById("copy-brief-btn");
  const mailtoBtn = document.getElementById("mailto-brief-btn");
  const statusEl = document.getElementById("brief-status");

  function buildBriefText() {
    const track = trackEl ? trackEl.value : "";
    const env = envEl ? envEl.value : "";
    const notes = notesEl && notesEl.value.trim() ? notesEl.value.trim() : "No additional constraints specified yet.";
    return [
      "ZERO.DAY TECHNICAL INQUIRY",
      "--------------------------",
      "Track:       " + track,
      "Environment: " + env,
      "Reference:   https://github.com/RazzleDazz/Ghost (v0.3.0)",
      "",
      "Notes:",
      notes,
    ].join("\n");
  }

  function updateBrief() {
    const text = buildBriefText();
    if (briefOutEl) briefOutEl.textContent = text;
    if (mailtoBtn && trackEl) {
      const subject = encodeURIComponent("[Zero.Day] " + trackEl.value);
      const body = encodeURIComponent(text);
      mailtoBtn.href = "mailto:hello@zerodayfixes.com?subject=" + subject + "&body=" + body;
    }
  }

  [trackEl, envEl, notesEl].forEach(function (el) {
    if (el) el.addEventListener("input", updateBrief);
  });

  document.querySelectorAll("[data-select-tier]").forEach(function (link) {
    link.addEventListener("click", function () {
      const val = link.getAttribute("data-select-tier");
      if (trackEl && val) {
        trackEl.value = val;
        updateBrief();
      }
    });
  });

  if (copyBriefBtn) {
    copyBriefBtn.addEventListener("click", function () {
      const text = buildBriefText();
      if (navigator.clipboard && navigator.clipboard.writeText) {
        navigator.clipboard.writeText(text).then(function () {
          if (statusEl) statusEl.textContent = "Brief copied to clipboard.";
          window.setTimeout(function () {
            if (statusEl) statusEl.textContent = "";
          }, 2400);
        });
      }
    });
  }

  updateBrief();
})();

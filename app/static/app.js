"use strict";

const state = {
  lastBatchAudit: null,
  selectedRating: 5,
};

function escapeHtml(value) {
  return String(value ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function showToast(message) {
  const el = document.getElementById("toast");
  el.textContent = message;
  el.classList.remove("hidden");
  clearTimeout(showToast._timer);
  showToast._timer = setTimeout(() => el.classList.add("hidden"), 3200);
}

function scoreColor(score) {
  if (score >= 80) return "#16a34a";
  if (score >= 60) return "#22c55e";
  if (score >= 38) return "#eab308";
  return "#ef4444";
}

function severityColor(sev) {
  const map = {
    critical: "#ef4444",
    high: "#f97316",
    medium: "#eab308",
    low: "#0d6efd",
    pass: "#16a34a",
  };
  return map[sev] || "#0d6efd";
}

function switchTab(tabName) {
  document.querySelectorAll(".nav-btn").forEach((btn) => {
    btn.classList.toggle("active", btn.dataset.tab === tabName);
  });
  document.querySelectorAll(".tab-panel").forEach((panel) => {
    panel.classList.toggle("active", panel.id === `tab-${tabName}`);
  });
  window.scrollTo({ top: 0, behavior: "smooth" });
}

async function apiJson(url, options = {}) {
  const response = await fetch(url, options);
  if (!response.ok) {
    let msg = `Request failed (${response.status})`;
    try {
      const err = await response.json();
      if (err.detail) msg = err.detail;
    } catch (_) {
      // keep default error
    }
    throw new Error(msg);
  }
  return response.json();
}

/* =========================================================
 * TAB 1: SIMPLE LIVE PASSWORD STRENGTH & HASH CRACK CHECKER
 * ========================================================= */

function updateCharBadgesInstant(pw) {
  document.getElementById("pw-char-count").innerHTML =
    `<strong>${pw.length} character${pw.length === 1 ? "" : "s"}</strong> containing:`;
  document.getElementById("cls-lower").classList.toggle("met", /[a-z]/.test(pw));
  document.getElementById("cls-upper").classList.toggle("met", /[A-Z]/.test(pw));
  document.getElementById("cls-digit").classList.toggle("met", /[0-9]/.test(pw));
  document.getElementById("cls-symbol").classList.toggle("met", /[^A-Za-z0-9]/.test(pw));
}

function resetPasswordView() {
  const box = document.getElementById("pw-meter-box");
  box.className = "meter-box state-idle";
  document.getElementById("pw-strength-label").textContent = "Type a password above";
  document.getElementById("pw-score-pill").textContent = "- / 100";
  document.getElementById("pw-crack-time").textContent = "-";
  document.getElementById("pw-entropy-sub").textContent = "Effective entropy: - bits";
  document.getElementById("pw-hash-compare-strip").innerHTML = "";
  document.getElementById("pw-review-text").textContent =
    "Start typing above to get an instant cybersecurity review of your password.";
  document.getElementById("pw-tips-list").innerHTML =
    "<li>Use at least 14 characters with 3–4 unrelated words, numbers, and symbols.</li>";
  updateCharBadgesInstant("");
}

function labelToStateClass(label) {
  const normalized = label.toLowerCase().replace(/\s+/g, "-");
  return `state-${normalized}`;
}

async function assessLivePassword() {
  const pw = document.getElementById("pw-input").value;
  updateCharBadgesInstant(pw);
  if (!pw) {
    resetPasswordView();
    return;
  }

  const hashAlgorithm = document.getElementById("pw-hash-algo").value;
  try {
    const res = await apiJson("/api/password/assess", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ password: pw, hash_algorithm: hashAlgorithm }),
    });

    // Guard against stale async responses if input changed while waiting
    if (document.getElementById("pw-input").value !== pw) return;

    const box = document.getElementById("pw-meter-box");
    box.className = `meter-box ${labelToStateClass(res.strength_label)}`;
    document.getElementById("pw-strength-label").textContent = res.strength_label;
    document.getElementById("pw-score-pill").textContent = `${res.strength_score} / 100`;
    document.getElementById("pw-crack-time").textContent = res.crack_time_display;
    document.getElementById("pw-entropy-sub").textContent =
      `Effective entropy: ${res.effective_entropy_bits} bits (NIST >=8 chars: ${res.nist_800_63b_length_pass ? "Pass" : "Fail"})`;

    document.getElementById("pw-hash-compare-strip").innerHTML = res.crack_times_by_hash
      .map((item) => {
        const isActive = item.algorithm_id === res.selected_hash_algorithm ? "active" : "";
        const weakClass = !item.is_recommended ? "weak-hash" : "";
        return `
          <div class="compare-tile ${isActive} ${weakClass}">
            <span class="algo-name">${escapeHtml(item.algorithm_name)}</span>
            <span class="algo-time">${escapeHtml(item.estimated_time_display)}</span>
          </div>
        `;
      })
      .join("");

    document.getElementById("pw-review-text").textContent = res.review_summary;
    document.getElementById("pw-tips-list").innerHTML = res.improvement_tips
      .map((tip) => `<li>${escapeHtml(tip)}</li>`)
      .join("");
  } catch (err) {
    showToast(err.message);
  }
}

/* =========================================================
 * REVIEWS (GET / POST /api/reviews)
 * ========================================================= */

function renderStars(count) {
  const n = Math.max(1, Math.min(5, Number(count) || 5));
  return "&#9733;".repeat(n) + "&#9734;".repeat(5 - n);
}

function buildReviewCardHtml(rev) {
  return `
    <div class="review-item-card">
      <div class="review-item-top">
        <div>
          <strong>${escapeHtml(rev.reviewer_name)}</strong>
          <span class="muted-sm"> &middot; ${escapeHtml(rev.role_or_org)}</span>
        </div>
        <span class="review-stars" aria-label="${rev.rating} out of 5 stars">${renderStars(rev.rating)}</span>
      </div>
      <p style="margin: 4px 0 6px; font-size: 13.5px;">${escapeHtml(rev.comment)}</p>
      <div class="muted-sm">Tested: <strong>${escapeHtml(rev.feature_tested)}</strong> &middot; ${escapeHtml(rev.created_at)}</div>
    </div>
  `;
}

async function loadReviews() {
  try {
    const data = await apiJson("/api/reviews");
    document.getElementById("nav-review-count").textContent = data.total_reviews;
    document.getElementById("home-avg-rating").textContent = `${data.average_rating.toFixed(1)} / 5`;
    document.getElementById("home-total-reviews").textContent = `(${data.total_reviews} reviews)`;
    document.getElementById("home-avg-stars").innerHTML = renderStars(Math.round(data.average_rating || 5));

    document.getElementById("tab-avg-rating").textContent = `${data.average_rating.toFixed(1)} / 5`;
    document.getElementById("tab-total-reviews").textContent = `(${data.total_reviews})`;
    document.getElementById("tab-avg-stars").innerHTML = renderStars(Math.round(data.average_rating || 5));

    const previewHtml = data.reviews.slice(0, 2).map(buildReviewCardHtml).join("");
    document.getElementById("home-reviews-preview").innerHTML =
      previewHtml || `<p class="muted">No reviews yet. Be the first to review HashGuard!</p>`;

    document.getElementById("all-reviews-list").innerHTML =
      data.reviews.map(buildReviewCardHtml).join("") || `<p class="muted">No reviews submitted yet.</p>`;
  } catch (err) {
    showToast(`Could not load reviews: ${err.message}`);
  }
}

async function submitReview(event) {
  event.preventDefault();
  const payload = {
    reviewer_name: document.getElementById("rev-name").value.trim(),
    role_or_org: document.getElementById("rev-role").value.trim() || "Security Evaluator",
    feature_tested: document.getElementById("rev-feature").value,
    rating: state.selectedRating,
    comment: document.getElementById("rev-comment").value.trim(),
  };
  try {
    await apiJson("/api/reviews", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    });
    document.getElementById("rev-comment").value = "";
    showToast("Thank you! Your review has been added.");
    await loadReviews();
  } catch (err) {
    showToast(err.message);
  }
}

/* =========================================================
 * SINGLE HASH AUDITOR, BATCH AUDITOR, & KDF BENCHMARK LAB
 * ========================================================= */

async function loadSamples() {
  try {
    const data = await apiJson("/api/samples");
    const chipsEl = document.getElementById("single-sample-chips");
    chipsEl.innerHTML = "";
    data.single_chips.forEach((item) => {
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = "chip";
      btn.textContent = item.label;
      btn.addEventListener("click", () => {
        document.getElementById("single-hash-input").value = item.hash;
        document.getElementById("single-label-input").value = item.label;
        document.getElementById("single-salt-input").value = "";
        runSingleAudit();
      });
      chipsEl.appendChild(btn);
    });

    const presetsEl = document.getElementById("batch-preset-buttons");
    presetsEl.innerHTML = "";
    data.presets.forEach((preset) => {
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = "chip";
      btn.textContent = preset.name;
      btn.title = preset.description;
      btn.addEventListener("click", () => {
        document.getElementById("batch-name-input").value = preset.name;
        document.getElementById("batch-content-input").value = preset.content;
        runBatchAudit();
      });
      presetsEl.appendChild(btn);
    });
  } catch (err) {
    showToast(`Failed to load samples: ${err.message}`);
  }
}

async function runSingleAudit() {
  const hashValue = document.getElementById("single-hash-input").value.trim();
  if (!hashValue) {
    showToast("Please paste a password hash to analyze.");
    return;
  }
  const label = document.getElementById("single-label-input").value.trim() || null;
  const explicitSalt = document.getElementById("single-salt-input").value.trim() || null;

  try {
    const res = await apiJson("/api/audit/hash", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ hash_value: hashValue, label, explicit_salt: explicitSalt }),
    });
    renderSingleResult(res);
  } catch (err) {
    showToast(err.message);
  }
}

function renderSingleResult(res) {
  document.getElementById("single-result-container").classList.remove("hidden");
  document.getElementById("single-score").textContent = `${res.strength_score}/100`;
  document.getElementById("single-grade").textContent = res.grade;
  const bar = document.getElementById("single-score-bar");
  bar.style.width = `${res.strength_score}%`;
  bar.style.background = scoreColor(res.strength_score);

  const sevEl = document.getElementById("single-severity");
  sevEl.textContent = res.severity.toUpperCase();
  sevEl.className = `badge sev-${res.severity}`;

  document.getElementById("single-compliance").textContent =
    `Status: ${res.compliance_status.replaceAll("_", " ")}`;

  document.getElementById("single-standards-flags").innerHTML = `
    <span class="badge ${res.owasp_compliant ? "sev-pass" : "sev-critical"}">OWASP: ${res.owasp_compliant ? "PASS" : "FAIL"}</span>
    <span class="badge ${res.nist_800_63b_compliant ? "sev-pass" : "sev-high"}">NIST 800-63B: ${res.nist_800_63b_compliant ? "PASS" : "FAIL"}</span>
  `;

  document.getElementById("single-prop-flags").innerHTML = `
    <span class="badge ${res.memory_hard ? "sev-pass" : "sev-medium"}">Memory-Hard: ${res.memory_hard ? "YES" : "NO"}</span>
    <span class="badge ${res.parsed.is_salted ? "sev-pass" : "sev-critical"}">Salted: ${res.parsed.is_salted ? "YES" : "NO"}</span>
  `;

  const p = res.parsed;
  const paramPairs = Object.entries(p.parameters || {}).map(([k, v]) => `${k}=${v}`).join(", ") || "None";

  document.getElementById("single-anatomy-list").innerHTML = `
    <dt>Algorithm</dt><dd><strong>${escapeHtml(p.algorithm_name)}</strong></dd>
    <dt>Family / Format</dt><dd>${escapeHtml(p.family)} &middot; ${escapeHtml(p.format_name)}</dd>
    <dt>Confidence</dt><dd>${Math.round(p.confidence * 100)}%</dd>
    <dt>Salt Info</dt><dd>${p.is_salted ? `${p.salt_length_bits ?? "?"} bits (${escapeHtml(p.salt_preview || "embedded")})` : "Unsalted"}</dd>
    <dt>Digest Width</dt><dd>${p.digest_length_bits ? `${p.digest_length_bits} bits` : "Unknown"}</dd>
    <dt>KDF Parameters</dt><dd><code>${escapeHtml(paramPairs)}</code></dd>
    <dt>GPU Resistance</dt><dd>${escapeHtml(res.gpu_resistance)}</dd>
  `;

  document.getElementById("single-notes-box").innerHTML = (p.notes || [])
    .map((n) => `<div class="note-item">${escapeHtml(n)}</div>`)
    .join("");

  document.getElementById("single-findings-list").innerHTML = res.findings
    .map((f) => `
      <div class="finding-card border-${escapeHtml(f.severity)}">
        <div class="finding-top">
          <strong>${escapeHtml(f.title)}</strong>
          <div>
            ${f.cwe ? `<code>${escapeHtml(f.cwe)}</code>` : ""}
            <span class="badge sev-${escapeHtml(f.severity)}">${escapeHtml(f.severity.toUpperCase())}</span>
          </div>
        </div>
        <p>${escapeHtml(f.detail)}</p>
      </div>
    `)
    .join("");

  document.getElementById("single-remediation-list").innerHTML = res.remediation_steps
    .map((step) => `<li>${escapeHtml(step)}</li>`)
    .join("");
  document.getElementById("single-target-code").textContent = res.recommended_target;

  document.getElementById("single-crack-tbody").innerHTML = res.crack_estimates
    .map((est) => `
      <tr>
        <td><strong>${escapeHtml(est.profile_name)}</strong></td>
        <td><code>${Number(est.estimated_hashes_per_sec).toLocaleString()} H/s</code></td>
        <td>${escapeHtml(est.scenario_8_lower_display)}</td>
        <td>${escapeHtml(est.scenario_8_mixed_display)}</td>
        <td>${escapeHtml(est.scenario_12_mixed_display)}</td>
      </tr>
    `)
    .join("");
}

function renderBarChart(containerId, items, total, colorFn) {
  const container = document.getElementById(containerId);
  container.innerHTML = "";
  const entries = Object.entries(items);
  if (!entries.length) {
    container.innerHTML = `<p class="muted">No data</p>`;
    return;
  }
  entries.forEach(([label, count]) => {
    const pct = total > 0 ? Math.round((count / total) * 100) : 0;
    const row = document.createElement("div");
    row.className = "bar-row";
    row.innerHTML = `
      <div class="bar-label-row">
        <span>${escapeHtml(label)}</span>
        <span><strong>${count}</strong> (${pct}%)</span>
      </div>
      <div class="bar-track">
        <div class="bar-fill" style="width:${pct}%; background:${colorFn(label)}"></div>
      </div>
    `;
    container.appendChild(row);
  });
}

async function runBatchAudit() {
  const content = document.getElementById("batch-content-input").value.trim();
  if (!content) {
    showToast("Paste hashes or load a preset dataset first.");
    return;
  }
  const datasetName = document.getElementById("batch-name-input").value.trim() || "Custom Batch Audit";
  try {
    const res = await apiJson("/api/audit/batch", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ content, dataset_name: datasetName }),
    });
    state.lastBatchAudit = res;
    renderBatchResult(res);
  } catch (err) {
    showToast(err.message);
  }
}

async function handleBatchFileUpload(event) {
  const file = event.target.files?.[0];
  if (!file) return;
  const formData = new FormData();
  formData.append("file", file);
  formData.append("dataset_name", document.getElementById("batch-name-input").value.trim() || file.name);
  try {
    const res = await apiJson("/api/audit/batch/upload", { method: "POST", body: formData });
    document.getElementById("batch-name-input").value = res.dataset_name;
    state.lastBatchAudit = res;
    renderBatchResult(res);
    showToast(`Audited ${res.total_entries} entries from ${file.name}.`);
  } catch (err) {
    showToast(err.message);
  }
}

function renderBatchResult(res) {
  document.getElementById("batch-result-container").classList.remove("hidden");
  document.getElementById("batch-exec-summary").textContent = res.executive_summary;
  document.getElementById("batch-score").textContent = `${res.posture_score}/100`;
  document.getElementById("batch-grade").textContent = res.posture_grade;

  const bar = document.getElementById("batch-score-bar");
  bar.style.width = `${res.posture_score}%`;
  bar.style.background = scoreColor(res.posture_score);

  document.getElementById("batch-compliance-rate").textContent = `${res.owasp_compliance_rate}%`;
  document.getElementById("batch-compliance-sub").textContent = `${res.owasp_compliant_count} of ${res.total_entries} entries compliant`;
  document.getElementById("batch-memhard").textContent = `${res.memory_hard_count}/${res.total_entries}`;
  document.getElementById("batch-salted-sub").textContent = `${res.salted_count}/${res.total_entries} salted`;
  document.getElementById("batch-collisions").textContent = `${res.duplicate_hash_groups} / ${res.duplicate_salt_groups}`;

  renderBarChart("batch-algo-bars", res.algorithm_distribution, res.total_entries, () => "#0d6efd");
  renderBarChart("batch-sev-bars", res.severity_distribution, res.total_entries, (label) => severityColor(label));

  const crossEl = document.getElementById("batch-cross-findings");
  crossEl.innerHTML = res.cross_entry_findings.length === 0
    ? `<div class="finding-card border-pass"><strong>Clean Cross-Entry Posture</strong><p>No duplicate hashes or salt reuse detected.</p></div>`
    : res.cross_entry_findings.map((f) => `
      <div class="finding-card border-${escapeHtml(f.severity)}">
        <div class="finding-top">
          <strong>${escapeHtml(f.title)} (${f.affected_count} affected)</strong>
          <div>
            ${f.cwe ? `<code>${escapeHtml(f.cwe)}</code>` : ""}
            <span class="badge sev-${escapeHtml(f.severity)}">${escapeHtml(f.severity.toUpperCase())}</span>
          </div>
        </div>
        <p>${escapeHtml(f.detail)}</p>
        <p class="muted-sm"><strong>Action:</strong> ${escapeHtml(f.recommendation)}</p>
      </div>
    `).join("");

  renderBatchEntriesTable();
}

function renderBatchEntriesTable() {
  const res = state.lastBatchAudit;
  if (!res) return;
  const textFilter = document.getElementById("batch-filter-text").value.trim().toLowerCase();
  const sevFilter = document.getElementById("batch-filter-sev").value;

  const tbody = document.getElementById("batch-entries-tbody");
  tbody.innerHTML = "";
  const filtered = res.entries.filter((entry) => {
    const matchesSev = sevFilter === "all" || entry.severity === sevFilter;
    const hay = `${entry.label || ""} ${entry.parsed.algorithm_name}`.toLowerCase();
    return matchesSev && (!textFilter || hay.includes(textFilter));
  });

  if (!filtered.length) {
    tbody.innerHTML = `<tr><td colspan="7" class="muted">No entries match the active filter.</td></tr>`;
    return;
  }

  filtered.forEach((entry) => {
    const gpu8m = entry.crack_estimates?.[1]?.scenario_8_mixed_display || "-";
    const tr = document.createElement("tr");
    tr.innerHTML = `
      <td><strong>${escapeHtml(entry.label || "-")}</strong></td>
      <td>${escapeHtml(entry.parsed.algorithm_name)}</td>
      <td>${entry.parsed.is_salted ? "Yes" : "No"}</td>
      <td>${entry.strength_score}/100 (${escapeHtml(entry.grade)})</td>
      <td><span class="badge sev-${escapeHtml(entry.severity)}">${escapeHtml(entry.severity.toUpperCase())}</span></td>
      <td>${escapeHtml(gpu8m)}</td>
      <td><button type="button" class="btn btn-ghost btn-sm">Inspect</button></td>
    `;
    tr.querySelector("button").addEventListener("click", () => {
      renderSingleResult(entry);
      document.getElementById("single-label-input").value = entry.label || "";
      const preview = entry.parsed.raw_preview || "";
      document.getElementById("single-hash-input").value = preview.includes("...") ? "" : preview;
      switchTab("single");
    });
    tbody.appendChild(tr);
  });
}

async function exportReport(format) {
  if (!state.lastBatchAudit) return;
  try {
    const response = await fetch("/api/report/export", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ audit: state.lastBatchAudit, format }),
    });
    if (!response.ok) throw new Error(`Export failed (${response.status})`);
    const blob = await response.blob();
    const url = URL.createObjectURL(blob);
    const ext = format === "markdown" ? "md" : format;
    const a = document.createElement("a");
    a.href = url;
    a.download = `hashguard_audit_report.${ext}`;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
    showToast(`Exported ${format.toUpperCase()} report.`);
  } catch (err) {
    showToast(err.message);
  }
}

async function runKdfBenchmark(event) {
  event?.preventDefault();
  const samplePassword = document.getElementById("bench-pw-input").value;
  if (!samplePassword) return;
  const btn = document.getElementById("bench-run-btn");
  btn.disabled = true;
  btn.textContent = "Benchmarking...";
  try {
    const res = await apiJson("/api/lab/benchmark", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ sample_password: samplePassword }),
    });
    document.getElementById("bench-result-box").classList.remove("hidden");
    const maxMs = Math.max(...res.benchmarks.map((b) => b.elapsed_ms), 1);
    const barsEl = document.getElementById("bench-bars");
    barsEl.innerHTML = "";
    res.benchmarks.forEach((b) => {
      const pct = Math.max(4, Math.round((Math.log10(b.elapsed_ms + 1) / Math.log10(maxMs + 1)) * 100));
      const row = document.createElement("div");
      row.className = "bar-row";
      row.innerHTML = `
        <div class="bar-label-row">
          <span>${escapeHtml(b.algorithm_name)}</span>
          <span><strong>${b.elapsed_ms.toFixed(3)} ms</strong> (Score ${b.strength_score}/100)</span>
        </div>
        <div class="bar-track">
          <div class="bar-fill" style="width:${pct}%; background:${b.strength_score >= 80 ? "#16a34a" : "#ef4444"}"></div>
        </div>
      `;
      barsEl.appendChild(row);
    });
    document.getElementById("bench-tbody").innerHTML = res.benchmarks
      .map((b) => `
        <tr>
          <td><strong>${escapeHtml(b.algorithm_name)}</strong></td>
          <td><code>${b.elapsed_ms.toFixed(3)} ms</code></td>
          <td>${Number(b.estimated_hashes_per_sec_single_core).toLocaleString()} H/s</td>
          <td><span class="badge ${b.strength_score >= 80 ? "sev-pass" : "sev-critical"}">${b.strength_score}/100</span></td>
          <td><code>${escapeHtml(b.generated_hash.slice(0, 44))}${b.generated_hash.length > 44 ? "..." : ""}</code></td>
        </tr>
      `)
      .join("");
  } catch (err) {
    showToast(err.message);
  } finally {
    btn.disabled = false;
    btn.textContent = "Run Live KDF Benchmark";
  }
}

document.addEventListener("DOMContentLoaded", () => {
  document.querySelectorAll(".nav-btn").forEach((btn) => {
    btn.addEventListener("click", () => switchTab(btn.dataset.tab));
  });
  document.querySelectorAll("[data-jump-tab]").forEach((btn) => {
    btn.addEventListener("click", () => switchTab(btn.dataset.jumpTab));
  });
  document.getElementById("brand-home-link").addEventListener("click", (e) => {
    e.preventDefault();
    switchTab("password");
  });

  // Live typing password checker
  let pwTimer = null;
  const pwInput = document.getElementById("pw-input");
  pwInput.addEventListener("input", () => {
    clearTimeout(pwTimer);
    updateCharBadgesInstant(pwInput.value);
    pwTimer = setTimeout(assessLivePassword, 90);
  });
  document.getElementById("pw-hash-algo").addEventListener("change", assessLivePassword);
  document.getElementById("pw-show-checkbox").addEventListener("change", (e) => {
    pwInput.type = e.target.checked ? "text" : "password";
  });
  document.querySelectorAll("[data-sample-pw]").forEach((btn) => {
    btn.addEventListener("click", () => {
      pwInput.value = btn.dataset.samplePw;
      assessLivePassword();
    });
  });

  // Star picker for Reviews
  document.querySelectorAll(".star-btn").forEach((btn) => {
    btn.addEventListener("click", () => {
      const val = Number(btn.dataset.val);
      state.selectedRating = val;
      document.getElementById("star-picker-text").textContent = `${val} / 5`;
      document.querySelectorAll(".star-btn").forEach((s) => {
        s.classList.toggle("active", Number(s.dataset.val) <= val);
      });
    });
  });
  document.getElementById("review-form").addEventListener("submit", submitReview);

  // Single Hash Auditor
  document.getElementById("single-audit-form").addEventListener("submit", (e) => {
    e.preventDefault();
    runSingleAudit();
  });
  document.getElementById("single-clear-btn").addEventListener("click", () => {
    document.getElementById("single-hash-input").value = "";
    document.getElementById("single-label-input").value = "";
    document.getElementById("single-salt-input").value = "";
    document.getElementById("single-result-container").classList.add("hidden");
  });

  // Batch Auditor
  document.getElementById("batch-run-btn").addEventListener("click", runBatchAudit);
  document.getElementById("batch-clear-btn").addEventListener("click", () => {
    document.getElementById("batch-content-input").value = "";
    document.getElementById("batch-result-container").classList.add("hidden");
    state.lastBatchAudit = null;
  });
  document.getElementById("batch-file-input").addEventListener("change", handleBatchFileUpload);
  document.getElementById("batch-filter-text").addEventListener("input", renderBatchEntriesTable);
  document.getElementById("batch-filter-sev").addEventListener("change", renderBatchEntriesTable);
  document.querySelectorAll("[data-export]").forEach((btn) => {
    btn.addEventListener("click", () => exportReport(btn.dataset.export));
  });

  // KDF Benchmark
  document.getElementById("kdf-bench-form").addEventListener("submit", runKdfBenchmark);

  assessLivePassword();
  loadReviews();
  loadSamples();
});

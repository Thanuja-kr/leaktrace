(() => {
  "use strict";

  const PAGE_META = {
    dashboard: ["Dashboard", "Post-quantum multi-recipient distribution and decryption-time attribution overview"],
    distribution: ["Secure Distribution", "Single-ciphertext AES-256-GCM encryption and per-recipient ML-KEM-768 capsules"],
    recipients: ["Recipient Management", "Runtime ML-KEM-768 & ML-DSA-65 registration and future-access revocation"],
    decryption: ["Secure Decryption", "Signed receipt, 2-of-3 ledger quorum gate, capsule unwrap, and DCT watermark embedding"],
    ledger: ["Ledger Explorer", "Three-node independent SQLite ledger state, quorum controls, and Merkle proofs"],
    forensics: ["Forensic Analyzer", "Blind DCT extraction, commitment validation, and downloadable evidence reports"],
    verifier: ["Evidence Verifier", "Standalone offline verification using independently trusted public keys"],
    research: ["Research & Evaluation", "Measured empirical latencies, scaling overheads, and watermark robustness"],
    about: ["About LeakTrace", "SIH26237 architecture, security assumptions, MVP limitations, and research roadmap"]
  };

  function el(id) { return document.getElementById(id); }

  function esc(val) {
    return String(val ?? "").replace(/[&<>"']/g, (ch) => (
      { "&": "&amp;", "<": "&lt;", ">": "&gt;", "\"": "&quot;", "'": "&#39;" }[ch]
    ));
  }

  function showLoading(text = "Processing...") {
    el("loading-text").textContent = text;
    el("loading-overlay").classList.add("visible");
  }

  function hideLoading() {
    el("loading-overlay").classList.remove("visible");
  }

  function toast(message, kind = "info") {
    const box = document.createElement("div");
    box.className = `toast ${kind}`;
    box.textContent = message;
    el("toast-container").appendChild(box);
    setTimeout(() => box.remove(), 5200);
  }

  async function apiFetch(url, options = {}) {
    const resp = await fetch(url, options);
    let data = null;
    const ct = resp.headers.get("content-type") || "";
    if (ct.includes("application/json")) {
      data = await resp.json();
    } else {
      data = await resp.text();
    }
    if (!resp.ok) {
      const errMsg = data?.error?.message || data?.detail || `HTTP ${resp.status}`;
      throw new Error(errMsg);
    }
    return data;
  }

  function badge(text, kind = "info") {
    return `<span class="badge badge-${kind}">${esc(text)}</span>`;
  }

  function switchPage(pageId) {
    document.querySelectorAll(".nav-btn").forEach((btn) => {
      btn.classList.toggle("active", btn.dataset.page === pageId);
    });
    document.querySelectorAll(".page").forEach((pg) => {
      pg.classList.toggle("active", pg.id === `page-${pageId}`);
    });
    const [title, sub] = PAGE_META[pageId] || ["LeakTrace", ""];
    el("page-heading").textContent = title;
    el("page-subheading").textContent = sub;
  }

  // --- Refreshers ---
  async function loadDashboard() {
    const data = await apiFetch("/api/dashboard");
    const m = data.metrics;
    el("kpi-docs").textContent = m.total_encrypted_documents;
    el("kpi-recipients").textContent = `${m.authorized_recipients} / ${m.total_recipients}`;
    el("kpi-sessions").textContent = m.completed_decryption_sessions;
    el("kpi-receipts").textContent = m.committed_receipts;
    el("kpi-investigations").textContent = m.forensic_investigations;

    const cluster = data.ledger_cluster;
    el("kpi-quorum").textContent = `${cluster.available_count}/3`;
    el("kpi-quorum-sub").textContent = cluster.quorum_ready ? "Quorum ready (2-of-3)" : "Quorum BLOCKED (<2 nodes)";

    const ok = data.health.status === "ok";
    el("health-pill").className = `badge ${ok ? "badge-ok" : "badge-err"}`;
    el("health-pill").textContent = ok ? `API OK v${data.health.version}` : "API Degraded";
    el("dash-system-health").className = `badge ${ok ? "badge-ok" : "badge-err"}`;
    el("dash-system-health").textContent = ok ? "Healthy" : "Degraded";

    el("dash-nodes-list").innerHTML = cluster.nodes.map((n) => `
      <div style="display:flex;justify-content:space-between;align-items:center;padding:8px 12px;background:var(--bg-panel);border-radius:8px;border:1px solid var(--border);">
        <div>
          <strong>${esc(n.node_id)}</strong>
          <div class="mono" style="color:var(--text-dim);">Entries: ${n.entry_count} | Integrity: ${n.integrity_ok ? "OK" : "TAMPERED"}</div>
        </div>
        ${n.available ? badge("ONLINE", "ok") : badge("OFFLINE", "err")}
      </div>
    `).join("");

    const acts = data.recent_activity || [];
    el("activity-tbody").innerHTML = acts.length
      ? acts.map((a) => `
        <tr>
          <td class="mono">${esc(a.created_at)}</td>
          <td>${badge(a.event_type, "info")}</td>
          <td>${esc(a.actor)}</td>
          <td>${esc(a.summary)}</td>
        </tr>`).join("")
      : `<tr><td colspan="4" style="color:var(--text-dim);">No activity recorded yet.</td></tr>`;
  }

  async function loadRecipients() {
    const data = await apiFetch("/api/recipients");
    const recs = data.recipients || [];

    el("recipients-tbody").innerHTML = recs.length
      ? recs.map((r) => `
        <tr>
          <td class="mono">${esc(r.recipient_id)}</td>
          <td>${esc(r.name)}</td>
          <td>${esc(r.department)}</td>
          <td class="mono">${esc(r.kem_key_id)}</td>
          <td class="mono">${esc(r.dsa_key_id)}</td>
          <td>${r.authorized ? badge("AUTHORIZED", "ok") : badge("REVOKED", "err")}</td>
          <td>
            ${r.authorized
              ? `<button class="btn btn-danger btn-sm" data-revoke="${esc(r.recipient_id)}">Revoke</button>`
              : `<button class="btn btn-secondary btn-sm" data-auth="${esc(r.recipient_id)}">Authorize</button>`}
          </td>
        </tr>`).join("")
      : `<tr><td colspan="7" style="color:var(--text-dim);">No recipients registered. Click "Initialize 3 Demo Recipients".</td></tr>`;

    // Update distribution checkboxes & decryption recipient selector
    const authRecs = recs.filter((r) => r.authorized);
    el("dist-recipient-checks").innerHTML = authRecs.length
      ? authRecs.map((r) => `
        <label class="checkbox-item">
          <input type="checkbox" name="dist_rec" value="${esc(r.recipient_id)}" checked />
          <span><strong>${esc(r.name)}</strong> (${esc(r.department)}) — <span class="mono">${esc(r.recipient_id)}</span></span>
        </label>`).join("")
      : `<div style="color:var(--text-dim);font-size:0.84rem;">No authorized recipients available.</div>`;

    el("dec-recipient").innerHTML = authRecs.length
      ? authRecs.map((r) => `<option value="${esc(r.recipient_id)}">${esc(r.name)} (${esc(r.department)})</option>`).join("")
      : `<option value="">No authorized recipients</option>`;

    document.querySelectorAll("[data-revoke]").forEach((btn) => {
      btn.addEventListener("click", async () => {
        try {
          showLoading("Revoking recipient authorization...");
          await apiFetch(`/api/recipients/${encodeURIComponent(btn.dataset.revoke)}/revoke`, { method: "POST" });
          toast(`Revoked ${btn.dataset.revoke}`, "success");
          await refreshAll();
        } catch (err) { toast(err.message, "error"); } finally { hideLoading(); }
      });
    });

    document.querySelectorAll("[data-auth]").forEach((btn) => {
      btn.addEventListener("click", async () => {
        try {
          showLoading("Authorizing recipient...");
          await apiFetch(`/api/recipients/${encodeURIComponent(btn.dataset.auth)}/authorize`, { method: "POST" });
          toast(`Authorized ${btn.dataset.auth}`, "success");
          await refreshAll();
        } catch (err) { toast(err.message, "error"); } finally { hideLoading(); }
      });
    });
  }

  async function loadDocuments() {
    const data = await apiFetch("/api/documents");
    const docs = data.documents || [];

    el("docs-tbody").innerHTML = docs.length
      ? docs.map((d) => `
        <tr>
          <td class="mono">${esc(d.document_id)}</td>
          <td><strong>${esc(d.title)}</strong><div class="mono" style="color:var(--text-dim);">${esc(d.original_filename)}</div></td>
          <td>${d.page_count}</td>
          <td class="mono">${d.plaintext_size_bytes} B / ${d.ciphertext_size_bytes} B</td>
          <td>${d.capsules.map((c) => badge(c.recipient_name, "info")).join(" ")}</td>
          <td class="mono">${esc(d.plaintext_sha256.slice(0, 20))}...</td>
        </tr>`).join("")
      : `<tr><td colspan="6" style="color:var(--text-dim);">No encrypted documents distributed yet.</td></tr>`;

    el("dec-document").innerHTML = docs.length
      ? docs.map((d) => `<option value="${esc(d.document_id)}">${esc(d.title)} (${esc(d.document_id)})</option>`).join("")
      : `<option value="">No documents available</option>`;
  }

  async function loadSessions() {
    const data = await apiFetch("/api/decryption/sessions");
    const sessions = data.sessions || [];
    el("sessions-tbody").innerHTML = sessions.length
      ? sessions.map((s) => `
        <tr>
          <td class="mono">${esc(s.session_id)}</td>
          <td class="mono">${esc(s.document_id)}</td>
          <td class="mono">${esc(s.recipient_id)}</td>
          <td>${badge(s.state, s.state === "RELEASED" ? "ok" : s.state === "FAILED" ? "err" : "warn")}</td>
          <td class="mono">${esc(s.fingerprint_id || "-")}</td>
          <td class="mono">${s.watermark_psnr != null ? `${s.watermark_psnr.toFixed(2)} dB / ${s.watermark_ber.toFixed(4)}` : "-"}</td>
          <td>${s.state === "RELEASED"
            ? `<a class="btn btn-primary btn-sm" href="/api/decryption/sessions/${encodeURIComponent(s.session_id)}/download">Download PDF</a>`
            : `<span style="color:var(--text-dim);">${esc(s.error_message || "Not released")}</span>`}</td>
        </tr>`).join("")
      : `<tr><td colspan="7" style="color:var(--text-dim);">No decryption sessions executed yet.</td></tr>`;
  }

  async function loadLedger() {
    const cluster = await apiFetch("/api/ledger/nodes");
    const qBadge = el("ledger-quorum-badge");
    qBadge.className = `badge ${cluster.quorum_ready ? "badge-ok" : "badge-err"}`;
    qBadge.textContent = cluster.quorum_ready
      ? `Quorum Active (${cluster.available_count}/3 Online)`
      : `Quorum BLOCKED (${cluster.available_count}/3 Online)`;

    el("ledger-nodes-grid").innerHTML = cluster.nodes.map((n) => `
      <div class="node-card ${n.available ? "online" : "offline"}">
        <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:8px;">
          <strong>${esc(n.node_id.toUpperCase())}</strong>
          ${n.available ? badge("ONLINE", "ok") : badge("UNAVAILABLE", "err")}
        </div>
        <div class="mono" style="color:var(--text-muted);margin-bottom:6px;">Key ID: ${esc(n.key_id)}</div>
        <div class="mono" style="color:var(--text-muted);margin-bottom:6px;">Entries: ${n.entry_count} | Integrity: ${n.integrity_ok ? "VERIFIED" : "TAMPERED"}</div>
        <div class="mono" style="color:var(--text-dim);margin-bottom:12px;">Root: ${esc(n.merkle_root ? n.merkle_root.slice(0, 24) + "..." : "Empty")}</div>
        <button class="btn btn-sm ${n.available ? "btn-danger" : "btn-primary"}" data-toggle-node="${esc(n.node_id)}" data-target="${!n.available}">
          ${n.available ? "Simulate Node Offline" : "Restore Node"}
        </button>
      </div>
    `).join("");

    document.querySelectorAll("[data-toggle-node]").forEach((btn) => {
      btn.addEventListener("click", async () => {
        const nid = btn.dataset.toggleNode;
        const avail = btn.dataset.target === "true";
        try {
          showLoading(`${avail ? "Restoring" : "Taking offline"} ${nid}...`);
          await apiFetch(`/api/ledger/nodes/${encodeURIComponent(nid)}/availability`, {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ available: avail }),
          });
          toast(`${nid} is now ${avail ? "ONLINE" : "OFFLINE"}`, avail ? "success" : "info");
          await refreshAll();
        } catch (err) { toast(err.message, "error"); } finally { hideLoading(); }
      });
    });

    const recData = await apiFetch("/api/ledger/receipts");
    const receipts = recData.receipts || [];
    el("ledger-receipts-tbody").innerHTML = receipts.length
      ? receipts.map((r) => `
        <tr>
          <td class="mono">#${r.seq_index}</td>
          <td class="mono">${esc(r.session_id)}</td>
          <td class="mono">${esc(r.recipient_id)}</td>
          <td class="mono">${esc(r.entry_hash.slice(0, 18))}...</td>
          <td><button class="btn btn-secondary btn-sm" data-proof="${esc(r.session_id)}">Inspect Proof</button></td>
        </tr>`).join("")
      : `<tr><td colspan="5" style="color:var(--text-dim);">No receipts committed yet.</td></tr>`;

    document.querySelectorAll("[data-proof]").forEach((btn) => {
      btn.addEventListener("click", async () => {
        try {
          const proof = await apiFetch(`/api/ledger/proofs/${encodeURIComponent(btn.dataset.proof)}`);
          el("merkle-proof-box").textContent = JSON.stringify(proof, null, 2);
        } catch (err) { toast(err.message, "error"); }
      });
    });
  }

  async function loadForensics() {
    const data = await apiFetch("/api/forensics/investigations");
    const list = data.investigations || [];
    el("investigations-tbody").innerHTML = list.length
      ? list.map((i) => `
        <tr>
          <td class="mono">${esc(i.investigation_id)}</td>
          <td>${esc(i.analyzed_filename)}</td>
          <td>${badge(i.outcome, i.outcome === "MATCHED_COPY" ? "ok" : i.outcome === "INCONCLUSIVE" ? "warn" : "err")}</td>
          <td class="mono">${esc(i.associated_recipient_id || "-")} / ${esc(i.decryption_session_id || "-")}</td>
          <td>
            <a class="btn btn-secondary btn-sm" href="/api/forensics/investigations/${encodeURIComponent(i.investigation_id)}/evidence.json">Evidence JSON</a>
            <a class="btn btn-primary btn-sm" href="/api/forensics/investigations/${encodeURIComponent(i.investigation_id)}/report.pdf">PDF Report</a>
          </td>
        </tr>`).join("")
      : `<tr><td colspan="5" style="color:var(--text-dim);">No forensic analyses executed yet.</td></tr>`;
  }

  async function loadResearch() {
    const data = await apiFetch("/api/research/metrics");
    const summary = data.benchmark_summary;
    const badgeEl = el("res-eval-badge");
    badgeEl.className = `badge ${data.evaluated ? "badge-ok" : "badge-warn"}`;
    badgeEl.textContent = data.evaluated ? "Evaluated" : "Not evaluated";

    const kpiDefs = [
      ["AES Encrypt (ms)", summary?.aes_encrypt_ms],
      ["AES Decrypt (ms)", summary?.aes_decrypt_ms],
      ["ML-KEM Encaps/Decaps (ms)", summary?.mlkem_total_ms],
      ["ML-DSA Sign/Verify (ms)", summary?.mldsa_total_ms],
      ["Watermark Embed (ms)", summary?.watermark_embed_ms],
      ["Watermark Extract (ms)", summary?.watermark_extract_ms],
      ["Ledger 2-of-3 Commit (ms)", summary?.ledger_commit_ms],
      ["Full Forensic Analysis (ms)", summary?.forensic_analysis_ms],
    ];
    el("research-kpis").innerHTML = kpiDefs.map(([label, val]) => `
      <div class="kpi-card">
        <div class="kpi-label">${esc(label)}</div>
        <div class="kpi-value" style="font-size:1.3rem;">${val != null ? Number(val).toFixed(2) : "Not evaluated"}</div>
      </div>
    `).join("");

    const rob = data.robustness_results || [];
    el("robustness-tbody").innerHTML = rob.length
      ? rob.map((r) => `
        <tr>
          <td>${esc(r.transformation)}</td>
          <td>${r.extracted === "True" ? badge("YES", "ok") : badge("NO", "err")}</td>
          <td class="mono">${esc(r.ber)}</td>
          <td class="mono">${esc(r.psnr_db)}</td>
          <td class="mono">${esc(r.ssim)}</td>
          <td class="mono">${esc(r.extract_latency_ms)}</td>
        </tr>`).join("")
      : `<tr><td colspan="6" style="color:var(--text-dim);">Not evaluated — run benchmark suite to generate empirical CSV measurements.</td></tr>`;

    const sc = data.ciphertext_scaling || [];
    el("scaling-tbody").innerHTML = sc.length
      ? sc.map((s) => `
        <tr>
          <td class="mono">${esc(s.recipient_count)}</td>
          <td class="mono">${esc(s.plaintext_size_bytes)}</td>
          <td class="mono">${esc(s.ciphertext_size_bytes)}</td>
          <td class="mono">${esc(s.total_capsule_bytes)}</td>
          <td class="mono">${esc(s.encrypt_latency_ms)}</td>
        </tr>`).join("")
      : `<tr><td colspan="5" style="color:var(--text-dim);">Not evaluated — run benchmark suite.</td></tr>`;

    const rt = data.runtime_sessions || [];
    el("runtime-metrics-tbody").innerHTML = rt.length
      ? rt.map((s) => `
        <tr>
          <td class="mono">${esc(s.session_id)}</td>
          <td class="mono">${s.watermark_psnr != null ? Number(s.watermark_psnr).toFixed(2) : "Not evaluated"}</td>
          <td class="mono">${s.watermark_ber != null ? Number(s.watermark_ber).toFixed(4) : "Not evaluated"}</td>
          <td class="mono">${s.embed_latency_ms != null ? Number(s.embed_latency_ms).toFixed(2) : "Not evaluated"}</td>
          <td class="mono">${s.decryption_latency_ms != null ? Number(s.decryption_latency_ms).toFixed(2) : "Not evaluated"}</td>
          <td class="mono">${esc(s.ciphertext_size_bytes)}</td>
        </tr>`).join("")
      : `<tr><td colspan="6" style="color:var(--text-dim);">Not evaluated — complete a decryption session first.</td></tr>`;
  }

  async function refreshAll() {
    await Promise.all([
      loadDashboard(),
      loadRecipients(),
      loadDocuments(),
      loadSessions(),
      loadLedger(),
      loadForensics(),
      loadResearch(),
    ]);
  }

  // --- Action Handlers ---
  async function handleRunDemo() {
    try {
      showLoading("Running full PQC distribution, ledger quorum, watermarking & forensics demo...");
      const res = await apiFetch("/api/demo/run", { method: "POST" });
      const sess = res.decryption_session;
      const inv = res.forensic_investigation;
      const ver = res.standalone_verification;
      el("demo-result-box").innerHTML = `
        <div class="notice-banner" style="background:rgba(16,185,129,0.1);border-color:rgba(16,185,129,0.4);color:#a7f3d0;">
          <strong>Demo Completed:</strong> Outcome ${badge(inv.outcome, "ok")} |
          Standalone Verifier ${badge(ver.final_status, "ok")}
          <div class="mono" style="margin-top:6px;">
            Doc: ${esc(res.distributed_document.document_id)} |
            Session: ${esc(sess.session_id)} |
            Recipient: ${esc(inv.associated_recipient_id)} (${esc(inv.recipient_department)}) |
            PSNR: ${sess.watermark_psnr.toFixed(2)} dB
          </div>
          <div style="margin-top:8px;display:flex;gap:8px;flex-wrap:wrap;">
            <a class="btn btn-primary btn-sm" href="/api/decryption/sessions/${encodeURIComponent(sess.session_id)}/download">Download Marked PDF</a>
            <a class="btn btn-secondary btn-sm" href="/api/forensics/investigations/${encodeURIComponent(inv.investigation_id)}/evidence.json">Evidence JSON</a>
            <a class="btn btn-secondary btn-sm" href="/api/forensics/investigations/${encodeURIComponent(inv.investigation_id)}/report.pdf">PDF Report</a>
          </div>
        </div>`;
      toast("End-to-end demonstration completed and verified.", "success");
      await refreshAll();
    } catch (err) {
      toast(`Demo failed: ${err.message}`, "error");
    } finally {
      hideLoading();
    }
  }

  function renderInvestigationResult(inv) {
    const cls = inv.outcome === "MATCHED_COPY" ? "ok" : inv.outcome === "INCONCLUSIVE" ? "warn" : "err";
    return `
      <div style="display:flex;flex-direction:column;gap:8px;">
        <div>Final Outcome: ${badge(inv.outcome, cls)}</div>
        <div class="mono">File: ${esc(inv.analyzed_filename)} | SHA-256: ${esc(inv.analyzed_file_sha256.slice(0, 24))}...</div>
        <div class="mono">Associated Document: ${esc(inv.associated_document_id || "None")}</div>
        <div class="mono">Associated Recipient: ${esc(inv.associated_recipient_id || "None")} (${esc(inv.recipient_department || "N/A")})</div>
        <div class="mono">Decryption Session: ${esc(inv.decryption_session_id || "None")}</div>
        <div class="mono">Checks — Extraction: ${esc(inv.extraction_status)} | Commitment: ${esc(inv.fingerprint_commitment_status)} | Sig: ${esc(inv.recipient_signature_status)} | Merkle: ${esc(inv.merkle_proof_status)} | Quorum: ${esc(inv.ledger_quorum_status)}</div>
        <div class="notice-banner" style="margin:4px 0;">${esc(inv.attribution_notice)}</div>
        <div style="display:flex;gap:8px;flex-wrap:wrap;">
          <a class="btn btn-secondary btn-sm" href="/api/forensics/investigations/${encodeURIComponent(inv.investigation_id)}/evidence.json">Download Evidence JSON</a>
          <a class="btn btn-primary btn-sm" href="/api/forensics/investigations/${encodeURIComponent(inv.investigation_id)}/report.pdf">Download PDF Report</a>
        </div>
      </div>`;
  }

  function setPipelineStep(stepId, label, state) {
    const box = el(stepId);
    box.className = `step-box ${state === "done" ? "done" : state === "fail" ? "fail" : ""}`;
    box.innerHTML = label;
  }

  // --- Wire Events ---
  document.addEventListener("DOMContentLoaded", async () => {
    document.querySelectorAll(".nav-btn").forEach((btn) => {
      btn.addEventListener("click", () => switchPage(btn.dataset.page));
    });

    el("btn-refresh-all").addEventListener("click", async () => {
      try { showLoading("Refreshing backend state..."); await refreshAll(); toast("Refreshed.", "success"); }
      catch (err) { toast(err.message, "error"); } finally { hideLoading(); }
    });
    el("btn-run-demo").addEventListener("click", handleRunDemo);
    el("btn-run-demo-card").addEventListener("click", handleRunDemo);

    el("btn-seed-demo-recipients").addEventListener("click", async () => {
      try {
        showLoading("Generating ML-KEM-768 and ML-DSA-65 demo recipients...");
        await apiFetch("/api/recipients/demo", { method: "POST" });
        toast("Three demonstration recipients ready.", "success");
        await refreshAll();
      } catch (err) { toast(err.message, "error"); } finally { hideLoading(); }
    });

    el("form-register-recipient").addEventListener("submit", async (e) => {
      e.preventDefault();
      try {
        showLoading("Generating runtime PQC key pairs...");
        const res = await apiFetch("/api/recipients", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            name: el("rec-name").value,
            department: el("rec-dept").value,
          }),
        });
        el("form-register-recipient").reset();
        toast(`Registered ${res.recipient.name} (${res.recipient.recipient_id})`, "success");
        await refreshAll();
      } catch (err) { toast(err.message, "error"); } finally { hideLoading(); }
    });

    el("form-distribute").addEventListener("submit", async (e) => {
      e.preventDefault();
      const file = el("dist-file").files[0];
      const recIds = Array.from(document.querySelectorAll('input[name="dist_rec"]:checked')).map((c) => c.value);
      if (!file) { toast("Please select a PDF file.", "error"); return; }
      if (!recIds.length) { toast("Select at least one authorized recipient.", "error"); return; }

      const fd = new FormData();
      fd.append("file", file);
      fd.append("title", el("dist-title").value);
      fd.append("recipient_ids", JSON.stringify(recIds));

      try {
        showLoading("Encrypting once with AES-256-GCM and wrapping ML-KEM-768 capsules...");
        const res = await apiFetch("/api/documents/distribute", { method: "POST", body: fd });
        const d = res.document;
        el("dist-result-box").innerHTML = `
          <div>${badge("DISTRIBUTED", "ok")} <strong>${esc(d.title)}</strong></div>
          <div class="mono" style="margin-top:8px;">Document ID: ${esc(d.document_id)}</div>
          <div class="mono">Plaintext SHA-256: ${esc(d.plaintext_sha256)}</div>
          <div class="mono">Ciphertext Size: ${d.ciphertext_size_bytes} bytes (shared across ${d.capsules.length} recipient(s))</div>
          <div style="margin-top:8px;">${d.capsules.map((c) => badge(`${c.recipient_name}: ${c.kem_key_id}`, "info")).join(" ")}</div>`;
        el("form-distribute").reset();
        toast(`Distributed ${d.title}`, "success");
        await refreshAll();
      } catch (err) { toast(err.message, "error"); } finally { hideLoading(); }
    });

    el("form-decrypt").addEventListener("submit", async (e) => {
      e.preventDefault();
      const recipientId = el("dec-recipient").value;
      const documentId = el("dec-document").value;
      if (!recipientId || !documentId) {
        toast("Select an authorized recipient and an encrypted document.", "error");
        return;
      }
      setPipelineStep("step-sign", "1. ML-DSA-65 Receipt Signing: <strong>Running...</strong>", "");
      setPipelineStep("step-commit", "2. Ledger 2-of-3 Commit: <strong>Waiting</strong>", "");
      setPipelineStep("step-unwrap", "3. ML-KEM Unwrap & AES Decrypt: <strong>Waiting</strong>", "");
      setPipelineStep("step-watermark", "4. DCT Watermark & Export: <strong>Waiting</strong>", "");

      try {
        showLoading("Signing receipt, committing to 3-node ledger, decrypting & embedding DCT watermark...");
        const res = await apiFetch("/api/decryption/sessions", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ document_id: documentId, recipient_id: recipientId }),
        });
        const s = res.session;
        setPipelineStep("step-sign", "1. ML-DSA-65 Receipt Signing: <strong>Signed</strong>", "done");
        setPipelineStep("step-commit", "2. Ledger 2-of-3 Commit: <strong>Quorum Verified</strong>", "done");
        setPipelineStep("step-unwrap", "3. ML-KEM Unwrap & AES Decrypt: <strong>Unwrapped</strong>", "done");
        setPipelineStep("step-watermark", `4. DCT Watermark & Export: <strong>PSNR ${s.watermark_psnr.toFixed(2)} dB</strong>`, "done");

        el("dec-result-box").innerHTML = `
          <div class="notice-banner" style="background:rgba(16,185,129,0.1);border-color:rgba(16,185,129,0.4);color:#a7f3d0;">
            <strong>Session Released:</strong> <span class="mono">${esc(s.session_id)}</span> |
            Fingerprint: <span class="mono">${esc(s.fingerprint_id)}</span> |
            BER: ${s.watermark_ber.toFixed(4)}
            <div style="margin-top:8px;">
              <a class="btn btn-primary btn-sm" href="${esc(res.download_url)}">Download Marked PDF</a>
            </div>
          </div>`;
        toast("Decryption and watermark embedding succeeded.", "success");
        await refreshAll();
      } catch (err) {
        setPipelineStep("step-sign", "1. ML-DSA-65 Receipt Signing: <strong>Aborted</strong>", "fail");
        setPipelineStep("step-commit", `2. Ledger / Gate: <strong>Blocked (${esc(err.message)})</strong>`, "fail");
        setPipelineStep("step-unwrap", "3. ML-KEM Unwrap & AES Decrypt: <strong>Not Released</strong>", "");
        setPipelineStep("step-watermark", "4. DCT Watermark & Export: <strong>Not Executed</strong>", "");
        el("dec-result-box").innerHTML = `<div class="notice-banner" style="background:rgba(239,68,68,0.12);border-color:rgba(239,68,68,0.45);color:#fecaca;"><strong>Decryption Blocked:</strong> ${esc(err.message)}</div>`;
        toast(err.message, "error");
        await refreshAll();
      } finally {
        hideLoading();
      }
    });

    el("form-analyze").addEventListener("submit", async (e) => {
      e.preventDefault();
      const file = el("for-file").files[0];
      if (!file) { toast("Select a PDF file to analyze.", "error"); return; }
      const fd = new FormData();
      fd.append("file", file);
      try {
        showLoading("Running blind DCT watermark extraction and cryptographic verification...");
        const res = await apiFetch("/api/forensics/analyze", { method: "POST", body: fd });
        el("for-result-box").innerHTML = renderInvestigationResult(res.investigation);
        toast(`Analysis outcome: ${res.investigation.outcome}`, res.investigation.outcome === "MATCHED_COPY" ? "success" : "info");
        await refreshAll();
      } catch (err) { toast(err.message, "error"); } finally { hideLoading(); }
    });

    el("form-verify").addEventListener("submit", async (e) => {
      e.preventDefault();
      const evFile = el("ver-json").files[0];
      const pdfFile = el("ver-pdf").files[0];
      if (!evFile) { toast("Select an evidence JSON file.", "error"); return; }
      const fd = new FormData();
      fd.append("evidence_file", evFile);
      if (pdfFile) fd.append("analyzed_pdf", pdfFile);

      try {
        showLoading("Verifying signatures, commitment, Merkle proof & quorum...");
        const res = await apiFetch("/api/verifier/verify", { method: "POST", body: fd });
        const v = res.verification;
        const ok = v.final_status.startsWith("VERIFIED");
        el("ver-result-box").innerHTML = `
          <div>Final Status: ${badge(v.final_status, ok ? "ok" : "err")}</div>
          <div class="mono" style="margin-top:8px;">Evidence Record Valid: ${v.evidence_record_valid}</div>
          <div class="mono">Recipient ML-DSA-65 Signature: ${v.recipient_signature_valid}</div>
          <div class="mono">Fingerprint Commitment: ${v.fingerprint_commitment_valid}</div>
          <div class="mono">Ledger Entry Binding: ${v.entry_binding_valid ?? "N/A"}</div>
          <div class="mono">Merkle Inclusion Proof: ${v.merkle_proof_valid}</div>
          <div class="mono">Ledger 2-of-3 Quorum: ${v.quorum_valid}</div>
          <div class="mono">Analyzed File Supplied: ${v.analyzed_file_supplied} | File Hash Match: ${v.analyzed_file_hash_match ?? "N/A"} | File Watermark Match: ${v.analyzed_file_watermark_match ?? "N/A"}</div>
          ${v.reason ? `<div style="margin-top:6px;color:#fca5a5;">${esc(v.reason)}</div>` : ""}`;
        toast(`Verification status: ${v.final_status}`, ok ? "success" : "error");
      } catch (err) { toast(err.message, "error"); } finally { hideLoading(); }
    });

    try {
      await refreshAll();
    } catch (err) {
      toast(`Initial data load failed: ${err.message}`, "error");
    }
  });
})();

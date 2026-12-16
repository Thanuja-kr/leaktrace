"use strict";
const $ = (s) => document.querySelector(s),
  main = $("main"),
  dialog = $("dialog"),
  enc = encodeURIComponent;
const pages = {
  home: "Dashboard",
  protect: "Secure Distribution",
  people: "Recipient Management",
  decrypt: "Secure Decryption",
  ledger: "Receipt Ledger",
  chain: "Blockchain Explorer",
  collusion: "Collusion Analyzer",
  scan: "Forensic Analyzer",
  verify: "Evidence Verifier",
  research: "Research and Evaluation",
  demo: "Interactive Demo",
  about: "About & Limitations",
};
const paths = {
  home: "M3 3h7v7H3zM14 3h7v7h-7zM3 14h7v7H3zM14 14h7v7h-7z",
  protect: "M5 2h10l5 5v15H5zM14 2v6h6M9 14l2 2 5-5",
  people:
    "M13 8a4 4 0 1 1-8 0 4 4 0 1 1 8 0M2 21v-2a7 5 0 0 1 14 0v2M16 4q7 4 0 8M18 15q4 1 4 6",
  decrypt: "M4 10h16v12H4zM8 10V7a5 5 0 0 1 10 0M12 15v3",
  ledger: "M9 2h6v6H9zM2 16h6v6H2zM16 16h6v6h-6zM12 8v4M5 16v-4h14v4",
  scan: "M16 10a7 7 0 1 1-14 0 7 7 0 1 1 14 0M14 15l7 7M6 10h6",
  verify: "M12 2l9 4v5q0 7-9 11Q3 18 3 11V6zM8 12l3 3 5-6",
  research: "M3 3v18h19M8 16v-5M13 16V5M18 16V8",
  demo: "M6 3v18l15-9z",
  about: "M22 12a10 10 0 1 1-20 0 10 10 0 1 1 20 0M12 11v6M12 7v.5",
  refresh: "M20 10a8 8 0 1 0-1 7M20 4v6h-6",
  upload: "M12 16V3M6 9l6-6 6 6M3 16v5h18v-5",
  check: "M3 12l6 6L21 6",
};
const icon = (k) =>
  `<svg class="icon" viewBox="0 0 24 24" aria-hidden="true"><path d="${paths[k] || paths[{ study: "demo", chain: "ledger", collusion: "scan" }[k]]}"/></svg>`;
const esc = (v) =>
  String(v ?? "—").replace(/[&<>"']/g, (x) => "&#" + x.charCodeAt(0) + ";");
const date = (t) => (t ? new Date(t).toLocaleString() : "—");
const btn = (label, act, primary = false, disabled = false) =>
  `<button data-act="${esc(act)}" class="${primary ? "primary" : ""}" ${disabled ? "disabled" : ""}>${esc(label)}</button>`;
const link = (label, path, cls = "") =>
  `<a class="button ${cls}" href="#${esc(path)}">${esc(label)}</a>`;
const download = (label, path) =>
  `<a class="button" download href="/api/${esc(path)}">${label}</a>`;
const badge = (v, k = "") => `<span class="badge ${k}">${esc(v)}</span>`;
const fields = (obj) =>
  `<dl>${Object.entries(obj)
    .map(
      ([k, v]) =>
        `<div><dt>${esc(k.replaceAll("_", " "))}</dt><dd>${esc(v)}</dd></div>`,
    )
    .join("")}</dl>`;
const panel = (title, body) =>
  `<section><h2>${esc(title)}</h2>${body}</section>`;
const row = (s) => `<div class="row">${s}</div>`;
const raw = (v) => `<pre>${esc(JSON.stringify(v, null, 2))}</pre>`;
const table = (cols, rows) =>
  rows.length
    ? `<div class="scroll"><table><thead><tr>${cols.map((x) => `<th>${esc(x)}</th>`).join("")}</tr></thead><tbody>${rows.map((r) => `<tr>${r.map((c) => `<td>${c}</td>`).join("")}</tr>`).join("")}</tbody></table></div>`
    : "<p>No records available.</p>";
const sessions = "decryption/sessions",
  investigations = "forensics/investigations";
async function api(path, data, blob = false) {
  const form = data instanceof FormData;
  let r;
  try {
    r = await fetch(
      "/api/" + path,
      data
        ? {
            method: "POST",
            body: form ? data : JSON.stringify(data),
            headers: form ? {} : { "Content-Type": "application/json" },
          }
        : { cache: "no-store" },
    );
  } catch {
    throw Error(
      "Connection lost. Check the local server and recent records before retrying.",
    );
  }
  if (!r.ok) {
    const d = await r.json().catch(() => ({}));
    throw Error(
      d.error?.message ||
        d.detail?.[0]?.msg ||
        d.detail ||
        "Request failed (" + r.status + ")",
    );
  }
  return blob ? r.blob() : r.json();
}
function form(data) {
  const f = new FormData();
  for (const [k, v] of Object.entries(data)) if (v != null) f.append(k, v);
  return f;
}
let page,
  sub,
  id,
  busy = false,
  revision = 0,
  timer,
  preview,
  people = [],
  docs = [],
  nodes = [],
  records = [],
  dist = {},
  dec = {},
  suspect,
  evidence,
  pdf,
  result,
  localState;
function toast(t) {
  $("#toast").textContent = t;
  clearTimeout(timer);
  timer = setTimeout(() => ($("#toast").textContent = ""), 3500);
}
function show(html) {
  main.innerHTML = html;
  main.focus({ preventScroll: true });
  window.scrollTo(0, 0);
}
function popup(html) {
  dialog.innerHTML = html + btn("Close", "close");
  dialog.showModal();
}
function confirmAction(t, act) {
  popup(
    panel("Confirm change", `<p>${esc(t)}</p>` + btn("Confirm", act, true)),
  );
}
const flow = {
  protect:
    "PDF validation • Encryption preparation • AES-256-GCM encryption • Recipient key protection • Package storage • Distribution",
  decrypt:
    "Authorization • Session creation • Fingerprint generation • Receipt signing • Quorum verification • Decryption • Watermark embedding • PDF preparation",
  scan: "Document reading • Watermark extraction • Fingerprint recovery • Commitment check • Session lookup • Signature verification • Merkle inclusion • Quorum check • Report preparation",
  verify:
    "Record validation • Signature and fingerprint checks • Entry binding • Proof and quorum checks",
  people: "ML-KEM-768 and ML-DSA-65 key registration",
};
function processing(t, k = page) {
  show(
    `<section class="center"><div class="scanner"><img src="/static/assets/shield.svg" alt=""></div><h2>${esc(t)}</h2><progress aria-label="Processing"></progress><p>${flow[k] || "Waiting for the local service"}</p></section>`,
  );
}
function fail(e) {
  show(
    panel(
      page === "decrypt" ? "Decryption unavailable" : "Request unsuccessful",
      `<p role="alert" class="bad">${esc(e.message)}</p>` +
        btn("Return", "return"),
    ),
  );
}
function go(path) {
  if (location.hash === "#" + path) render();
  else location.hash = path;
}
async function run(title, fn, k) {
  if (busy) return;
  busy = true;
  revision++;
  dialog.close();
  processing(title, k);
  const origin = location.hash;
  let next, err;
  try {
    next = await fn();
  } catch (e) {
    err = e;
  }
  busy = false;
  if (origin !== location.hash) {
    toast(err?.message || "Request completed");
    return render();
  }
  if (err) return fail(err);
  toast("Request completed");
  go(next || page);
}
const localTip="LeakTrace operates using local application services, local cryptographic processing and local data storage. Public internet access is not required during normal operation."
function operationStrip(){
 const v=localState
 if(!v)return badge('Checking local services')
 if(!v.operational)return badge('LOCAL SERVICE UNAVAILABLE','bad')
 const items=[['Operating mode',v.verified?'Local / Offline-capable':'Offline readiness unverified'],['Local services','Operational'],['Blockchain network',v.available==null?'Unverified':v.available+'/3 validators available'],['Quorum',v.available==null?'Unverified':v.quorum?'Satisfied':'Unavailable'],['Data storage',v.local?'Local':'Check settings'],['Internet dependency',v.verified?'None required':'Unverified']]
 return items.map(([k,value],i)=>`<div><small>${k}</small><strong class="${i===3&&!v.quorum?'warn':''}">${value}</strong></div>`).join('')
}
async function health(){
 const h=$('#health')
 try{
 const response=await fetch('/api/v2/operation',{cache:'no-store',signal:AbortSignal.timeout(15000)})
 if(!response.ok)throw Error()
 localState=await response.json()
 }catch{localState={operational:false}}
 h.title=localState.verified?localTip:'Local service readiness'
 h.className=localState.operational?(localState.verified?'ok':'warn'):'bad'
 h.innerHTML=icon('verify')+(localState.operational?(localState.verified?'Local / Offline-capable':'Offline readiness unverified'):'Local service unavailable')
 const strip=$('#operation')
 if(strip)strip.innerHTML=operationStrip()
}
$("nav").innerHTML = Object.entries(pages)
  .map(
    ([k, v], i) =>
      ([
        "Workspace",
        "Distribution",
        "",
        "",
        "Investigation",
        "",
        "",
        "Insights",
        "",
        "",
      ][i]
        ? `<small>${["Workspace", "Distribution", "", "", "Investigation", "", "", "Insights"][i]}</small>`
        : "") + `<a title="${v}" href="#${k}">${icon(k)}<span>${v}</span></a>`,
  )
  .join("");
$("#menu").onclick = () => document.body.classList.toggle("compact");
$("#refresh").innerHTML = icon("refresh");
$("#refresh").onclick = () => {
  if (!busy) {
    health();
    render();
    toast("Refreshing local records");
  }
};
$("#start").insertAdjacentHTML("afterbegin", icon("demo"));
const nameOf = (id) => people.find((r) => r.recipient_id === id)?.name || id;
const docOf = (id) => docs.find((r) => r.document_id === id)?.title || id;
function network(c) {
  return (
    `<div class="network"><svg viewBox="0 0 300 160" preserveAspectRatio="none">${c.nodes.map((n, i) => `<path class="${n.available && n.integrity_ok ? "live" : ""}" d="M150 72 L${[50, 150, 250][i]} 136"/>`).join("")}</svg><img src="/static/assets/shield.svg" alt=""><div class="nodes">${c.nodes.map((n, i) => `<button data-act="node:${i}" class="${n.available && n.integrity_ok ? "ok" : "bad"}">${icon("ledger")}<strong>Node ${i + 1}</strong><span>${n.available ? "Online" : "Offline"}</span><small>${n.entry_count} entries · ${n.integrity_ok ? "Intact" : "Check integrity"}</small></button>`).join("")}</div></div>` +
    row(
      badge(
        c.quorum_ready ? "Quorum ready" : "Quorum blocked",
        c.quorum_ready ? "ok" : "bad",
      ) +
        badge(
          c.consistent ? "Consistent" : "Inconsistent",
          c.consistent ? "ok" : "warn",
        ) +
        link("Explore →", "ledger"),
    )
  );
}
function dashboard(d, verified) {
  const m = d.metrics,
    c = d.ledger_cluster;
  const cards = [
    ["protect", "Protected Documents", m.total_encrypted_documents],
    ["people", "Authorized Recipients", m.authorized_recipients],
    ["decrypt", "Completed Decryptions", m.completed_decryption_sessions],
    ["ledger", "Verified Receipts", verified],
    ["scan", "Investigations", m.forensic_investigations],
    ["ledger", "Ledger Availability", c.available_count],
  ];
  const dates = [...new Set(docs.map((x) => x.created_at.slice(0, 10)))]
    .sort()
    .slice(-7);
  const counts = dates.map(
    (t) => docs.filter((x) => x.created_at.slice(0, 10) === t).length,
  );
  return (
    `<div class="metrics">${cards.map(([k, l, v], i) => `<a href="#${k}" class="metric"><i>${icon(i === 3 ? "verify" : k)}</i><div>${l}<strong><span data-count="${v}">${v}</span>${i === 5 ? " / 3" : ""}</strong></div></a>`).join("")}</div>
 <div class="split"><div>${panel("Recent activity", `<div class="timeline">${d.recent_activity.map((a) => `<article>${icon(a.event_type.includes("RECIPIENT") ? "people" : a.event_type.includes("DECRYPT") ? "decrypt" : "protect")}<div>${esc(a.summary)}<small>${esc(a.actor)} · ${date(a.created_at)}</small></div></article>`).join("") || "<p>Protect a document to begin.</p>"}</div>`)}</div>
 ${panel("Ledger health", network(c))}</div>` +
    panel(
      "Quick actions",
      `<div class="actions">${["protect", "people/add", "decrypt", "scan", "verify"].map((k, i) => `<a href="#${k}">${icon(k.split("/")[0])}${["Protect Document", "Add Recipient", "Decrypt Document", "Investigate Document", "Verify Evidence"][i]} ↗</a>`).join("")}</div>`,
    ) +
    panel(
      "Security workflow",
      row(
        ["protect", "decrypt", "ledger", "scan", "verify"]
          .map((k) => link(pages[k], k))
          .join(" → "),
      ),
    ) +
    (dates.length
      ? panel(
          "Documents protected by date",
          dates
            .map(
              (t, i) =>
                `<p>${esc(t)} <meter max="${Math.max(...counts)}" value="${counts[i]}"></meter> ${counts[i]}</p>`,
            )
            .join(""),
        )
      : "")
  );
}

function upload(key, file, json = false) {
  if (!file)
    return `<label class="drop">${icon("upload")}<strong>Drop ${json ? "evidence JSON" : "a PDF"} here</strong><span>${json ? "UTF-8 JSON" : "PDF · Up to 25 MiB"}</span><span class="button">Browse Files</span><input type="file" data-file="${key}" accept=".${json ? "json" : "pdf"}"></label>`;
  let html = row(
    `<strong>${esc(file.name)}</strong> ${file.size.toLocaleString()} bytes ` +
      btn("Remove", "remove:" + key),
  );
  if (!json) {
    preview = URL.createObjectURL(file);
    html += `<iframe title="Document preview" src="${preview}#toolbar=0"></iframe>`;
  }
  return html;
}
const success = (t) => `<h2 class="ok success">${icon("check")}${esc(t)}</h2>`;
function person(r) {
  return (
    fields({
      Recipient: r.name,
      Department: r.department,
      ID: r.recipient_id,
      Access: r.authorized ? "Authorized" : "Revoked",
      "ML-KEM-768 key ID": r.kem_key_id,
      "ML-DSA-65 key ID": r.dsa_key_id,
      Registered: date(r.created_at),
    }) +
    btn(r.authorized ? "Revoke" : "Reauthorize", "access:" + people.indexOf(r))
  );
}
function directory() {
  if (sub === "add")
    return panel(
      "Register recipient",
      `<form id="register"><label>Full name<input required maxlength="80" name="name"></label><label>Department<input required maxlength="80" name="department"></label><button class="primary">Register recipient</button> ${link("Cancel", "people")}</form>`,
    );
  const r = people.find((x) => x.recipient_id === id);
  return (
    (r ? panel("Registration details", person(r)) : "") +
    panel(
      "Recipient directory",
      row(
        `<input id="search" type="search" placeholder="Search name or ID" aria-label="Search recipients"><select id="dept" aria-label="Department"><option value="">All departments</option>${[...new Set(people.map((r) => r.department))].map((d) => `<option>${esc(d)}</option>`).join("")}</select><select id="access" aria-label="Authorization"><option value="">All access</option><option>Authorized</option><option>Revoked</option></select>` +
          link("Add Recipient", "people/add", "primary") +
          btn("Initialize demo recipients", "seed"),
      ) +
        '<div id="directory">' +
        recipientTable() +
        "</div>",
    )
  );
}
function recipientTable() {
  return table(
    ["Name", "Department", "Access", "Key registration", ""],
    people.flatMap((r, i) => {
      let a = r.authorized ? "Authorized" : "Revoked";
      if (
        $("#search") &&
        (!(r.name + " " + r.recipient_id)
          .toLowerCase()
          .includes($("#search").value.toLowerCase()) ||
          ($("#dept").value && $("#dept").value !== r.department) ||
          ($("#access").value && $("#access").value !== a))
      )
        return [];
      return [
        [
          esc(r.name) + "<small>" + esc(r.recipient_id) + "</small>",
          esc(r.department),
          badge(a, r.authorized ? "ok" : "warn"),
          esc(r.kem_key_id && r.dsa_key_id ? "Both registered" : "Incomplete"),
          btn("Details", "person:" + i),
        ],
      ];
    }),
  );
}
function choices(rows, kind, ids) {
  return `<div class="choices">${rows.map((r) => `<label><input type="${kind === "dist" ? "checkbox" : "radio"}" name="${kind}" value="${esc(r.recipient_id)}" ${r.authorized ? "" : "disabled"} ${ids.includes(r.recipient_id) ? "checked" : ""}><span>${esc(r.name)}<small>${esc(r.department)} · ${esc(r.recipient_id)}</small></span>${badge(r.authorized ? "Authorized" : "Revoked", r.authorized ? "ok" : "warn")}</label>`).join("") || link("Register a recipient", "people/add")}</div>`;
}
const methods = { Encryption: "AES-256-GCM", "Key protection": "ML-KEM-768" };
function protect() {
  if (sub === "view" || sub === "done") {
    const d = docs.find((x) => x.document_id === id);
    if (!d) return link("Document library", "protect");
    return panel(
      d.title,
      (sub === "done" ? success("Document protected successfully") : "") +
        fields({
          "Document ID": id,
          Recipients: d.recipient_ids.length,
          Protected: date(d.created_at),
          Pages: d.page_count,
          "Original file": d.original_filename,
          "Encrypted bytes": d.ciphertext_size_bytes,
          "SHA-256": d.plaintext_sha256,
          ...methods,
        }) +
        table(
          ["Recipient", "Key ID"],
          d.capsules.map((c) => [esc(c.recipient_name), esc(c.kem_key_id)]),
        ) +
        row(
          (sub === "done" ? link("View Document", "protect/view/" + id) : "") +
            link("Proceed to Decryption", "decrypt/for/" + id, "primary") +
            link("Return to Dashboard", "home"),
        ),
    );
  }
  if (dist.file && sub) {
    dist.ids = dist.ids.filter((id) =>
      people.some((r) => r.authorized && r.recipient_id === id),
    );
    if (sub === "review" && dist.ids.length)
      return panel(
        "03   Review distribution",
        fields({
          Title: dist.title,
          PDF: dist.file.name,
          Bytes: dist.file.size,
          Recipients: dist.ids.map(nameOf).join(", "),
          ...methods,
        }) +
          row(
            link("Back", "protect/select") +
              btn("Confirm and Protect", "protect", true),
          ),
      );
    return panel(
      "02   Select recipients",
      btn("Select all authorized recipients", "all") +
        choices(people, "dist", dist.ids) +
        row(
          link("Back", "protect") +
            btn("Continue", "review", true, !dist.ids.length) +
            `<span id="count">${dist.ids.length} selected</span>`,
        ),
    );
  }
  return (
    panel(
      "01   Upload document",
      upload("dist", dist.file) +
        `<label>Document title<input maxlength="120" id="title" value="${esc(dist.title || "")}" placeholder="Enter a title"></label>` +
        row(
          btn("Continue", "select", true, !dist.file) +
            download("Download sample PDF", "demo/sample-pdf"),
        ),
    ) +
    panel(
      "Protected documents",
      table(
        ["Document", "Pages", "Recipients", "Protected", ""],
        docs.map((d) => [
          esc(d.title),
          d.page_count,
          d.recipient_ids.length,
          date(d.created_at),
          link("View", "protect/view/" + d.document_id),
        ]),
      ),
    )
  );
}
function released(s) {
  return (
    success("Protected copy ready") +
    fields({
      "Session ID": s.session_id,
      Recipient: nameOf(s.recipient_id),
      "Recipient ID": s.recipient_id,
      Document: docOf(s.document_id),
      Fingerprint: s.fingerprint_id,
      "Digital signature": s.receipt_signature_b64 ? "Signed" : "Unavailable",
      "Ledger commitment": s.quorum_cert ? "Committed" : "Unavailable",
      "PSNR (dB)": s.watermark_psnr,
      BER: s.watermark_ber,
    }) +
    row(
      download(
        "Download Protected PDF",
        sessions + "/" + s.session_id + "/download",
      ) + link("View Ledger Receipt", "ledger/proof/" + s.session_id)+link("Inspect blockchain","chain/local/"+s.session_id)+link("Investigate a copy","scan")+link("Evaluate candidates","collusion/upload/"+s.document_id),
    )
  );
}
function decrypt() {
  const s = records.find((x) => x.session_id === id);
  if (sub === "done" && s?.state === "RELEASED")
    return panel(
      "Download protected document",
      released(s) + link("New decryption", "decrypt"),
    );
  const r = people.find(
    (x) => x.recipient_id === dec.recipient_id && x.authorized,
  );
  const allowed = docs.filter((x) =>
    x.recipient_ids.includes(dec.recipient_id),
  );
  const d = allowed.find((x) => x.document_id === dec.document_id);
  if (r && sub === "review" && d)
    return panel(
      "03   Review decryption request",
      fields({
        Recipient: r.name,
        Department: r.department,
        Document: d.title,
        "Document ID": d.document_id,
        "Release requirement": "Signed receipt, ledger quorum and certified blockchain commitment",
      }) +
        row(
          link("Back", "decrypt/doc") +
            btn("Confirm Decryption", "v2release", true),
        ),
    );
  if (r && sub === "doc")
    return panel(
      "02   Select authorized document",
      `<p>${esc(r.name)}</p>` +
        table(
          ["Document", "Protected", ""],
          allowed.map((x) => [
            esc(x.title),
            date(x.created_at),
            btn("Select", "doc:" + x.document_id, true),
          ]),
        ) +
        link("Back", "decrypt"),
    );
  const target = sub === "for" && docs.find((x) => x.document_id === id);
  return (
    panel(
      "01   Select recipient",
      (target ? `<p>${esc(target.title)}</p>` : "") +
        choices(
          target
            ? people.filter((x) =>
                target.recipient_ids.includes(x.recipient_id),
              )
            : people,
          "dec",
          [dec.recipient_id],
        ) +
        btn("Continue", "choose", true),
    ) +
    panel(
      "Decryption history",
      table(
        ["Session", "Document", "Recipient", "Status", "Copy"],
        records.map((x) => [
          esc(x.session_id),
          esc(docOf(x.document_id)),
          esc(nameOf(x.recipient_id)),
          esc(x.state),
          x.state === "RELEASED"
            ? link("Download & details", "decrypt/done/" + x.session_id)
            : esc(x.error_message),
        ]),
      ),
    )
  );
}
const outcome = (i) =>
  badge(
    i.outcome,
    i.outcome === "MATCHED_COPY"
      ? "ok"
      : i.outcome === "INCONCLUSIVE"
        ? "warn"
        : "bad",
  );
function report(i) {
  const path = investigations + "/" + i.investigation_id;
  return panel(
    i.outcome === "MATCHED_COPY"
      ? "Associated document copy identified"
      : "Investigation results",
    outcome(i) +
      fields({
        Investigation: i.investigation_id,
        File: i.analyzed_filename,
        Document: docOf(i.associated_document_id),
        Recipient: nameOf(i.associated_recipient_id),
        Department: i.recipient_department,
        Session: i.decryption_session_id,
        "Receipt time": date(i.receipt_timestamp),
        Extraction: i.extraction_status,
        Fingerprint: i.fingerprint_commitment_status,
        Signature: i.recipient_signature_status,
        "Merkle proof": i.merkle_proof_status,
        Quorum: i.ledger_quorum_status,
        Evidence: i.evidence_verification_status,
        "Analysis (ms)": i.analysis_latency_ms,
      }) +
      "<p>A matched copy alone does not establish personal guilt.</p>" +
      row(
        download("Download Forensic PDF Report", path + "/report.pdf") +
          download("Export Evidence JSON", path + "/evidence.json") +
          btn("Verify Evidence", "verify:" + i.investigation_id, true) + (i.associated_document_id? link("Analyze collaboration","collusion/upload/"+i.associated_document_id):link("Analyze collaboration","collusion"))+
          link("Start New Investigation", "scan"),
      ),
  );
}
function verification(v) {
  const tests = {
    "Evidence record": v.evidence_record_valid,
    "Digital signature": v.recipient_signature_valid,
    "Fingerprint commitment": v.fingerprint_commitment_valid,
    "Entry binding": v.entry_binding_valid,
    "Merkle proof": v.merkle_proof_valid,
    "Ledger quorum": v.quorum_valid,
    "File hash match": v.analyzed_file_hash_match,
    "Watermark match": v.analyzed_file_watermark_match,
  };
  return panel(
    v.analyzed_file_supplied
      ? "Record and file verification"
      : "Record-only verification",
    badge(
      v.final_status,
      v.evidence_record_valid &&
        (!v.analyzed_file_supplied ||
          (v.analyzed_file_hash_match && v.analyzed_file_watermark_match))
        ? "ok"
        : "bad",
    ) +
      `<div class="choices">${Object.entries(tests)
        .map(
          ([l, b]) =>
            `<article>${l} ${b == null ? badge("Not checked") : b ? badge("Valid", "ok") : badge("Failed", "bad")}</article>`,
        )
        .join("")}</div><p>${esc(v.reason || "")}</p>` +
      link("New verification", "verify"),
  );
}
function ledger(c) {
  const list = records.slice().sort((a, b) => b.seq_index - a.seq_index);
  return (
    panel("Three-node ledger", network(c)) +
    panel(
      "Committed receipts",
      `<p>Latest visible commitment · ${esc(list[0]?.session_id || "None")} </p><p>Verified receipts count released sessions with a stored quorum certificate and signed receipt on the visible ledger.</p>` +
        table(
          [
            "Session ID",
            "Recipient",
            "Timestamp",
            "Commitment hash",
            "Release checks",
            "",
          ],
          list.map((x) => [
            esc(x.session_id),
            esc(nameOf(x.recipient_id)),
            date(x.created_at),
            `<details><summary>${esc(x.entry_hash.slice(0, 12))}…</summary>${esc(x.entry_hash)}</details>`,
            verified.has(x.session_id)
              ? badge("Verified", "ok")
              : badge("Unconfirmed", "warn"),
            link("View Proof", "ledger/proof/" + x.session_id),
          ]),
        ),
    )
  );
}
let verified = new Set();
function research(data) {
  return (
    panel(
      "Benchmark summary",
      data.evaluated ? raw(data.benchmark_summary) : "<p>Not evaluated</p>",
    ) +
    Object.entries(data)
      .filter(([, v]) => Array.isArray(v))
      .map(([k, v]) =>
        panel(
          k.replaceAll("_", " "),
          table(
            Object.keys(v[0] || {}),
            v.map((r) => Object.values(r).map(esc)),
          ),
        ),
      )
      .join("")
  );
}

const distribute = (file, title, ids) =>
  api(
    "documents/distribute",
    form({ file, title, recipient_ids: JSON.stringify(ids) }),
  );
const analyze = (file) => api("forensics/analyze", form({ file }));
const check = (evidence_file, analyzed_pdf) =>
  api("verifier/verify", form({ evidence_file, analyzed_pdf }));
const packageOf = (i) =>
  new File([JSON.stringify(i.evidence_package)], i.investigation_id + ".json", {
    type: "application/json",
  });
let latest;
async function screen(rev) {
  if (page === "home" || page === "ledger") {
    if (sub === "proof") {
      const proof = await api("ledger/proofs/" + enc(id));
      return panel(
        "Merkle inclusion proof",
        link("Back to ledger", "ledger") +
          fields({
            Session: id,
            Node: proof.node_id,
            Recipient: nameOf(proof.entry?.recipient_id),
            Commitment: proof.entry?.entry_hash,
            "Merkle root": proof.merkle_proof?.root_hash,
            "Leaf index": proof.entry?.seq_index,
          }) +
          panel("Inclusion path", raw(proof.merkle_proof)) +
          "<details><summary>Full receipt and checkpoint</summary>" +
          raw(proof) +
          "</details>",
      );
    }
    const [d, l, s] = await Promise.all([
      api("dashboard"),
      api("ledger/receipts"),
      api(sessions),
    ]);
    if (rev !== revision) return;
    nodes = d.ledger_cluster.nodes;
    records = l.receipts;
    const valid = new Set(
      s.sessions
        .filter(
          (x) =>
            x.state === "RELEASED" && x.quorum_cert && x.receipt_signature_b64,
        )
        .map((x) => x.session_id),
    );
    verified = new Set(
      records.filter((x) => valid.has(x.session_id)).map((x) => x.session_id),
    );
    return page === "home"
      ? '<section id="operation">'+operationStrip()+'</section>'+dashboard(d, verified.size)
      : ledger(d.ledger_cluster);
  }
  if (page === "people") return directory();
  if (page === "protect") return protect();
  if (page === "decrypt") {
    const response = await api(sessions);
    if (rev !== revision) return;
    records = response.sessions;
    return decrypt();
  }
  if (page === "scan") {
    if (sub === "report")
      return report(
        latest?.investigation_id === id
          ? latest
          : (await api(investigations + "/" + enc(id))).investigation,
      );
    const list = (await api(investigations)).investigations;
    if (rev !== revision) return;
    return (
      panel(
        "Upload suspected document",
        upload("suspect", suspect) +
          btn("Start Investigation", "investigate", true, !suspect),
      ) +
      panel(
        "Investigation history",
        table(
          ["File", "Outcome", "Investigation", ""],
          list.map((x) => [
            esc(x.analyzed_filename),
            outcome(x),
            esc(x.investigation_id),
            link("Results", "scan/report/" + x.investigation_id),
          ]),
        ),
      )
    );
  }
  if (page === "verify")
    return sub === "result" && result
      ? verification(result)
      : panel("01   Upload evidence JSON", upload("evidence", evidence, true)) +
          panel(
            "02   Associated PDF (optional)",
            upload("pdf", pdf) +
              btn(
                pdf ? "Verify record and PDF" : "Verify record only",
                "check",
                true,
                !evidence,
              ),
          );
  if (page === "demo") return studyPage();
  if (page === "chain") return explorer();
  if (page === "collusion") return collusion();
  if (page === "research")
    return (await comparisons()) + "<details><summary>Additional measurements and session history</summary>"+research(await api("research/metrics"))+"</details>";
  return (
    panel(
      "LeakTrace",
      "<h2>Secure Distribution. Verifiable Attribution.</h2><p>Academic prototype for synthetic PDF research and demonstrations. No production security certification. Keep confidential or personal files out of this environment.</p>",
    ) +
    panel(
      "Trust and limitations",
      "<p>Local software manages keys. Selecting a recipient simulates identity and does not authenticate the person at the keyboard. The receipt ledger and three permissioned validators share this host. Short experimental codes and simulated calibration do not guarantee attribution. A local folder may be synchronized by Windows or OneDrive. Use an approved unsynchronized location for sensitive research data.</p><p>Watermark recovery can fail after document changes. A match identifies a distributed copy and cannot independently establish who disclosed it.</p>",
    ) +
    panel(
      "Research implementation",
      fields({
        ...methods,
        Signatures: "ML-DSA-65",
        Watermark: "DCT, Reed-Solomon and repeated probabilistic codes",
        Ledger: "2 of 3 approvals and Merkle inclusion proofs",
      }),
    )
  );
}
async function render() {
  if (busy) return;
  if (innerWidth <= 1100) document.body.classList.remove("compact");
  const rev = ++revision;
  dialog.close();
  if (preview) URL.revokeObjectURL(preview);
  [page, sub, id] = location.hash.slice(1).split("/");
  if(page==="study") page="demo";
  if (!Object.hasOwn(pages, page)) page = "home";
  $("h1").textContent = pages[page];
  document.title = pages[page] + " · LeakTrace";
  document
    .querySelectorAll("nav a")
    .forEach((a) =>
      a.setAttribute("aria-current", a.hash === "#" + page ? "page" : "false"),
    );
  main.innerHTML = '<div class="skeleton" aria-label="Loading"></div>';
  try {
    if (
      !["demo", "research", "about", "verify", "study", "chain"].includes(page)
    ) {
      const [r, d] = await Promise.all([api("recipients"), api("documents")]);
      if (rev !== revision) return;
      people = r.recipients;
      docs = d.documents;
    }
    const html = await screen(rev);
    if (rev !== revision) return;
    show(html);
    if (!matchMedia("(prefers-reduced-motion: reduce)").matches)
      document.querySelectorAll("[data-count]").forEach((el) => {
        const t = performance.now();
        requestAnimationFrame(function tick(now) {
          let p = Math.max(0, Math.min(1, (now - t) / 450));
          el.textContent = Math.round(p * Number(el.dataset.count));
          if (p < 1) requestAnimationFrame(tick);
        });
      });
  } catch (e) {
    if (rev === revision) fail(e);
  }
}
async function selectFile(key, f) {
  if (!f) return;
  const rev = revision;
  try {
    if (key === "evidence") {
      if (!/\.json$/i.test(f.name))
        throw Error("Select an evidence JSON file.");
      try {
        JSON.parse(await f.text());
      } catch {
        throw Error("The evidence file contains invalid JSON.");
      }
      if (rev !== revision) return;
      evidence = f;
    } else {
      if (
        !/\.pdf$/i.test(f.name) ||
        f.size > 25 * 1024 * 1024 ||
        !(await f.slice(0, 1024).text()).includes("%PDF-")
      )
        throw Error("Choose a valid PDF up to 25 MiB.");
      if (rev !== revision) return;
      if (key === "dist")
        dist = {
          title: dist.title || f.name.slice(0, -4).slice(0, 120),
          file: f,
          ids: [],
        };
      else if (key === "suspect") suspect = f;
      else pdf = f;
    }
    render();
  } catch (e) {
    toast(e.message);
  }
}
document.ondragover = (e) => e.preventDefault();
document.ondrop = (e) => {
  e.preventDefault();
  const input = e.target.closest(".drop")?.querySelector("input");
  if (input) selectFile(input.dataset.file, e.dataTransfer.files[0]);
};
document.oninput = (e) => {
  const x = e.target;
  if (x.id === "title") dist.title = x.value;
  if (["dept", "search", "access"].includes(x.id))
    $("#directory").innerHTML = recipientTable();
  if (x.dataset.file) selectFile(x.dataset.file, x.files[0]);
  if (x.name === "dist") {
    dist.ids = [...document.querySelectorAll("[name=dist]:checked")].map(
      (x) => x.value,
    );
    $("#count").textContent = dist.ids.length + " selected";
    $("[data-act=review]").disabled = !dist.ids.length;
  }
  if (x.name === "dec") dec = { recipient_id: x.value };

};
document.onsubmit = (e) => {
  e.preventDefault();
  const data = Object.fromEntries(new FormData(e.target));
  run(
    "Generating recipient keys",
    async () =>
      "people/details/" +
      enc((await api("recipients", data)).recipient.recipient_id),
  );
};
document.onclick = (e) => {
  const b = e.target.closest("[data-act]");
  if (!b || busy) return;
  const [a, x] = b.dataset.act.split(":");
  const r = people[x],
    n = nodes[x];
  switch (a) {
    case "close":
      return dialog.close();
    case "return":
      return render();
    case "remove":
      if (x === "dist") dist = {};
      if (x === "suspect") suspect = null;
      if (x === "pdf") pdf = null;
      if (x === "evidence") evidence = null;
      return render();
    case "person":
      return popup(person(r));
    case "access":
      return confirmAction(
        (r.authorized ? "Revoke access for " : "Reauthorize ") + r.name + "?",
        "change:" + x,
      );
    case "change":
      return run(
        "Updating authorization",
        async () => {
          await api(
            "recipients/" +
              enc(r.recipient_id) +
              (r.authorized ? "/revoke" : "/authorize"),
            {},
          );
        },
        "ledger",
      );
    case "seed":
      return run("Initializing demo keys", async () => {
        await api("recipients/demo", {});
      });
    case "node":
      return popup(
        panel(
          n.node_id,
          fields({
            Availability: n.available,
            Integrity: n.integrity_ok,
            Entries: n.entry_count,
            "Key ID": n.key_id,
            "Merkle root": n.merkle_root,
          }) +
            btn(n.available ? "Take offline" : "Restore node", "toggle:" + x),
        ),
      );
    case "toggle":
      return confirmAction(
        "Change availability for " + n.node_id + "? This may affect quorum.",
        "nodechange:" + x,
      );
    case "nodechange":
      return run(
        "Updating ledger node",
        async () => {
          await api("ledger/nodes/" + enc(n.node_id) + "/availability", {
            available: !n.available,
          });
          return "ledger";
        },
        "ledger",
      );
    case "select":
      return dist.title?.trim()
        ? go("protect/select")
        : toast("Enter a document title.");
    case "all":
      dist.ids = people.filter((r) => r.authorized).map((r) => r.recipient_id);
      return render();
    case "review":
      return go("protect/review");
    case "protect":
      return run("Protecting document", async () => {
        const d = (await distribute(dist.file, dist.title, dist.ids)).document;
        dist = {};
        return "protect/done/" + d.document_id;
      });
    case "choose":
      if (!$("[name=dec]:checked"))
        return toast("Select an authorized recipient.");
      if (sub === "for") {
        dec.document_id = id;
        return go("decrypt/review");
      }
      return go("decrypt/doc");
    case "doc":
      dec.document_id = x;
      return go("decrypt/review");
    case "investigate":
      return run("Analyzing suspected document", async () => {
        latest = (await analyze(suspect)).investigation;
        suspect = null;
        return "scan/report/" + latest.investigation_id;
      });
    case "verify":
      return run(
        "Loading evidence",
        async () => {
          evidence = packageOf(
            (await api(investigations + "/" + enc(x))).investigation,
          );
          pdf = null;
          return "verify";
        },
        "verify",
      );
    case "check":
      return run("Verifying evidence", async () => {
        result = (await check(evidence, pdf)).verification;
        evidence = pdf = null;
        return "verify/result";
      });
  }
};
window.onhashchange = render;
health();
setInterval(health, 15000);
window.addEventListener("DOMContentLoaded", render);
const header = $("header");
new ResizeObserver(() => {
  document.body.style.setProperty(
    "--header-height",
    header.offsetHeight + "px",
  );
}).observe(header);

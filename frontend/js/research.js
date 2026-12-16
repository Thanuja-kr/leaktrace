const studySteps=[
["Initialize recipients","Register five synthetic identities and generate their local keys.","people"],
["Generate document","Create a synthetic confidential PDF for this study.","protect"],
["Encrypt and distribute","Encrypt once and prepare five post-quantum key capsules.","protect"],
["Assign fingerprints","Generate document-specific codes. Patterns show commitment prefixes.","verify"],
["Request decryption","Validate authorization and access to each recipient capsule before issuance.","decrypt"],
["Sign and commit","Each release signs a receipt and verifies its block before decryption. Marking runs in the same request.","ledger"],
["Personalized copies","Retrieve the five marked documents produced by the authorized requests.","protect"],
["Inspect blockchain","Read the certified history and current validator participation.","ledger"],
["Individual investigation","Recover the session mark and check its signed evidence.","scan"],
["Controlled collaboration","Combine only synthetic study copies. The scorer never receives the fixture labels.","people"],
["Evaluate candidates","Recover symbols, score the population and check issuance records.","research"],
["False-accusation control","Analyze the unmarked original and inspect the actual decision.","verify"],
["Verify provenance","Validate the chain and test an altered root on a disposable copy.","ledger"],
["Consolidated summary","Compare three algorithms on identical synthetic fixtures.","research"]]
let study, investigation, selectedDoc, chain, faultsResult;
const newID = () => crypto.randomUUID().replaceAll("-", "").slice(0, 24);
const exportsFor = (key, csv = false) =>
  row(
    ["pdf", "json", ...(csv ? ["csv"] : [])]
      .map((fmt) =>
        download(
          "Download " + fmt.toUpperCase(),
          "v2/export/" + key + "/" + fmt,
        ),
      )
      .join(""),
  );
const cases = () =>
  '<select id="case" aria-label="Synthetic fixture">' +
  Object.entries({
    pair: "Two copies",
    trio: "Three copies",
    five: "Five copies",
    single: "Single copy",
    original: "Unmarked original",
    unrelated: "Unrelated PDF",
    compressed: "JPEG compression",
    masked: "Partial mask",
    cropped: "Crop",
  })
    .map(([v, l]) => `<option value="${v}">${l}</option>`)
    .join("") +
  "</select>";
const fraction = (r) =>
  r.value == null ? "NOT MEASURED" : r.numerator + " / " + r.denominator;
function ranking(r, run = "local") {
  const max = Math.max(
    1,
    ...r.candidates.map((x) => Math.abs(x.score)),
    r.threshold || 0,
  );
  const above = r.candidates.filter(
    (x) => r.threshold != null && x.score > r.threshold,
  ).length;
  return panel(
    "Attribution Reliability",
    badge(r.outcome, "warn") +
      " " +
      badge(
        r.marker ? "Document marker recovered" : "Marker unavailable",
        r.marker ? "ok" : "warn",
      ) +
      "<div class=stats>" +
      fields({
        Investigation: r.investigation,
        Document: r.document,
        Algorithm: r.algorithm,
        Registered: r.candidates.length,
        Recovered: r.recovered,
        Erased: r.erased,
        Threshold: r.threshold?.toFixed(3) ?? "Unavailable",
        "Above threshold": above,
        "Below or equal":
          r.threshold == null ? "—" : r.candidates.length - above,
        "Verified release records": r.verified_sessions,
        "Analysis (ms)": r.duration_ms,
        "Simulated null trials": r.calibration_trials,
        "Target alpha": r.alpha,
      }) +
      "</div>" +
      "<p>EXPERIMENTAL – INSUFFICIENT CALIBRATION · Simulated threshold only. Cyan line = threshold. Scores are not confidence percentages.</p>" +
      r.candidates
        .map(
          (
            x,
          ) => `<article><div style="flex:1;min-width:0"><strong>${esc(x.alias)} · ${x.score.toFixed(3)}</strong>
 <div class="scale"><i style="left:${50 + (Math.min(0, x.score) * 50) / max}%;width:${(Math.abs(x.score) * 50) / max}%;background:${x.associated ? "#ffc36e" : "#748ba6"}"></i>${r.threshold == null ? "" : `<b style="left:${50 + (r.threshold * 50) / max}%"></b>`}</div>
 ${badge(x.associated ? "Associated issued copy" : "No association", x.associated ? "warn" : "")}
 ${x.sessions.map((s) => `<small>${badge("Record verified", "ok")} ${s.binding_match ? "Binding tag matches" : "No exact tag"} ${esc(s.session)}</small>` + link("Inspect block", "chain/" + run + "/" + s.block) + (run === "local" ? link("Session", "decrypt/done/" + s.session) : "")).join("")}</div></article>`,
        )
        .join("") +
      "<p>" +
      esc(r.notice) +
      "</p><details><summary>DCT capacity</summary>" +
      fields(r.capacity) +
      "</details>",
  );
}
function metrics(b) {
  const labels = ["A · Blind extraction", "B · Reference mixture", "C · Tardos-style"];
  const keys = ["A", "B", "C"];
  const chart = (title, k) =>
    panel(
      title,
      keys
        .map((m, i) => {
          const r = b.metrics[m][k];
          return `<p>${labels[i]} · ${fraction(r)}</p><meter min="0" max="1" value="${r.value ?? 0}"></meter>`;
        })
        .join(""),
    );
  const f = b.metrics.C.family_wise;
  return (
    panel(
      "Attribution Reliability",
      badge(b.calibration, "warn") +
        fields({
          "Evaluation documents": b.documents,
          "Physical trials": b.rows.C.length,
          "Independent simulated null trials": b.simulation_trials,
          "Family-wise errors": fraction(f),
        }) +
        (f.numerator === 0
          ? `<p>0 observed false accusations in ${f.denominator} evaluated trials</p>`
          : "") +
        "<p>Repeated copies share a source. Wilson intervals in JSON are descriptive only. B uses issued reference signals and searches mixtures of up to three.</p>" +
        table(
          ["Measure", ...labels],
          Object.keys(b.metrics.A).map((k) => [
            esc(k.replaceAll("_", " ")),
            ...keys.map((m) => fraction(b.metrics[m][k])),
          ]),
        ) +
        table(
          ["Fixture", "Truth", ...labels],
          b.rows.C.map((r, i) => [
            esc(r.case),
            esc(r.truth || "None"),
            ...keys.map((m) =>
              esc(b.rows[m][i].selected || b.rows[m][i].outcome),
            ),
          ]),
        ),
    ) +
    '<div class="metrics">' +
    chart("At least one recovered", "at_least_one") +
    chart("Family-wise errors", "family_wise") +
    chart("Inconclusive", "inconclusive") +
    "</div>" +
    panel(
      "Collusion-resistant fingerprinting · score distribution",
      Object.entries(b.scores)
        .map(
          ([k, v]) =>
            `<p>${k} · ${v.length} observations</p><div class="scale">${v.map((x) => `<b title="${x}" style="left:${50 + 2 * x}%;background:${k === "genuine" ? "#50e6b5" : "#8996ff"}"></b>`).join("")}</div>`,
        )
        .join("") + "<small>−25 to +25 · One mark per score</small>",
    ) +
    panel(
      "Watermark robustness and release performance",
      table(
        [
          "Copy",
          "PSNR dB","SSIM","Decryption ms","Size change (bytes)",
          "Bit errors / bits",
          "PDF bytes",
          "Release ms",
          "Commit ms",
        ],
        b.quality.map((q) => [
          q.copy,
          q.psnr_db.toFixed(2),q.ssim?.toFixed(4)??"NOT MEASURED",q.decryption_ms??"NOT MEASURED",q.storage_delta_bytes??"NOT MEASURED",
          q.bit_errors + " / " + q.bits,
          q.bytes,
          q.release_ms,
          q.commit_ms,
        ]),
      ),
    ) +
    panel(
      "Computational performance · analysis time (ms)",
      table(
        ["Case", ...labels],
        b.rows.A.map((r, i) => [r.case, ...keys.map((m) => b.rows[m][i].ms)]),
      ),
    )
  );
}
async function studyPage() {
  if (!sub)
    return (
      panel(
        "Interactive Demo",
        `<div class="center illustration">${icon("research")}<h2>From fingerprint to verified block</h2><p>Five synthetic recipients · Three validators · Fourteen steps</p>${btn("Guided Demo", "v2guided", true) + btn("Automatic Demo", "v2auto")}</div>` +
          row(
            btn("Test validator outages", "v2faults"),
          ) +
          (faultsResult ? fields(faultsResult) : ""),
      ) +
      panel(
        "Saved studies",
        (await api("v2/studies")).map((x) => link(x, "demo/" + x)).join(" ") ||
          "No studies yet",
      )
    );
  if (study?.run !== sub) {
    const saved = await api("v2/studies");
    if (!saved.includes(sub)) return link("Start a new study", "demo");
    study = await api("v2/study/" + sub);
  }
  const n = Math.max(0, Math.min(parseInt(id) || 0, 13, study.timeline?.length||0));
  const [title, desc, k] = studySteps[n],
    done = study.timeline?.[n];
  return (
    panel(
      "Interactive Demo · " + (n + 1) + " / 14",
      `<div class="steps">${studySteps.map((s, i) => `<span class="${i === n ? "current" : study.timeline?.[i] ? "complete" : ""}">${i + 1}</span>`).join("")}</div>
 <div class="center illustration">${icon(k)}<h2>${title}</h2><p>${desc}</p>${!done && n === 9 ? cases() : ""}</div>` +
        row(
          link("Previous", n ? "demo/" + sub + "/" + (n - 1) : "demo") +
            (!done
              ? btn("Run step", "v2step:" + n, true)
              : n < 13
                ? link("Next", "demo/" + sub + "/" + (n + 1), "primary")
                : link("View Evidence", "chain/" + sub)) +
            link("Restart Demo", "demo"),
        ) +
        (done
          ? fields(
              Object.fromEntries(
                Object.entries(done).filter(([k]) => k !== "capacity"),
              ),
            ) + (done.capacity ? fields(done.capacity) : "")
          : "") +
        (done && n === 3
          ? `<div class="actions">${done.commitments.map((c) => `<div><small>${esc(c)}</small><div class="pattern">${[...c].map((x) => `<i style="height:${6 + parseInt(x, 16) * 2}px"></i>`).join("")}</div></div>`).join("")}</div>`
          : "") +
        (done && n === 6
          ? row(
              Object.keys(study.copies)
                .map((k) => download("Copy " + k, "v2/copy/" + sub + "/" + k))
                .join(""),
            )
          : "") +
        (done && n >= 5
          ? row(link("Blockchain evidence", "chain/" + sub)) +
            exportsFor(sub, !!study.benchmark)
          : ""),
    ) +
    (done && n === 10
      ? ranking(study.analysis, sub)
      : done && n === 11
        ? ranking(study.negative, sub)
        : done && n === 13
          ? '<div class="metrics">' +
            panel("Collusion-aware fingerprinting", esc(done.association)) +
            panel("False-accusation control", esc(done.control)) +
            panel(
              "Blockchain provenance",
              done.verified_blocks + " verified blocks",
            ) +
            "</div>" +
            metrics(study.benchmark)
          : "")
  );
}
async function executeStudy(n, automatic) {
  const key = study.run,
    choice = $("#case")?.value || "pair";
  await run(
    "Interactive Demo",
    async () => {
      let i = n;
      do {
        processing(studySteps[i][0], studySteps[i][2]);
        study = await api("v2/interactive/" + key + "/" + i, { case: choice });
        i++;
      } while (automatic && i < 14);
      return "demo/" + key + "/" + (i - 1);
    },
    "research",
  );
}
async function explorer() {
  const runs = await api("v2/studies");
  const key = sub || "local";
  chain = await api("v2/chain/" + key);
  const b = chain.blocks.find((x) => x.hash === id || x.transactions.some(tx=>tx.body.session===id)) || chain.blocks.at(-1);
  return (
    panel(
      "Permissioned network · " + key,
      row(
        link("Local releases", "chain") +
          runs
            .map((x) => link("Study " + x.slice(0, 8), "chain/" + x))
            .join(""),
      ) +
        row(
          btn("Verify blockchain", "v2refresh", true) +
            btn("Refresh network", "v2refresh") +
            link("Receipt ledger", "ledger") +
            download(
              "Export verification report",
              "v2/export/" + key + "/chain",
            ),
        ) +
        badge(
          chain.quorum ? "Quorum available" : "Quorum unavailable",
          chain.quorum ? "ok" : "warn",
        ) +
        " " +
        badge("History verified · " + chain.verification_ms + " ms", "ok") +
        `<div class="network"><svg viewBox="0 0 300 160" preserveAspectRatio="none">${Object.values(
          chain.nodes,
        )
          .map(
            (v, i) =>
              `<path class="${v.online ? "live" : ""}" d="M150 50 L${[50, 150, 250][i]} 130"/>`,
          )
          .join(
            "",
          )}</svg><img alt="" src="/static/assets/shield.svg"><div class="nodes">${Object.entries(
          chain.nodes,
        )
          .map(
            ([k, v]) =>
              `<button data-act="v2node:${k}">Node ${k} ${badge(v.online ? "Online" : "Offline", v.online ? "ok" : "bad")}<small>${v.online ? "Synced · height " + v.height : "Unavailable"}</small></button>`,
          )
          .join("")}</div></div>`,
    ) +
    panel(
      "Linked blocks",
      `<input type="search" id="blockSearch" aria-label="Search chain" placeholder="Transaction, session, document or block hash"><div class="blocks">${chain.blocks.map((x) => `<a class="button ${b.hash === x.hash ? "primary" : ""}" href="#chain/${key}/${x.hash}">${x.header.height ? "Block " + x.header.height : "Genesis"} · ${x.hash.slice(0, 10)}</a>`).join("")}</div>` +
        fields({
          ...b.header,
          hash: b.hash,
          approvals: Object.keys(b.certificate).join(", ") || "Genesis anchor",
        }) +
        (b.proof
          ? `<details open><summary>Merkle inclusion · single transaction</summary>${fields({ "Transaction ID": b.header.ids[0], "Leaf = root": b.proof.root_hash })}${raw(b.proof)}</details><details><summary>Inspect transaction</summary>${raw(b.transactions)}</details><details><summary>Validator signatures and quorum certificate</summary>${raw(b.certificate)}</details>`
          : ""),
    )
  );
}
async function collusion() {
  if (sub === "results" && investigation)
    return (
      ranking(investigation) +
      exportsFor(investigation.investigation) +
      link("Start new investigation", "collusion")
    );
  if (sub === "fixture") {
    const s = await api("v2/study/" + id);
    return (
      ranking(s.analysis, id) +
      exportsFor(id, !!s.benchmark) +
      link("Start new investigation", "collusion")
    );
  }
  if (sub === "upload")
    return panel(
      "02   Upload suspected document",
      fields({ Document: id }) +
        '<input id="v2pdf" type="file" accept=".pdf">' +
        row(
          link("Back", "collusion") +
            btn("Extract and evaluate", "v2analyze", true),
        ),
    );
  const runs = await api("v2/studies");
  return (
    panel(
      "01   Select protected document",
      "<p>Choose a document issued with probabilistic fingerprints. For individual copies use Forensic Analyzer.</p>" +
        table(
          ["Document", "Identifier", ""],
          docs.map((d) => [
            esc(d.title),
            esc(d.document_id),
            link("Select", "collusion/upload/" + d.document_id),
          ]),
        ),
    ) +
    panel(
      "Synthetic research fixtures",
      row(
        link("Generate a fixture", "demo", "primary") +
          runs
            .map((x) => btn("Study " + x.slice(0, 8), "v2fixture:" + x))
            .join(""),
      ),
    )
  );
}
async function comparisons() {
  const studies=await api("v2/studies"); const key=sub||studies[0];
  if (!key)
    return panel("Secure distribution and blockchain provenance", link("Initialize a study", "demo"));
  const s = await api("v2/study/" + key);
  return (
    panel(
      "Secure distribution and blockchain provenance",
      row(
        link("Open study", "demo/" + key) + studies.filter(x=>x!==key).map(x=>link("Study "+x.slice(0,8),"research/"+x)).join("")+
          btn("Quick benchmark", "v2bench:" + key, true) +
          btn("Extended benchmark", "v2extended:" + key),
      ) +
        (s.benchmark ? exportsFor(key, true) : "NOT MEASURED") +
        fields({
          "Distribution ms": s.steps[1]?.distribution_ms ?? "NOT MEASURED",
          "Verification ms": s.steps[9]?.verification_ms ?? "NOT MEASURED",
          "Chain bytes": s.steps[9]?.chain_bytes ?? "NOT MEASURED",
          "Encryption ms": s.steps[1]?.encryption_ms ?? "NOT MEASURED",
        }),
    ) + (s.benchmark ? metrics(s.benchmark) : "")
  );
}
document.addEventListener("input", (e) => {
  if (e.target.id === "blockSearch")
    document
      .querySelectorAll(".blocks a")
      .forEach(
        (a, i) =>
          (a.style.display = JSON.stringify(chain.blocks[i])
            .toLowerCase()
            .includes(e.target.value.toLowerCase())
            ? ""
            : "none"),
      );
});
document.addEventListener("click", (e) => {
  const b = e.target.closest("[data-act]");
  if (!b || busy) return;
  const [a, x] = b.dataset.act.split(":");
  if (a === "v2auto" || a === "v2guided") {
    study = { run: newID(), steps: [] };
    return a === "v2guided"
      ? go("demo/" + study.run + "/0")
      : executeStudy(0, true);
  }
  if (a === "v2step") return executeStudy(+x, false);
  if (a === "v2node") return popup(fields(chain.nodes[x]));
  if (a === "v2refresh") return render();
  if (a === "v2faults")
    return run("Testing isolated validator outages", async () => {
      faultsResult = await api("v2/faults", {});
      return "demo";
    });
  if (a === "v2fixture")
    return run("Loading fixture", async () => {
      const s = await api("v2/study/" + x);
      return s.analysis
        ? "collusion/fixture/" + x
        : "demo/" + x + "/" + (s.timeline?.length||0);
    });
  if (a === "v2bench" || a === "v2extended")
    return run("Comparing methods A, B and C", async () => {
      study = await api("v2/benchmark/" + x, { extended: a === "v2extended" });
      return "research/" + x;
    });
  if (a === "v2analyze") {
    const file = $("#v2pdf").files[0];
    if (!file) return toast("Choose a PDF first");
    return run(
      "Extracting symbols and evaluating candidates",
      async () => {
        investigation = await api("v2/analyze/" + enc(id), form({ file }));
        return "collusion/results";
      },
      "scan",
    );
  }
  if (a === "v2release") {
    dec.request_id ||= newID();
    return run("Requesting blockchain-gated release", async () => {
      const s = await api("v2/release", dec);
      dec = {};
      return "decrypt/done/" + s.session;
    });
  }
});
setInterval(async () => {
  if (!busy || !["demo", "research"].includes(page)) return;
  try {
    const { progress } = await api("v2/status");
    if (progress !== "Idle" && $("main progress + p"))
      $("main progress + p").textContent = progress;
  } catch {}
}, 1200);

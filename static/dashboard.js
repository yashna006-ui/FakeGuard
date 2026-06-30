const dropzone = document.getElementById("dropzone");
const fileInput = document.getElementById("fileInput");
const uploadCard = document.getElementById("uploadCard");
const scanCard = document.getElementById("scanCard");
const resultCard = document.getElementById("resultCard");
const errorCard = document.getElementById("errorCard");
const scanFilename = document.getElementById("scanFilename");
const pipeline = document.getElementById("pipeline");
const scanProgress = document.getElementById("scanProgress");
const scanPct = document.getElementById("scanPct");

// Each stage mirrors an actual step in analyzer.py — name, what it does,
// and what the engine moves on to check next.
const PIPELINE_STAGES = [
  {
    name: "Digital Signature Check",
    desc: "Reading the file's PE header to look for an embedded code-signing certificate from a verified publisher.",
    next: "Next: scanning the filename for piracy/crack keywords",
  },
  {
    name: "Filename Pattern Scan",
    desc: "Comparing the filename against known piracy/scareware keyword patterns (crack, keygen, activator, etc).",
    next: "Next: checking file size against expected installer size",
  },
  {
    name: "File Size Sanity Check",
    desc: "Comparing the file's actual size against the expected size range for the software it claims to be.",
    next: "Next: extracting and scanning readable text inside the file",
  },
  {
    name: "Embedded String Scan",
    desc: "Extracting readable text from inside the binary and matching it against known scareware/scam phrases.",
    next: "Next: computing SHA-256 fingerprint and checking the blacklist",
  },
  {
    name: "Hash Blacklist Lookup",
    desc: "Computing the file's SHA-256 hash and comparing it against a database of known-bad file fingerprints.",
    next: "Next: scoring all results into a final verdict",
  },
];

dropzone.addEventListener("click", () => fileInput.click());
dropzone.addEventListener("dragover", (e) => { e.preventDefault(); dropzone.classList.add("dragover"); });
dropzone.addEventListener("dragleave", () => dropzone.classList.remove("dragover"));
dropzone.addEventListener("drop", (e) => {
  e.preventDefault();
  dropzone.classList.remove("dragover");
  if (e.dataTransfer.files.length) handleFile(e.dataTransfer.files[0]);
});
fileInput.addEventListener("change", () => {
  if (fileInput.files.length) handleFile(fileInput.files[0]);
});

document.getElementById("resetBtn").addEventListener("click", resetUI);
document.getElementById("errorResetBtn").addEventListener("click", resetUI);

function resetUI() {
  uploadCard.classList.remove("hidden");
  scanCard.classList.add("hidden");
  resultCard.classList.add("hidden");
  errorCard.classList.add("hidden");
  fileInput.value = "";
}

function handleFile(file) {
  uploadCard.classList.add("hidden");
  errorCard.classList.add("hidden");
  scanCard.classList.remove("hidden");
  scanFilename.textContent = file.name;
  scanProgress.style.width = "0%";
  scanPct.textContent = "0%";

  pipeline.innerHTML = PIPELINE_STAGES.map((s, i) => `
    <div class="pipe-stage" id="pipeStage${i}">
      <div>
        <div class="pipe-stage-name">${s.name}</div>
        <div class="pipe-stage-desc">${s.desc}</div>
        <div class="pipe-stage-next" id="pipeNext${i}"></div>
      </div>
    </div>
  `).join("");

  let stageIndex = 0;
  const stageInterval = setInterval(() => {
    if (stageIndex > 0) {
      document.getElementById(`pipeStage${stageIndex - 1}`)?.classList.remove("active");
      document.getElementById(`pipeStage${stageIndex - 1}`)?.classList.add("done");
    }
    if (stageIndex < PIPELINE_STAGES.length) {
      const el = document.getElementById(`pipeStage${stageIndex}`);
      el?.classList.add("active");
      document.getElementById(`pipeNext${stageIndex}`).textContent = PIPELINE_STAGES[stageIndex].next;

      const pct = Math.round(((stageIndex + 1) / PIPELINE_STAGES.length) * 100);
      scanProgress.style.width = pct + "%";
      scanPct.textContent = pct + "%";
    }
    stageIndex++;
    if (stageIndex > PIPELINE_STAGES.length) clearInterval(stageInterval);
  }, 420);

  const formData = new FormData();
  formData.append("file", file);

  const minDelay = new Promise((res) => setTimeout(res, PIPELINE_STAGES.length * 420 + 300));
  const upload = fetch("/scan", { method: "POST", body: formData }).then((r) => r.json());

  Promise.all([upload, minDelay])
    .then(([data]) => {
      clearInterval(stageInterval);
      if (data.error) {
        showError(data.error);
      } else {
        showResult(data);
      }
    })
    .catch((err) => {
      clearInterval(stageInterval);
      showError("Could not reach the server. Make sure app.py is running in a terminal, then try again.");
    });
}

function showError(message) {
  scanCard.classList.add("hidden");
  errorCard.classList.remove("hidden");
  document.getElementById("errorText").textContent = message;
}

function showResult(data) {
  const { report, verdict } = data;

  scanCard.classList.add("hidden");
  resultCard.classList.remove("hidden");

  const badge = document.getElementById("verdictBadge");
  badge.textContent = verdict.verdict;
  badge.className = `verdict-badge ${verdict.verdict_class}`;

  document.getElementById("verdictFilename").textContent = report.filename;
  document.getElementById("verdictHash").textContent = `SHA-256: ${report.sha256}`;
  document.getElementById("verdictSummary").textContent =
    `${verdict.summary} (${verdict.failed_count} of ${verdict.max_score} checks flagged)`;

  const checklist = document.getElementById("checklist");
  checklist.innerHTML = report.checks.map((c) => {
    const cls = c.passed === true ? "pass" : c.passed === false ? "fail" : "skip";
    const icon = c.passed === true ? "fa-circle-check" : c.passed === false ? "fa-circle-xmark" : "fa-circle-minus";
    return `
      <div class="check-item ${cls}">
        <div class="check-icon"><i class="fa-solid ${icon}"></i></div>
        <div>
          <div class="check-name">${c.name}</div>
          <div class="check-detail">${c.detail}</div>
        </div>
      </div>
    `;
  }).join("");

  document.getElementById("nextSteps").innerHTML = buildNextSteps(verdict).map(
    (s) => `<div class="next-step-item">${s}</div>`
  ).join("");

  document.getElementById("awarenessText").textContent = verdict.awareness_note || "";
}

function buildNextSteps(verdict) {
  if (verdict.verdict_class === "danger") {
    return [
      "Do not run this file under any circumstances.",
      "Delete it, or quarantine it in an isolated/offline folder for further analysis.",
      "If downloaded from a website, avoid that source for future downloads.",
      "Run a full scan with your installed antivirus software as a second opinion.",
    ];
  }
  if (verdict.verdict_class === "warn") {
    return [
      "Verify the file was downloaded from the official, verified source (publisher's real website).",
      "Cross-check the file's SHA-256 hash against the publisher's official release hash, if published.",
      "When in doubt, do not run it — re-download from a trusted source instead.",
    ];
  }
  return [
    "No major static red flags were found, but static analysis alone cannot guarantee 100% safety.",
    "Still recommended: only install software from official, verified sources.",
    "Keep your antivirus and OS up to date as an additional layer of protection.",
  ];
}
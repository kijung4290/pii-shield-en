/* PII Shield EN · interactive review, manual masking, live progress and auto-update UI */

const state = {
  inputMode: "file",
  engine: "fast",
  mode: "both",
  style: "tag",
  categories: {},
  enabledCategories: new Set(),
  disabledSpanIds: new Set(),
  manualSpans: [], // [{ start, end, text, category, replacement }]
  manualBoxes: [], // [{ id, page, x0, y0, x1, y1, category, originalText, replacement }]
  drawBoxMode: true, // On by default so users can drag on images/PDFs right away
  history: [], // Undo stack
  pendingSelection: null, // { start, end, text }
  pendingBoxEdit: null, // { box, isNew }
  sessionId: null,
  currentFilename: null,
  lastResult: null,
  pdfCompareView: "split",
  calcSpeed: "realtime",
  samples: [],
  updatePollTimer: null,
};

const $ = (sel) => document.querySelector(sel);
const $$ = (sel) => Array.from(document.querySelectorAll(sel));

let toastTimer = null;
function showToast(msg) {
  const el = $("#toast");
  el.textContent = msg;
  el.classList.remove("hidden");
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => el.classList.add("hidden"), 2600);
}

function escapeHtml(str) {
  return String(str)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

function parseListInput(val) {
  return (val || "")
    .split(/[\n,]/)
    .map((s) => s.trim())
    .filter(Boolean);
}

function formatBytes(bytes) {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

// ── Undo history ────────────────────────────────────────────────────────

function pushHistory() {
  state.history.push({
    disabledSpanIds: Array.from(state.disabledSpanIds),
    manualSpans: state.manualSpans.map((s) => ({ ...s })),
    manualBoxes: state.manualBoxes.map((b) => ({ ...b })),
  });
  if (state.history.length > 40) state.history.shift();
  updateUndoBtn();
}

function updateUndoBtn() {
  $("#undoBtn").disabled = state.history.length === 0;
}

async function undoLastAction() {
  if (!state.history.length) return;
  const prev = state.history.pop();
  state.disabledSpanIds = new Set(prev.disabledSpanIds);
  state.manualSpans = prev.manualSpans;
  state.manualBoxes = prev.manualBoxes;
  updateUndoBtn();
  updateManualBoxControls();
  await reprocessCurrent(false);
  showToast("Undid the last change.");
}

// ── Live processing view ────────────────────────────────────────────

let procInterval = null;
let procStepTimers = [];

function showProcessing(title, metaText, isOcrLikely) {
  $("#emptyStage").classList.add("hidden");
  $("#resultWorkspace").classList.add("hidden");
  $("#processingStage").classList.remove("hidden");
  $("#processingTitle").textContent = title;
  $("#processingFileMeta").textContent = metaText;
  $("#processingTimer").textContent = "0.0s";

  const step2 = document.querySelector('#progressSteps li[data-step="2"] span:last-child');
  if (step2) {
    step2.textContent = isOcrLikely
      ? "Free local English OCR: text and positions"
      : "Extracting document text and table structure";
  }

  setProgressStep(1, 22);
  const started = performance.now();
  clearInterval(procInterval);
  procStepTimers.forEach(clearTimeout);
  procStepTimers = [];

  procInterval = setInterval(() => {
    const sec = ((performance.now() - started) / 1000).toFixed(1);
    $("#processingTimer").textContent = `${sec}s`;
  }, 100);

  procStepTimers.push(
    setTimeout(() => setProgressStep(2, isOcrLikely ? 58 : 65), 260),
    setTimeout(() => setProgressStep(3, 86), isOcrLikely ? 1400 : 750)
  );
}

function setProgressStep(activeStep, percent) {
  $$("#progressSteps li").forEach((li) => {
    const num = Number(li.dataset.step);
    li.classList.toggle("is-done", num < activeStep);
    li.classList.toggle("is-active", num === activeStep);
  });
  $("#progressBarFill").style.width = `${percent}%`;
}

function hideProcessing() {
  clearInterval(procInterval);
  procStepTimers.forEach(clearTimeout);
  procStepTimers = [];
  $("#progressBarFill").style.width = "100%";
  $("#processingStage").classList.add("hidden");
}

// ── Init ────────────────────────────────────────────────────────────────────

async function init() {
  bindEvents();

  try {
    const [statusRes, samplesRes] = await Promise.all([
      fetch("/api/status").then((r) => r.json()),
      fetch("/api/samples").then((r) => r.json()),
    ]);

    if (statusRes.version) {
      $("#versionTag").textContent = `v${statusRes.version}`;
    }
    state.categories = statusRes.categories || {};
    state.enabledCategories = new Set(Object.keys(state.categories));
    renderCategoryToggles();
    renderOcrStatus(statusRes.local_ocr);
    renderUpdaterStatus(statusRes.updater);

    state.samples = samplesRes.samples || [];
    renderSampleChips();
  } catch (err) {
    showToast("Could not reach the local server. Is PII Shield running?");
  }
}

function renderOcrStatus(ocr) {
  const badge = $("#ocrStatusBadge");
  if (!badge) return;
  if (ocr?.package_installed) {
    badge.textContent = "Free local OCR";
    badge.style.color = "var(--brand-soft-fg)";
    badge.style.background = "var(--brand-soft)";
    badge.style.borderColor = "var(--brand-line)";
  } else {
    badge.textContent = "Local OCR not installed";
  }
}

function renderUpdaterStatus(upd) {
  if (!upd) return;
  const btn = $("#updateCheckBtn");
  const btnLabel = $("#updateBtnLabel");
  const banner = $("#updateBanner");

  if (upd.downloading) {
    btnLabel.textContent = `Updating ${upd.progress || 0}%`;
    btn.disabled = true;
    banner.classList.remove("hidden");
    $("#updateBannerTitle").textContent = upd.status_text || "Installing update…";
    $("#installUpdateBtn").disabled = true;
    return;
  }

  btn.disabled = Boolean(upd.checking);
  if (upd.checking) {
    btnLabel.textContent = "Checking…";
    return;
  }

  if (upd.update_available && upd.latest_version) {
    btnLabel.textContent = `Update to v${upd.latest_version}`;
    btn.classList.remove("btn-subtle");
    btn.classList.add("btn-primary");
    banner.classList.remove("hidden");
    $("#updateBannerTitle").textContent = `Version v${upd.latest_version} is ready to install`;
    $("#updateBannerDesc").textContent = `Current v${upd.current_version} · verified GitHub release (${upd.repository})`;
    $("#releasePageLink").href = upd.release_url || upd.repo_url;
    $("#installUpdateBtn").disabled = !upd.can_auto_install;
    $("#installUpdateBtn").textContent = upd.can_auto_install ? "Update automatically" : "Download from GitHub";
  } else {
    btnLabel.textContent = "Check for updates";
    btn.classList.remove("btn-primary");
    btn.classList.add("btn-subtle");
    banner.classList.add("hidden");
  }
}

function renderCategoryToggles() {
  const grid = $("#categoryGrid");
  grid.innerHTML = "";
  const entries = Object.entries(state.categories);
  for (const [key, meta] of entries) {
    const checked = state.enabledCategories.has(key);
    const label = document.createElement("label");
    label.className = `cat-toggle ${checked ? "is-checked" : ""}`;
    label.innerHTML = `<input type="checkbox" value="${escapeHtml(key)}" ${checked ? "checked" : ""} /><span>${escapeHtml(meta.label)}</span>`;
    const cb = label.querySelector("input");
    cb.addEventListener("change", () => {
      if (cb.checked) state.enabledCategories.add(key);
      else state.enabledCategories.delete(key);
      label.classList.toggle("is-checked", cb.checked);
      $("#activeCatCount").textContent = `${state.enabledCategories.size}/${entries.length}`;
      reprocessCurrent(true);
    });
    grid.appendChild(label);
  }
  $("#activeCatCount").textContent = `${state.enabledCategories.size}/${entries.length}`;
}

function renderSampleChips() {
  const wrap = $("#sampleChips");
  wrap.innerHTML = "";
  for (const sample of state.samples) {
    const btn = document.createElement("button");
    btn.type = "button";
    btn.className = "sample-chip";
    btn.textContent = sample.title;
    btn.title = sample.subtitle;
    btn.addEventListener("click", () => loadSample(sample));
    wrap.appendChild(btn);
  }
}

async function loadSample(sample) {
  const ext = sample.filename.split(".").pop().toLowerCase();
  if (ext === "csv" || ext === "json") {
    const file = new File([sample.text], sample.filename, { type: "text/plain" });
    switchInputMode("file");
    await uploadAndAnalyzeFile(file);
  } else {
    switchInputMode("text");
    await clearSessionSilent();
    resetManualEdits();
    $("#sourceTextarea").value = sample.text;
    state.currentFilename = sample.filename;
    await analyzeText();
  }
  showToast(`Loaded the fictional '${sample.title}' example.`);
}

function resetManualEdits() {
  state.disabledSpanIds.clear();
  state.manualSpans = [];
  state.manualBoxes = [];
  state.history = [];
  state.drawBoxMode = true;
  hideBoxEditPopover();
  updateUndoBtn();
  updateDrawModeUI();
  updateManualBoxControls();
}

// ── Event wiring ─────────────────────────────────────────────────────────────

function bindEvents() {
  // Top tabs
  $$(".nav-tab").forEach((btn) => {
    btn.addEventListener("click", () => {
      const target = btn.dataset.tab;
      $$(".nav-tab").forEach((b) => {
        const active = b.dataset.tab === target;
        b.classList.toggle("is-active", active);
        b.setAttribute("aria-selected", String(active));
      });
      $$(".tab-panel").forEach((p) => p.classList.toggle("is-active", p.id === `tab-${target}`));
    });
  });

  // Input method
  $("#inputModeFile").addEventListener("click", () => switchInputMode("file"));
  $("#inputModeText").addEventListener("click", () => switchInputMode("text"));

  // Drop zone & file picker
  const dropZone = $("#dropZone");
  const fileInput = $("#fileInput");
  ["dragenter", "dragover"].forEach((ev) => {
    dropZone.addEventListener(ev, (e) => {
      e.preventDefault();
      dropZone.classList.add("is-dragover");
    });
  });
  ["dragleave", "drop"].forEach((ev) => {
    dropZone.addEventListener(ev, (e) => {
      e.preventDefault();
      dropZone.classList.remove("is-dragover");
    });
  });
  dropZone.addEventListener("drop", (e) => {
    const file = e.dataTransfer?.files?.[0];
    if (file) uploadAndAnalyzeFile(file);
  });
  fileInput.addEventListener("change", () => {
    const file = fileInput.files?.[0];
    if (file) uploadAndAnalyzeFile(file);
    fileInput.value = "";
  });

  $("#clearSessionBtn").addEventListener("click", async () => {
    await clearSession();
    resetStageToEmpty();
    showToast("Wiped the file and its results from memory.");
  });

  $("#analyzeTextBtn").addEventListener("click", () => {
    resetManualEdits();
    analyzeText();
  });

  $("#emptySampleBtn").addEventListener("click", () => {
    if (state.samples[0]) loadSample(state.samples[0]);
  });
  $("#emptyUploadBtn").addEventListener("click", () => {
    switchInputMode("file");
    $("#fileInput").click();
  });

  // Output mode & masking style
  $$("#modeControl .seg-btn").forEach((btn) => {
    btn.addEventListener("click", () => {
      state.mode = btn.dataset.mode;
      $$("#modeControl .seg-btn").forEach((b) => b.classList.toggle("is-active", b === btn));
      applyModeLayout();
    });
  });

  $$("#styleControl .style-chip").forEach((btn) => {
    btn.addEventListener("click", () => {
      state.style = btn.dataset.style;
      $$("#styleControl .style-chip").forEach((b) => b.classList.toggle("is-active", b === btn));
      reprocessCurrent(false);
    });
  });

  $("#applyRulesBtn").addEventListener("click", () => reprocessCurrent(true));

  // Mask all / unmask all / undo
  $("#enableAllBtn").addEventListener("click", () => {
    pushHistory();
    state.disabledSpanIds.clear();
    reprocessCurrent(false);
  });
  $("#disableAllBtn").addEventListener("click", () => {
    if (!state.lastResult) return;
    pushHistory();
    state.disabledSpanIds = new Set((state.lastResult.entities || []).map((e) => e.id));
    reprocessCurrent(false);
  });
  $("#undoBtn").addEventListener("click", undoLastAction);

  document.addEventListener("keydown", (e) => {
    if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "z" && !["INPUT", "TEXTAREA"].includes(document.activeElement?.tagName)) {
      e.preventDefault();
      undoLastAction();
    }
  });

  // Drag-select in the review pane -> manual mask popover
  $("#annotatedViewer").addEventListener("mouseup", handleTextSelection);
  $("#applyManualMaskBtn").addEventListener("click", confirmManualTextMask);
  $("#selectionReplacement").addEventListener("keydown", (e) => {
    if (e.key === "Enter") {
      e.preventDefault();
      confirmManualTextMask();
    }
  });
  $("#closePopoverBtn").addEventListener("click", hideSelectionPopover);

  // Manual box settings popover
  $("#saveBoxEditBtn").addEventListener("click", commitBoxEditPopover);
  $("#cancelBoxEditBtn").addEventListener("click", cancelBoxEditPopover);
  $("#boxCategoryInput").addEventListener("change", () => {
    if (!state.pendingBoxEdit) return;
    const cat = $("#boxCategoryInput").value || "custom";
    const meta = BOX_CATEGORY_META[cat] || BOX_CATEGORY_META.custom;
    // If the user hasn't typed a replacement yet, follow the chosen type
    if (!state.pendingBoxEdit.repEdited) {
      const nextIdx = state.manualBoxes.filter((b) => b.category === cat).length + (state.pendingBoxEdit.isNew ? 1 : 0);
      $("#boxReplacementInput").value = `[${meta.tag}_${Math.max(1, nextIdx)}]`;
    }
  });
  $("#boxReplacementInput").addEventListener("input", () => {
    if (state.pendingBoxEdit) state.pendingBoxEdit.repEdited = true;
  });
  ["#boxOriginalInput", "#boxReplacementInput"].forEach((sel) => {
    $(sel).addEventListener("keydown", (e) => {
      if (e.key === "Enter") {
        e.preventDefault();
        commitBoxEditPopover();
      } else if (e.key === "Escape") {
        e.preventDefault();
        cancelBoxEditPopover();
      }
    });
  });

  document.addEventListener("mousedown", (e) => {
    const pop = $("#selectionPopover");
    if (!pop.classList.contains("hidden") && !pop.contains(e.target) && !$("#annotatedViewer").contains(e.target)) {
      hideSelectionPopover();
    }
  });

  // Draw-box toggle for images / PDFs
  $("#drawBoxToggleBtn").addEventListener("click", () => {
    state.drawBoxMode = !state.drawBoxMode;
    updateDrawModeUI();
  });
  $("#clearManualBoxesBtn").addEventListener("click", () => {
    if (!state.manualBoxes.length) return;
    pushHistory();
    state.manualBoxes = [];
    updateManualBoxControls();
    rerenderManualBoxOverlays();
    syncManualBoxesToSummaryAndTable();
    showToast("Removed all boxes you drew.");
  });

  $$("#pdfCompareToggle .seg-btn").forEach((btn) => {
    btn.addEventListener("click", () => {
      state.pdfCompareView = btn.dataset.view;
      $$("#pdfCompareToggle .seg-btn").forEach((b) => b.classList.toggle("is-active", b === btn));
      if (state.lastResult?.file_meta?.pdf_previews) {
        renderPdfPreviews(state.lastResult.file_meta.pdf_previews);
      }
    });
  });

  // GitHub updates
  $("#updateCheckBtn").addEventListener("click", checkForUpdates);
  $("#installUpdateBtn").addEventListener("click", installUpdate);

  // Copy & export
  $("#copyResultBtn").addEventListener("click", copyCurrentResult);
  $("#downloadMappingBtn").addEventListener("click", downloadMappingJson);
  $("#exportCsvMappingBtn").addEventListener("click", downloadMappingCsv);
  $("#downloadFileBtn").addEventListener("click", downloadMaskedFile);

  // Restore tab
  $("#sendToRestoreBtn").addEventListener("click", () => {
    if (!state.lastResult) return;
    $("#restoreMaskedInput").value = state.lastResult.masked_text || "";
    $("#restoreMappingInput").value = JSON.stringify(state.lastResult.mapping || [], null, 2);
    document.querySelector('.nav-tab[data-tab="restore"]').click();
    showToast("Sent the masked text and mapping to the Restore tab.");
  });
  $("#mappingFileUpload").addEventListener("change", async (e) => {
    const file = e.target.files?.[0];
    if (!file) return;
    $("#restoreMappingInput").value = await file.text();
    showToast("Loaded the mapping JSON.");
  });
  $("#runRestoreBtn").addEventListener("click", runRestore);
  $("#copyRestoredBtn").addEventListener("click", async () => {
    await navigator.clipboard.writeText($("#restoredOutput").textContent || "");
    showToast("Copied the restored text.");
  });
}

function switchInputMode(mode) {
  state.inputMode = mode;
  $("#inputModeFile").classList.toggle("is-active", mode === "file");
  $("#inputModeText").classList.toggle("is-active", mode === "text");
  $("#fileInputPane").classList.toggle("hidden", mode !== "file");
  $("#textInputPane").classList.toggle("hidden", mode !== "text");
}

function updateDrawModeUI() {
  const btn = $("#drawBoxToggleBtn");
  btn.classList.toggle("is-active", state.drawBoxMode);
  btn.setAttribute("aria-pressed", String(state.drawBoxMode));
  $("#drawBoxBtnLabel").textContent = state.drawBoxMode ? "Draw boxes: on" : "Draw boxes: off";
  $("#drawBoxHint").classList.toggle("hidden", !state.drawBoxMode);
  $$(".canvas-wrap").forEach((w) => w.classList.toggle("is-drawing-enabled", state.drawBoxMode));
}

function updateManualBoxControls() {
  const btn = $("#clearManualBoxesBtn");
  const count = state.manualBoxes.length;
  btn.classList.toggle("hidden", count === 0);
  if (count > 0) btn.textContent = `Clear manual boxes (${count})`;
}

function updateManualMetric() {
  const totalManual = state.manualSpans.length + state.manualBoxes.length;
  $("#metricManual").textContent = String(totalManual);
}

const BOX_CATEGORY_META = {
  custom: { label: "Area", tag: "AREA", color: "custom" },
  signature: { label: "Signature / stamp", tag: "SIGNATURE", color: "secret" },
  private_person: { label: "Name", tag: "PERSON", color: "person" },
  private_address: { label: "Address", tag: "ADDRESS", color: "address" },
  private_phone: { label: "Phone", tag: "PHONE", color: "phone" },
  ssn: { label: "SSN / National ID", tag: "SSN", color: "rrn" },
  account_number: { label: "Bank account", tag: "ACCOUNT", color: "finance" },
};

function extractTextInsideBox(box) {
  const regions = state.lastResult?.file_meta?.ocr_regions || [];
  const hits = [];
  for (const r of regions) {
    if (r.page !== box.page) continue;
    const ox0 = Math.max(box.x0, r.x0);
    const oy0 = Math.max(box.y0, r.y0);
    const ox1 = Math.min(box.x1, r.x1);
    const oy1 = Math.min(box.y1, r.y1);
    if (ox1 <= ox0 || oy1 <= oy0) continue;
    const rHeight = Math.max(0.001, r.y1 - r.y0);
    const yCoverage = (oy1 - oy0) / rHeight;
    if (yCoverage < 0.28) continue;

    // Keep only the part of the line that falls inside the box horizontally
    const rWidth = Math.max(0.001, r.x1 - r.x0);
    const startRatio = Math.max(0, Math.min(1, (ox0 - r.x0) / rWidth));
    const endRatio = Math.max(0, Math.min(1, (ox1 - r.x0) / rWidth));
    const text = String(r.text || "");
    if (endRatio - startRatio > 0.82 || text.length <= 2) {
      hits.push({ y: r.y0, x: r.x0, text });
    } else {
      const sIdx = Math.floor(startRatio * text.length);
      const eIdx = Math.ceil(endRatio * text.length);
      const slice = text.slice(sIdx, Math.max(sIdx + 1, eIdx)).trim();
      if (slice) hits.push({ y: r.y0, x: r.x0, text: slice });
    }
  }
  if (!hits.length) {
    const px = Math.round(box.x0 * 100);
    const py = Math.round(box.y0 * 100);
    return `Page ${box.page} area (${px}%, ${py}%)`;
  }
  hits.sort((a, b) => (Math.abs(a.y - b.y) < 0.025 ? a.x - b.x : a.y - b.y));
  return hits.map((h) => h.text).join(" ");
}

function formatManualBoxReplacement(box, indexInCat) {
  if (box.replacement && String(box.replacement).trim()) {
    return String(box.replacement).trim();
  }
  const meta = BOX_CATEGORY_META[box.category] || BOX_CATEGORY_META.custom;
  if (state.style === "block") return "███";
  if (state.style === "asterisk") return "***";
  return `[${meta.tag}_${indexInCat}]`;
}

function getCombinedMapping() {
  const base = [...(state.lastResult?.mapping || [])];
  const catCounts = {};
  for (const box of state.manualBoxes) {
    const meta = BOX_CATEGORY_META[box.category] || BOX_CATEGORY_META.custom;
    catCounts[box.category] = (catCounts[box.category] || 0) + 1;
    base.push({
      token: formatManualBoxReplacement(box, catCounts[box.category]),
      original: box.originalText || `Page ${box.page} area`,
      category: box.category || "custom",
      label: meta.label,
      status: "Manual",
      source: "manual_box",
    });
  }
  return base;
}

function syncManualBoxesToSummaryAndTable() {
  const summary = state.lastResult?.summary || { total_detected: 0, active_masked: 0, excluded: 0 };
  const boxCount = state.manualBoxes.length;
  $("#metricTotal").textContent = String((summary.total_detected || 0) + boxCount);
  $("#metricActive").textContent = String((summary.active_masked || 0) + boxCount);
  $("#metricExcluded").textContent = String(summary.excluded || 0);
  updateManualMetric();
  renderEntityTable(state.lastResult?.entities || []);
  const combinedMapping = getCombinedMapping();
  $("#downloadMappingBtn").disabled = combinedMapping.length === 0;
}

// ── Drag over text to mask ─────────────────────────────────────────────────

function getOffsetInViewer(viewer, targetNode, targetOffset) {
  let offset = 0;
  const walker = document.createTreeWalker(viewer, NodeFilter.SHOW_TEXT);
  let node;
  while ((node = walker.nextNode())) {
    // Badge text (.pii-tag, .pii-x) is not part of the original offsets
    if (node.parentElement?.closest(".pii-tag, .pii-x")) continue;
    if (node === targetNode) {
      return offset + targetOffset;
    }
    offset += node.nodeValue.length;
  }
  return -1;
}

function handleTextSelection() {
  const viewer = $("#annotatedViewer");
  const sel = window.getSelection();
  if (!sel || sel.isCollapsed || !sel.rangeCount) {
    hideSelectionPopover();
    return;
  }
  const range = sel.getRangeAt(0);
  if (!viewer.contains(range.startContainer) || !viewer.contains(range.endContainer)) {
    hideSelectionPopover();
    return;
  }
  const rawStart = getOffsetInViewer(viewer, range.startContainer, range.startOffset);
  const rawEnd = getOffsetInViewer(viewer, range.endContainer, range.endOffset);
  if (rawStart < 0 || rawEnd <= rawStart) {
    hideSelectionPopover();
    return;
  }
  const fullText = state.lastResult?.original_text || "";
  const chosen = fullText.slice(rawStart, rawEnd);
  if (!chosen.trim()) {
    hideSelectionPopover();
    return;
  }

  // Trim surrounding whitespace
  const lead = chosen.length - chosen.trimStart().length;
  const trail = chosen.length - chosen.trimEnd().length;
  const start = rawStart + lead;
  const end = rawEnd - trail;
  const clean = fullText.slice(start, end);
  if (!clean) {
    hideSelectionPopover();
    return;
  }

  state.pendingSelection = { start, end, text: clean };
  const rect = range.getBoundingClientRect();
  const pop = $("#selectionPopover");
  $("#selectionPreview").textContent = `"${clean}"`;
  $("#selectionReplacement").value = "";
  pop.classList.remove("hidden");

  const popRect = pop.getBoundingClientRect();
  const top = Math.max(66, rect.top - popRect.height - 10);
  const left = Math.max(12, Math.min(window.innerWidth - popRect.width - 12, rect.left + rect.width / 2 - popRect.width / 2));
  pop.style.top = `${top}px`;
  pop.style.left = `${left}px`;
}

function hideSelectionPopover() {
  $("#selectionPopover").classList.add("hidden");
  state.pendingSelection = null;
}

async function confirmManualTextMask() {
  if (!state.pendingSelection) return;
  const { start, end, text } = state.pendingSelection;
  const category = $("#selectionCategory").value || "custom";
  const replacement = ($("#selectionReplacement").value || "").trim();
  pushHistory();
  state.manualSpans = state.manualSpans.filter((m) => m.end <= start || m.start >= end);
  state.manualSpans.push({ start, end, text, category, replacement: replacement || undefined });
  window.getSelection()?.removeAllRanges();
  hideSelectionPopover();
  await reprocessCurrent(false);
  showToast(`Masked '${text}'.`);
}

async function updateManualSpanField(start, end, patch) {
  const target = state.manualSpans.find((m) => m.start === start && m.end === end);
  if (!target) return;
  pushHistory();
  if (patch.category !== undefined) target.category = patch.category;
  if (patch.replacement !== undefined) target.replacement = patch.replacement.trim() || undefined;
  await reprocessCurrent(false);
  showToast("Updated the manual mask.");
}

// ── Manual box popover ─────────────────────────────────────────────────────

function openBoxEditPopover(box, isNew, clientX, clientY) {
  state.pendingBoxEdit = { box, isNew, repEdited: Boolean(!isNew && box.replacement) };
  const cat = box.category || $("#drawBoxCategory")?.value || "custom";
  const meta = BOX_CATEGORY_META[cat] || BOX_CATEGORY_META.custom;
  const defaultIdx = state.manualBoxes.filter((b) => b.category === cat).length + (isNew ? 1 : 0);

  $("#boxOriginalInput").value = box.originalText || "";
  $("#boxCategoryInput").value = cat;
  $("#boxReplacementInput").value = box.replacement || `[${meta.tag}_${Math.max(1, defaultIdx)}]`;

  // Keep the box just drawn visible while the popover is open
  rerenderManualBoxOverlays();

  const pop = $("#boxEditPopover");
  pop.classList.remove("hidden");
  const popRect = pop.getBoundingClientRect();
  const left = Math.max(14, Math.min(window.innerWidth - popRect.width - 14, clientX + 12));
  const top = Math.max(66, Math.min(window.innerHeight - popRect.height - 14, clientY - popRect.height / 2));
  pop.style.left = `${left}px`;
  pop.style.top = `${top}px`;
  $("#boxReplacementInput").focus();
  $("#boxReplacementInput").select();
}

function hideBoxEditPopover() {
  $("#boxEditPopover").classList.add("hidden");
  state.pendingBoxEdit = null;
  rerenderManualBoxOverlays();
}

function commitBoxEditPopover() {
  if (!state.pendingBoxEdit) return;
  const { box, isNew } = state.pendingBoxEdit;
  const origText = ($("#boxOriginalInput").value || "").trim() || `Page ${box.page} area`;
  const category = $("#boxCategoryInput").value || "custom";
  const replacement = ($("#boxReplacementInput").value || "").trim();

  pushHistory();
  if (isNew) {
    box.originalText = origText;
    box.category = category;
    box.replacement = replacement;
    state.manualBoxes.push(box);
  } else {
    const existing = state.manualBoxes.find((b) => b.id === box.id);
    if (existing) {
      existing.originalText = origText;
      existing.category = category;
      existing.replacement = replacement;
    }
  }
  hideBoxEditPopover();
  rerenderManualBoxOverlays();
  updateManualBoxControls();
  syncManualBoxesToSummaryAndTable();
  showToast(`Masked '${origText}'.`);
}

function cancelBoxEditPopover() {
  hideBoxEditPopover();
}

function updateManualBoxField(boxId, patch) {
  const existing = state.manualBoxes.find((b) => b.id === boxId);
  if (!existing) return;
  pushHistory();
  if (patch.category !== undefined) existing.category = patch.category;
  if (patch.replacement !== undefined) existing.replacement = patch.replacement.trim();
  if (patch.originalText !== undefined) existing.originalText = patch.originalText.trim() || `Page ${existing.page} area`;
  rerenderManualBoxOverlays();
  syncManualBoxesToSummaryAndTable();
  showToast("Updated the box.");
}

async function removeManualSpan(start, end) {
  pushHistory();
  state.manualSpans = state.manualSpans.filter((m) => !(m.start === start && m.end === end));
  await reprocessCurrent(false);
  showToast("Removed the manual mask.");
}

// ── GitHub live updates ──────────────────────────────────────────

async function checkForUpdates() {
  $("#updateBtnLabel").textContent = "Checking…";
  $("#updateCheckBtn").disabled = true;
  try {
    const res = await fetch("/api/update/check", { method: "POST" });
    const data = await res.json();
    renderUpdaterStatus(data);
    if (data.update_available) {
      showToast(`Found version v${data.latest_version}!`);
    } else if (data.error) {
      showToast(data.error);
    } else {
      showToast(`You are on the latest version (v${data.current_version}).`);
    }
  } catch {
    showToast("Something went wrong while checking for updates.");
    $("#updateCheckBtn").disabled = false;
    $("#updateBtnLabel").textContent = "Check for updates";
  }
}

async function installUpdate() {
  try {
    const res = await fetch("/api/update/install", { method: "POST" });
    const data = await res.json();
    if (!res.ok) throw new Error(data.detail || "Could not start the update");
    renderUpdaterStatus(data);
    showToast("Downloading the update installer…");
    clearInterval(state.updatePollTimer);
    state.updatePollTimer = setInterval(async () => {
      try {
        const s = await fetch("/api/update/status").then((r) => r.json());
        renderUpdaterStatus(s);
        if (!s.downloading) clearInterval(state.updatePollTimer);
      } catch {
        // Connection drops while the app restarts
        clearInterval(state.updatePollTimer);
      }
    }, 800);
  } catch (err) {
    showToast(err.message);
  }
}

// ── Analysis API calls ─────────────────────────────────────────────────────────────

async function analyzeText() {
  const text = $("#sourceTextarea").value;
  if (!text.trim()) {
    showToast("Paste some text to analyze first.");
    return;
  }
  const t0 = performance.now();
  try {
    const res = await fetch("/api/analyze/text", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        text,
        engine: state.engine,
        mode: state.mode,
        style: state.style,
        enabled_categories: Array.from(state.enabledCategories),
        custom_terms: parseListInput($("#customTermsInput").value),
        allow_terms: parseListInput($("#allowTermsInput").value),
        disabled_span_ids: Array.from(state.disabledSpanIds),
        manual_spans: state.manualSpans,
      }),
    });
    const data = await res.json();
    if (!res.ok) throw new Error(data.detail || "Analysis failed");
    state.lastResult = data;
    renderResult(data, Math.round(performance.now() - t0));
  } catch (err) {
    showToast(`Analysis error: ${err.message}`);
  }
}

async function uploadAndAnalyzeFile(file) {
  await clearSessionSilent();
  resetManualEdits();
  state.currentFilename = file.name;

  const ext = (file.name.split(".").pop() || "FILE").toUpperCase();
  const isOcrLikely = ["PNG", "JPG", "JPEG", "WEBP", "PDF"].includes(ext);
  $("#uploadedFileExt").textContent = ext;
  $("#uploadedFileName").textContent = file.name;
  $("#uploadedFileSize").textContent = formatBytes(file.size);
  $("#uploadedFileChip").classList.remove("hidden");

  showProcessing(
    isOcrLikely ? "Reading the document and finding PII…" : "Analyzing the document…",
    `${file.name} (${formatBytes(file.size)}) · processed safely in this PC's memory`,
    isOcrLikely
  );

  const form = new FormData();
  form.append("file", file);
  form.append("engine", state.engine);
  form.append("mode", state.mode);
  form.append("style", state.style);
  form.append("enabled_categories", Array.from(state.enabledCategories).join(","));
  form.append("custom_terms", $("#customTermsInput").value);
  form.append("allow_terms", $("#allowTermsInput").value);

  const t0 = performance.now();
  try {
    const res = await fetch("/api/analyze/file", { method: "POST", body: form });
    const data = await res.json();
    if (!res.ok) throw new Error(data.detail || "File analysis failed");
    state.sessionId = data.session_id || null;
    state.lastResult = data;
    hideProcessing();
    renderResult(data, Math.round(performance.now() - t0));
    showToast(`Analyzed '${file.name}' (${data.summary?.total_detected ?? 0} found)`);
  } catch (err) {
    hideProcessing();
    resetStageToEmpty();
    showToast(`Error: ${err.message}`);
  }
}

async function reprocessCurrent(resetDisabled) {
  if (resetDisabled) state.disabledSpanIds.clear();
  if (state.sessionId) {
    const t0 = performance.now();
    try {
      const res = await fetch(`/api/session/${state.sessionId}/reanalyze`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          engine: state.engine,
          mode: state.mode,
          style: state.style,
          enabled_categories: Array.from(state.enabledCategories),
          custom_terms: parseListInput($("#customTermsInput").value),
          allow_terms: parseListInput($("#allowTermsInput").value),
          disabled_span_ids: Array.from(state.disabledSpanIds),
          manual_spans: state.manualSpans,
          manual_boxes: state.manualBoxes,
        }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.detail || "Re-analysis failed");
      state.lastResult = data;
      renderResult(data, Math.round(performance.now() - t0));
    } catch (err) {
      showToast(err.message);
    }
  } else if ($("#sourceTextarea").value.trim()) {
    await analyzeText();
  }
}

async function clearSession() {
  if (state.sessionId) {
    await fetch(`/api/session/${state.sessionId}`, { method: "DELETE" }).catch(() => {});
  }
  state.sessionId = null;
  state.currentFilename = null;
  state.lastResult = null;
  resetManualEdits();
  $("#uploadedFileChip").classList.add("hidden");
}

async function clearSessionSilent() {
  if (state.sessionId) {
    await fetch(`/api/session/${state.sessionId}`, { method: "DELETE" }).catch(() => {});
    state.sessionId = null;
  }
}

function resetStageToEmpty() {
  hideProcessing();
  $("#emptyStage").classList.remove("hidden");
  $("#resultWorkspace").classList.add("hidden");
  $("#noticeBanner").classList.add("hidden");
  $("#metricTotal").textContent = "0";
  $("#metricActive").textContent = "0";
  $("#metricManual").textContent = "0";
  $("#metricExcluded").textContent = "0";
  $("#engineBadge").classList.add("hidden");
  $("#copyResultBtn").disabled = true;
  $("#downloadMappingBtn").disabled = true;
  $("#downloadFileBtn").disabled = true;
}

// ── Render results ───────────────────────────────────────────────────────────────

function renderResult(data, elapsedMs) {
  $("#emptyStage").classList.add("hidden");
  $("#processingStage").classList.add("hidden");
  $("#resultWorkspace").classList.remove("hidden");

  const summary = data.summary || { total_detected: 0, active_masked: 0, excluded: 0, by_category: {} };
  const boxCount = state.manualBoxes.length;
  $("#metricTotal").textContent = String(summary.total_detected + boxCount);
  $("#metricActive").textContent = String(summary.active_masked + boxCount);
  $("#metricExcluded").textContent = String(summary.excluded);
  updateManualMetric();

  const engineLabels = {
    fast: "Local rules engine",
    rapidocr_en: "Free local OCR",
    none: "OCR unavailable",
  };
  const badge = $("#engineBadge");
  badge.textContent = `${engineLabels[data.engine_used] || data.engine_used} · ${elapsedMs}ms`;
  badge.classList.remove("hidden");

  const notice = $("#noticeBanner");
  if (data.engine_notice) {
    notice.textContent = data.engine_notice;
    notice.classList.remove("hidden");
  } else {
    notice.classList.add("hidden");
  }

  const hasContent = Boolean((data.original_text || "").length || (data.file_meta?.pdf_previews || []).length);
  $("#copyResultBtn").disabled = !(data.original_text || "").length;
  $("#downloadMappingBtn").disabled = !(data.mapping && data.mapping.length);
  $("#downloadFileBtn").disabled = !hasContent;
  const ext = data.file_meta?.ext;
  $("#downloadFileBtn").textContent =
    state.sessionId && ext ? `Save masked ${ext.toUpperCase().slice(1)}` : "Save masked TXT";

  // PDF / image preview & manual boxes
  const pdfPreviews = data.file_meta?.pdf_previews || [];
  const pdfCard = $("#pdfPreviewCard");
  if (pdfPreviews.length > 0) {
    const isImage = Boolean(data.file_meta?.is_image);
    const isScannedPdf = Boolean(data.file_meta?.is_scanned_pdf);
    $("#visualPreviewTitle").textContent = isImage
      ? "Image redaction preview (free local OCR)"
      : isScannedPdf
      ? "Scanned PDF redaction preview (free local OCR)"
      : "PDF permanent redaction preview";
    $("#visualPreviewSub").textContent =
      "Click any detection below to unmask it. With 'Draw boxes' on, drag anywhere on the page to black it out.";
    pdfCard.classList.remove("hidden");
    renderPdfPreviews(pdfPreviews);
    updateDrawModeUI();
    updateManualBoxControls();
  } else {
    pdfCard.classList.add("hidden");
  }

  renderLegend(summary.by_category || {});
  renderAnnotatedText(data.original_text || "", data.entities || []);
  $("#maskedOutput").textContent = data.masked_text || "";
  renderEntityTable(data.entities || []);
  applyModeLayout();
}

function applyModeLayout() {
  const split = $("#splitPanels");
  const inspect = $("#inspectPane");
  const masked = $("#maskedPane");
  const table = $("#tablePane");

  if (state.mode === "redact") {
    inspect.classList.remove("hidden");
    masked.classList.remove("hidden");
    split.classList.remove("is-single");
    // Keep the list visible so manual masks can always be reviewed
    table.classList.remove("hidden");
  } else if (state.mode === "show") {
    inspect.classList.remove("hidden");
    masked.classList.add("hidden");
    split.classList.add("is-single");
    table.classList.remove("hidden");
  } else {
    inspect.classList.remove("hidden");
    masked.classList.remove("hidden");
    split.classList.remove("is-single");
    table.classList.remove("hidden");
  }
}

function renderLegend(byCategory) {
  const strip = $("#categoryLegend");
  const entries = Object.entries(byCategory);
  if (!entries.length) {
    strip.innerHTML = `<span class="hint-text">No PII found. Drag over any text to mask it yourself.</span>`;
    return;
  }
  strip.innerHTML = entries
    .map(([cat, count]) => {
      const meta = state.categories[cat] || { label: cat, color: "custom" };
      return `<span class="legend-item cat-${escapeHtml(meta.color)}">${escapeHtml(meta.label)} <strong class="mono">${count}</strong></span>`;
    })
    .join("");
}

function renderAnnotatedText(text, entities) {
  const viewer = $("#annotatedViewer");
  if (!text) {
    viewer.textContent = "";
    return;
  }
  const sorted = [...entities].sort((a, b) => a.start - b.start);
  let html = "";
  let cursor = 0;
  for (const ent of sorted) {
    if (ent.start < cursor) continue;
    html += escapeHtml(text.slice(cursor, ent.start));
    const isManual = ent.source === "manual";
    const cls = `pii-mark cat-${escapeHtml(ent.color || "custom")} ${ent.active ? "" : "is-disabled"} ${isManual ? "is-manual" : ""}`;
    const title = isManual
      ? `Manual mask · click to remove (${ent.label})`
      : ent.active
      ? `Click to unmask (${ent.label} → ${ent.replacement})`
      : `Unmasked · click to mask again (${ent.label})`;
    const badgeText = isManual ? `${ent.label} · manual` : ent.label;
    const xGlyph = ent.active ? "✕" : "+";
    html += `<span class="${cls}" data-span-id="${ent.id}" data-manual="${isManual ? "1" : "0"}" data-start="${ent.start}" data-end="${ent.end}" title="${escapeHtml(title)}">${escapeHtml(ent.text)}<span class="pii-tag">${escapeHtml(badgeText)}</span><span class="pii-x">${xGlyph}</span></span>`;
    cursor = ent.end;
  }
  html += escapeHtml(text.slice(cursor));
  viewer.innerHTML = html;

  viewer.querySelectorAll(".pii-mark").forEach((el) => {
    el.addEventListener("click", (e) => {
      e.stopPropagation();
      if (el.dataset.manual === "1") {
        removeManualSpan(Number(el.dataset.start), Number(el.dataset.end));
      } else {
        toggleSpan(Number(el.dataset.spanId));
      }
    });
  });
}

function renderEntityTable(entities) {
  const tbody = $("#entityTableBody");
  const hasAny = entities.length > 0 || state.manualBoxes.length > 0;
  if (!hasAny) {
    tbody.innerHTML = `<tr><td colspan="6" style="text-align:center;color:var(--ink-3);padding:22px;">No PII found. Drag over text in the review pane or draw a box on the image to mask it yourself.</td></tr>`;
    return;
  }
  const srcMap = {
    rule: "Rules engine",
    column_hint: "Table column",
    custom: "Word rule",
    manual: "Manual drag",
  };
  const manualCatOptions = [
    ["custom", "Custom"],
    ["private_person", "Name"],
    ["private_address", "Address"],
    ["private_phone", "Phone"],
    ["ssn", "SSN / National ID"],
    ["account_number", "Bank account"],
    ["private_email", "Email"],
  ];

  const boxCatOptions = [
    ["custom", "Area"],
    ["signature", "Signature / stamp"],
    ["private_person", "Name"],
    ["private_address", "Address"],
    ["private_phone", "Phone"],
    ["ssn", "SSN / National ID"],
    ["account_number", "Bank account"],
  ];

  const entityRows = entities.map((ent) => {
    const isManual = ent.source === "manual";
    const statusPill = ent.active
      ? `<span class="pill ${isManual ? "pill-navy" : "pill-violet"}">${isManual ? "Manual" : "Masked"}</span>`
      : `<span class="pill pill-muted">Unmasked</span>`;
    const actionBtn = isManual
      ? `<button type="button" class="btn btn-subtle btn-xs tbl-del-manual" data-start="${ent.start}" data-end="${ent.end}">Delete</button>`
      : `<button type="button" class="btn ${ent.active ? "btn-subtle" : "btn-outline"} btn-xs tbl-toggle" data-span-id="${ent.id}">${ent.active ? "Unmask" : "Mask"}</button>`;

    const catCell = isManual
      ? `<select class="inline-select tbl-manual-cat" data-start="${ent.start}" data-end="${ent.end}">${manualCatOptions
          .map(([v, l]) => `<option value="${v}" ${ent.category === v ? "selected" : ""}>${l}</option>`)
          .join("")}</select>`
      : `<span class="cat-badge cat-${escapeHtml(ent.color || "custom")}">${escapeHtml(ent.label)}</span>`;

    const repCell = isManual
      ? `<input type="text" class="inline-input mono tbl-manual-rep" data-start="${ent.start}" data-end="${ent.end}" value="${escapeHtml(ent.replacement)}" title="Type a replacement and press Enter" />`
      : `<span class="mono" style="color:var(--brand);font-weight:600;">${escapeHtml(ent.replacement)}</span>`;

    return `
      <tr class="${ent.active ? "" : "is-excluded"}">
        <td>${statusPill}</td>
        <td>${catCell}</td>
        <td class="mono">${escapeHtml(ent.text)}</td>
        <td>${repCell}</td>
        <td><span class="hint-text">${escapeHtml(srcMap[ent.source] || ent.source)}</span></td>
        <td>${actionBtn}</td>
      </tr>`;
  });

  const boxCatCounts = {};
  const boxRows = state.manualBoxes.map((box) => {
    boxCatCounts[box.category] = (boxCatCounts[box.category] || 0) + 1;
    const orig = box.originalText || `Page ${box.page} area`;
    const rep = formatManualBoxReplacement(box, boxCatCounts[box.category]);
    const catSelect = `<select class="inline-select tbl-box-cat" data-box-id="${escapeHtml(box.id)}">${boxCatOptions
      .map(([v, l]) => `<option value="${v}" ${(box.category || "custom") === v ? "selected" : ""}>${l}</option>`)
      .join("")}</select>`;
    const repInput = `<input type="text" class="inline-input mono tbl-box-rep" data-box-id="${escapeHtml(box.id)}" value="${escapeHtml(rep)}" title="Type a replacement and press Enter" />`;

    return `
      <tr data-box-id="${escapeHtml(box.id)}">
        <td><span class="pill pill-navy">Manual</span></td>
        <td>${catSelect}</td>
        <td class="mono">${escapeHtml(orig)}</td>
        <td>${repInput}</td>
        <td><span class="hint-text">Manual box</span></td>
        <td><button type="button" class="btn btn-subtle btn-xs tbl-del-box" data-box-id="${escapeHtml(box.id)}">Delete</button></td>
      </tr>`;
  });

  tbody.innerHTML = entityRows.concat(boxRows).join("");

  tbody.querySelectorAll(".tbl-toggle").forEach((btn) => {
    btn.addEventListener("click", () => toggleSpan(Number(btn.dataset.spanId)));
  });
  tbody.querySelectorAll(".tbl-del-manual").forEach((btn) => {
    btn.addEventListener("click", () => removeManualSpan(Number(btn.dataset.start), Number(btn.dataset.end)));
  });
  tbody.querySelectorAll(".tbl-manual-cat").forEach((sel) => {
    sel.addEventListener("change", () =>
      updateManualSpanField(Number(sel.dataset.start), Number(sel.dataset.end), { category: sel.value })
    );
  });
  tbody.querySelectorAll(".tbl-manual-rep").forEach((inp) => {
    const commit = () =>
      updateManualSpanField(Number(inp.dataset.start), Number(inp.dataset.end), { replacement: inp.value });
    inp.addEventListener("change", commit);
    inp.addEventListener("keydown", (e) => {
      if (e.key === "Enter") { e.preventDefault(); inp.blur(); }
    });
  });
  tbody.querySelectorAll(".tbl-del-box").forEach((btn) => {
    btn.addEventListener("click", () => removeManualBoxById(btn.dataset.boxId));
  });
  tbody.querySelectorAll(".tbl-box-cat").forEach((sel) => {
    sel.addEventListener("change", () => updateManualBoxField(sel.dataset.boxId, { category: sel.value }));
  });
  tbody.querySelectorAll(".tbl-box-rep").forEach((inp) => {
    const commit = () => updateManualBoxField(inp.dataset.boxId, { replacement: inp.value });
    inp.addEventListener("change", commit);
    inp.addEventListener("keydown", (e) => {
      if (e.key === "Enter") { e.preventDefault(); inp.blur(); }
    });
  });
}

function removeManualBoxById(boxId) {
  pushHistory();
  state.manualBoxes = state.manualBoxes.filter((b) => b.id !== boxId);
  rerenderManualBoxOverlays();
  updateManualBoxControls();
  syncManualBoxesToSummaryAndTable();
  showToast("Removed the box.");
}

function toggleSpan(spanId) {
  pushHistory();
  if (state.disabledSpanIds.has(spanId)) state.disabledSpanIds.delete(spanId);
  else state.disabledSpanIds.add(spanId);
  reprocessCurrent(false);
}

// ── Image/PDF preview + manual boxes ────────────────────────────────────

function renderPdfPreviews(previews) {
  const grid = $("#pdfPreviewGrid");
  const redactedOnly = state.pdfCompareView === "redacted";
  grid.innerHTML = previews
    .map((p) => {
      const redactedFrame = `
        <div class="pdf-frame">
          <div class="pdf-frame-label">
            <span>Page ${p.page} · permanently redacted</span>
            <span class="hint-text">Drag to mask by hand</span>
          </div>
          <div class="canvas-wrap ${state.drawBoxMode ? "is-drawing-enabled" : ""}" data-page="${p.page}">
            <img src="${p.redacted_png}" alt="Redacted page ${p.page}" draggable="false" />
          </div>
        </div>`;

      if (redactedOnly) {
        return `<div class="pdf-page-pair is-redacted-only">${redactedFrame}</div>`;
      }
      return `
        <div class="pdf-page-pair">
          <div class="pdf-frame">
            <div class="pdf-frame-label"><span>Page ${p.page} · original</span></div>
            <img src="${p.original_png}" alt="Original page ${p.page}" style="display:block;width:100%;height:auto;" />
          </div>
          ${redactedFrame}
        </div>`;
    })
    .join("");

  grid.querySelectorAll(".canvas-wrap").forEach(attachBoxDrawer);
  rerenderManualBoxOverlays();
}

function attachBoxDrawer(wrap) {
  const pageNum = Number(wrap.dataset.page || 1);
  let draftEl = null;
  let startX = 0;
  let startY = 0;

  wrap.addEventListener("mousedown", (e) => {
    if (!state.drawBoxMode) return;
    if (e.target.closest(".manual-box-del")) return;
    e.preventDefault();
    const rect = wrap.getBoundingClientRect();
    startX = (e.clientX - rect.left) / rect.width;
    startY = (e.clientY - rect.top) / rect.height;

    draftEl = document.createElement("div");
    draftEl.className = "manual-box is-draft is-live-drag";
    wrap.appendChild(draftEl);

    const onMove = (ev) => {
      const curX = Math.max(0, Math.min(1, (ev.clientX - rect.left) / rect.width));
      const curY = Math.max(0, Math.min(1, (ev.clientY - rect.top) / rect.height));
      const x0 = Math.min(startX, curX);
      const y0 = Math.min(startY, curY);
      const w = Math.abs(curX - startX);
      const h = Math.abs(curY - startY);
      draftEl.style.left = `${x0 * 100}%`;
      draftEl.style.top = `${y0 * 100}%`;
      draftEl.style.width = `${w * 100}%`;
      draftEl.style.height = `${h * 100}%`;
    };

    const onUp = (ev) => {
      window.removeEventListener("mousemove", onMove);
      window.removeEventListener("mouseup", onUp);
      if (draftEl) draftEl.remove();
      draftEl = null;

      const endX = Math.max(0, Math.min(1, (ev.clientX - rect.left) / rect.width));
      const endY = Math.max(0, Math.min(1, (ev.clientY - rect.top) / rect.height));
      const x0 = Math.min(startX, endX);
      const y0 = Math.min(startY, endY);
      const x1 = Math.max(startX, endX);
      const y1 = Math.max(startY, endY);
      if (x1 - x0 < 0.012 || y1 - y0 < 0.012) return;

      const boxCategory = $("#drawBoxCategory")?.value || "custom";
      const newBox = {
        id: `${Date.now()}_${Math.random().toString(36).slice(2, 6)}`,
        page: pageNum,
        x0,
        y0,
        x1,
        y1,
        category: boxCategory,
      };
      newBox.originalText = extractTextInsideBox(newBox);
      // Right after the drag, open the popover to set type and replacement
      openBoxEditPopover(newBox, true, ev.clientX, ev.clientY);
    };

    window.addEventListener("mousemove", onMove);
    window.addEventListener("mouseup", onUp);
  });
}

function rerenderManualBoxOverlays() {
  $$(".canvas-wrap").forEach((wrap) => {
    wrap.querySelectorAll(".manual-box:not(.is-live-drag)").forEach((n) => n.remove());
    const pageNum = Number(wrap.dataset.page || 1);
    const list = [...state.manualBoxes];
    if (state.pendingBoxEdit?.isNew && state.pendingBoxEdit.box) {
      list.push({ ...state.pendingBoxEdit.box, _pending: true });
    }
    for (const box of list) {
      if (box.page !== pageNum) continue;
      const el = document.createElement("div");
      el.className = box._pending ? "manual-box is-draft" : "manual-box";
      el.style.left = `${box.x0 * 100}%`;
      el.style.top = `${box.y0 * 100}%`;
      el.style.width = `${(box.x1 - box.x0) * 100}%`;
      el.style.height = `${(box.y1 - box.y0) * 100}%`;
      if (!box._pending) {
        const meta = BOX_CATEGORY_META[box.category] || BOX_CATEGORY_META.custom;
        el.title = `Manual (${meta.label} · ${box.replacement || "auto"}) — click to edit`;
        el.addEventListener("click", (ev) => {
          if (ev.target.closest(".manual-box-del")) return;
          ev.stopPropagation();
          openBoxEditPopover(box, false, ev.clientX, ev.clientY);
        });

        const del = document.createElement("button");
        del.type = "button";
        del.className = "manual-box-del";
        del.textContent = "✕";
        del.title = "Delete this box";
        del.addEventListener("click", (ev) => {
          ev.stopPropagation();
          removeManualBoxById(box.id);
        });
        el.appendChild(del);
      }
      wrap.appendChild(el);
    }
  });
}

// ── Copy & export ───────────────────────────────────────────────────────────

async function copyCurrentResult() {
  if (!state.lastResult) return;
  const content =
    state.mode === "show"
      ? JSON.stringify(state.lastResult.mapping || [], null, 2)
      : state.lastResult.masked_text || "";
  await navigator.clipboard.writeText(content);
  showToast(state.mode === "show" ? "Copied the detection list as JSON." : "Copied the masked text.");
}

function triggerDownload(blob, filename) {
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

function downloadMappingJson() {
  if (!state.lastResult) return;
  const base = (state.currentFilename || "document").replace(/\.[^.]+$/, "");
  const payload = {
    created_at: new Date().toISOString(),
    source_file: state.currentFilename || "direct_text",
    style: state.style,
    mapping: getCombinedMapping(),
  };
  const blob = new Blob([JSON.stringify(payload, null, 2)], { type: "application/json;charset=utf-8" });
  triggerDownload(blob, `${base}_pii_mapping.json`);
  showToast("Saved the mapping JSON.");
}

function downloadMappingCsv() {
  if (!state.lastResult) return;
  const rows = [["Replacement", "Original", "Type", "Status"]];
  for (const m of getCombinedMapping()) {
    rows.push([m.token, m.original, m.label, m.status || "Masked"]);
  }
  const csv = "\uFEFF" + rows.map((r) => r.map((v) => `"${String(v).replace(/"/g, '""')}"`).join(",")).join("\n");
  const blob = new Blob([csv], { type: "text/csv;charset=utf-8" });
  triggerDownload(blob, "pii_mapping.csv");
  showToast("Saved the mapping CSV.");
}

async function downloadMaskedFile() {
  if (!state.lastResult) return;
  if (state.sessionId) {
    try {
      showToast("Building the masked file…");
      const res = await fetch(`/api/session/${state.sessionId}/export`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          engine: state.engine,
          mode: state.mode,
          style: state.style,
          enabled_categories: Array.from(state.enabledCategories),
          custom_terms: parseListInput($("#customTermsInput").value),
          allow_terms: parseListInput($("#allowTermsInput").value),
          disabled_span_ids: Array.from(state.disabledSpanIds),
          manual_spans: state.manualSpans,
          manual_boxes: state.manualBoxes,
        }),
      });
      if (!res.ok) throw new Error("Could not build the file");
      const blob = await res.blob();
      const base = (state.currentFilename || "document").replace(/\.[^.]+$/, "");
      const ext = state.lastResult.file_meta?.ext || ".txt";
      triggerDownload(blob, `${base}_masked${ext}`);
      showToast(`Saved the masked ${ext.toUpperCase().slice(1)} file.`);
    } catch (err) {
      showToast(err.message);
    }
    return;
  }

  const base = (state.currentFilename || "masked_text").replace(/\.[^.]+$/, "");
  const blob = new Blob([state.lastResult.masked_text || ""], { type: "text/plain;charset=utf-8" });
  triggerDownload(blob, `${base}_masked.txt`);
  showToast("Saved the masked text file.");
}

// ── Restore ─────────────────────────────────────────────────────────────────

async function runRestore() {
  const maskedText = $("#restoreMaskedInput").value;
  const mappingRaw = $("#restoreMappingInput").value;
  if (!maskedText.trim() || !mappingRaw.trim()) {
    showToast("Paste both the masked text and the mapping JSON.");
    return;
  }
  try {
    const parsed = JSON.parse(mappingRaw);
    const mapping = Array.isArray(parsed) ? parsed : parsed.mapping;
    if (!Array.isArray(mapping)) throw new Error("The mapping JSON is not in the expected format.");
    const res = await fetch("/api/restore", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ masked_text: maskedText, mapping }),
    });
    const data = await res.json();
    if (!res.ok) throw new Error(data.detail || "Restore failed");
    $("#restoredOutput").textContent = data.restored_text || "";
    $("#copyRestoredBtn").disabled = false;
    showToast("Restored the original text.");
  } catch (err) {
    showToast(`Restore error: ${err.message}`);
  }
}

init();

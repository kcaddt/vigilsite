/* VigilSite Progressive Enhancement (Strict DOM API only, CSP script-src 'self') */
(function () {
  "use strict";

  var MAX_CSV_BYTES = 512 * 1024;
  var MAX_DIAGNOSTIC_CSV_BYTES = 2 * 1024 * 1024;
  var ALLOWED_CSV_EXT = /\.(csv|txt)$/i;
  var CSV_STATUS_META = {
    READY: ["vs-badge-clear", "Reconnu ICPE"],
    HQ_MATCH: ["vs-badge-warn", "Siège non ICPE"],
    DUPLICATE: ["vs-badge-neutral", "Déjà suivi / doublon"],
    INVALID: ["vs-badge-crit", "SIRET invalide"],
    UNKNOWN: ["vs-badge-crit", "Absent du catalogue"]
  };
  var TIER_PRICING = {
    essentiel: {
      ann: { amt: "75 € HT", bill: "Facturé 900 € HT / an · 2 mois offerts (180 € économisés)", unit: "Soit 3,00 € / SIRET / mois", pill: "Essentiel · Annuel · 900 € HT / an", opt: "Essentiel (25 SIRET) — 900 € HT/an" },
      mon: { amt: "90 € HT", bill: "Facturé 90 € HT / mois · sans engagement annuel", unit: "Soit 3,60 € / SIRET / mois", pill: "Essentiel · Mensuel · 90 € HT / mois", opt: "Essentiel (25 SIRET) — 90 € HT/mois" }
    },
    portfolio: {
      ann: { amt: "150 € HT", bill: "Facturé 1 800 € HT / an · 2 mois offerts (360 € économisés)", unit: "Soit 1,50 € / SIRET / mois", pack: "+50 €/mois", pill: "Portefeuille · Annuel · 1 800 € HT / an", opt: "Portefeuille (100 SIRET) — 1 800 € HT/an" },
      mon: { amt: "180 € HT", bill: "Facturé 180 € HT / mois · sans engagement annuel", unit: "Soit 1,80 € / SIRET / mois", pack: "+60 €/mois", pill: "Portefeuille · Mensuel · 180 € HT / mois", opt: "Portefeuille (100 SIRET) — 180 € HT/mois" }
    },
    enterprise: {
      ann: { amt: "325 € HT", bill: "Facturé 3 900 € HT / an · 2 mois offerts (780 € économisés)", unit: "Soit 0,65 € / SIRET / mois", pill: "Entreprise · Annuel · 3 900 € HT / an", opt: "Entreprise (500 SIRET) — 3 900 € HT/an" },
      mon: { amt: "390 € HT", bill: "Facturé 390 € HT / mois · sans engagement annuel", unit: "Soit 0,78 € / SIRET / mois", pill: "Entreprise · Mensuel · 390 € HT / mois", opt: "Entreprise (500 SIRET) — 390 € HT/mois" }
    },
    pilot_60d: {
      ann: { pill: "Pilote dédié 60 jours · Sur cadrage", opt: "Pilote dédié 60 jours — Sur cadrage" },
      mon: { pill: "Pilote dédié 60 jours · Sur cadrage", opt: "Pilote dédié 60 jours — Sur cadrage" }
    },
    oem: {
      ann: { pill: "Licence OEM / API · Sur devis (dès 9 000 € HT / an)", opt: "Licence OEM / API — Sur devis (dès 9 000 €/an)" },
      mon: { pill: "Licence OEM / API · Sur devis (dès 9 000 € HT / an)", opt: "Licence OEM / API — Sur devis (dès 9 000 €/an)" }
    }
  };

  function $(id) { return document.getElementById(id); }
  function on(node, evt, fn) { if (node) node.addEventListener(evt, fn); }
  function setText(id, val) { var n = $(id); if (n) n.textContent = String(val); }
  function setVal(id, val) { var n = $(id); if (n) n.value = String(val); }
  function setHidden(id, hide) { var n = $(id); if (n) n.classList.toggle("hidden", Boolean(hide)); }
  function setInert(node, state) { if (node) { if (state) node.setAttribute("inert", ""); else node.removeAttribute("inert"); } }
  function getCsrfToken() {
    var meta = document.querySelector('meta[name="csrf-token"]');
    return meta ? String(meta.getAttribute("content") || "") : "";
  }
  function el(tag, className, text) {
    var node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined && text !== null) node.textContent = String(text);
    return node;
  }
  function showToast(msg) {
    var toast = $("toast");
    if (!toast) return;
    toast.textContent = String(msg || "");
    toast.classList.remove("hidden");
    window.clearTimeout(toast._timer);
    toast._timer = window.setTimeout(function () { toast.classList.add("hidden"); }, 3600);
  }
  function fetchJson(url, opts, fallbackErr) {
    return fetch(url, opts).then(function (resp) {
      return resp.json().then(function (body) {
        if (!resp.ok) throw new Error((body && body.detail) || fallbackErr);
        return body;
      });
    });
  }

  /* 1. Mobile Sidebar Drawer (< 1024px) */
  var sidebar = $("sidebar");
  var backdrop = $("mobile-sidebar-backdrop");
  var openNavBtn = $("open-mobile-nav");
  var closeNavBtn = $("close-mobile-nav");
  function setMobileNav(open) {
    if (!sidebar || !backdrop) return;
    sidebar.classList.toggle("is-open", open);
    backdrop.classList.toggle("hidden", !open);
    if (openNavBtn) openNavBtn.setAttribute("aria-expanded", String(open));
    setInert($("main-shell"), open);
    var focusEl = open ? closeNavBtn : openNavBtn;
    if (focusEl) focusEl.focus();
  }
  on(openNavBtn, "click", function () { setMobileNav(true); });
  on(closeNavBtn, "click", function () { setMobileNav(false); });
  on(backdrop, "click", function () { setMobileNav(false); });

  /* 2. Accessible Modal Lifecycle (Escape + Backdrop + Inert) */
  var activeModal = null;
  var lastModalTrigger = null;
  function openModal(modalEl, focusSel, triggerEl) {
    if (!modalEl) return;
    if (sidebar && sidebar.classList.contains("is-open")) setMobileNav(false);
    if (activeModal && activeModal !== modalEl) activeModal.classList.add("hidden");
    lastModalTrigger = triggerEl || document.activeElement;
    activeModal = modalEl;
    modalEl.classList.remove("hidden");
    setInert($("app-shell") || $("main-content"), true);
    var focusTarget = focusSel ? modalEl.querySelector(focusSel) : null;
    if (focusTarget && typeof focusTarget.focus === "function") focusTarget.focus();
  }
  function closeModal(modalEl) {
    var target = modalEl || activeModal;
    if (!target || target.classList.contains("hidden")) return;
    target.classList.add("hidden");
    if (activeModal === target) activeModal = null;
    setInert($("app-shell") || $("main-content"), false);
    if (lastModalTrigger && typeof lastModalTrigger.focus === "function") lastModalTrigger.focus();
  }
  function bindModalClose(modalEl, buttonIds) {
    if (!modalEl) return;
    buttonIds.forEach(function (id) { on($(id), "click", function () { closeModal(modalEl); }); });
    modalEl.addEventListener("click", function (e) { if (e.target === modalEl) closeModal(modalEl); });
  }
  document.addEventListener("keydown", function (e) {
    if (e.key !== "Escape") return;
    if (activeModal) closeModal(activeModal);
    else if (sidebar && sidebar.classList.contains("is-open")) setMobileNav(false);
  });

  /* 3. Pre-Indexed Catalog Multi-Select Search (Add-Site Modal & 0/5 Onboarding) */
  function statusBadgeNode(site) {
    var code = site.status_code || "NONE";
    var badge;
    if (code === "OVERDUE") badge = el("span", "vs-badge vs-badge-crit", "Échéance dépassée");
    else if (code === "SANCTIONED") badge = el("span", "vs-badge vs-badge-crit", "Sanction publiée");
    else if (code === "OPEN") badge = el("span", "vs-badge vs-badge-warn", "APMD en cours");
    else if (code === "LIFTED") badge = el("span", "vs-badge vs-badge-clear", "Levée publiée");
    else badge = el("span", "vs-badge vs-badge-neutral", "Aucune APMD active");
    if (site.status_label) badge.title = site.status_label;
    return badge;
  }

  function createCatalogPicker(cfg) {
    if (!cfg || !cfg.hostEl || !cfg.inputEl || !cfg.listEl) return null;
    var watchedCount = Math.max(0, parseInt(cfg.hostEl.getAttribute("data-watched-count") || "0", 10) || 0);
    var siretLimit = Math.max(0, parseInt(cfg.hostEl.getAttribute("data-siret-limit") || "0", 10) || 0);
    var remainingQuota = Math.max(0, siretLimit - watchedCount);
    var selectedMap = {};
    var submitting = false;
    var timer = null;
    var reqSeq = 0;

    function setPickerError(msg) {
      if (!cfg.errorEl) return;
      cfg.errorEl.textContent = String(msg || "");
      cfg.errorEl.classList.toggle("hidden", !msg);
    }

    function syncSelectionUI() {
      var ids = Object.keys(selectedMap);
      var count = ids.length;
      var remAfter = Math.max(0, remainingQuota - count);

      if (cfg.trayEl && cfg.trayLabelEl && cfg.chipsEl) {
        cfg.trayEl.classList.toggle("hidden", count === 0);
        cfg.trayLabelEl.textContent = count + (count > 1 ? " établissements sélectionnés" : " établissement sélectionné") + " · " + remAfter + (remAfter > 1 ? " places restantes" : " place restante");
        var chipFrag = document.createDocumentFragment();
        ids.forEach(function (sid) {
          var item = selectedMap[sid];
          var chip = el("span", "vs-selected-chip");
          chip.appendChild(el("span", "truncate", item.name || sid));
          var rm = el("button", "vs-selected-chip-remove vs-focus", "✕");
          rm.type = "button";
          rm.setAttribute("aria-label", "Retirer " + (item.name || sid) + " de la sélection");
          rm.addEventListener("click", function () {
            delete selectedMap[sid];
            setPickerError("");
            syncSelectionUI();
          });
          chip.appendChild(rm);
          chipFrag.appendChild(chip);
        });
        cfg.chipsEl.replaceChildren(chipFrag);
      }

      if (cfg.quotaAlertEl && cfg.quotaAlertTextEl) {
        var atCap = remainingQuota === 0 || (count > 0 && count >= remainingQuota);
        cfg.quotaAlertEl.classList.toggle("hidden", !atCap);
        if (remainingQuota === 0) {
          cfg.quotaAlertTextEl.textContent = "Plafond atteint (" + watchedCount + " / " + siretLimit + " SIRET). Passez à une offre supérieure pour ajouter d'autres établissements.";
        } else if (atCap) {
          cfg.quotaAlertTextEl.textContent = "Plafond atteint avec cette sélection (" + (watchedCount + count) + " / " + siretLimit + " SIRET). Validez ou retirez un établissement.";
        }
      }

      if (cfg.submitBtnEl) {
        cfg.submitBtnEl.disabled = submitting || count === 0 || count > remainingQuota;
        cfg.submitBtnEl.textContent = submitting
          ? "Ajout en cours…"
          : (count > 0 ? "Ajouter la sélection (" + count + ")" : "Ajouter la sélection");
      }

      cfg.listEl.querySelectorAll("input[data-pick-site-id]").forEach(function (cb) {
        var sid = cb.getAttribute("data-pick-site-id") || "";
        var isChecked = Boolean(selectedMap[sid]);
        var isBlocked = !isChecked && count >= remainingQuota;
        cb.checked = isChecked;
        cb.disabled = submitting || isBlocked;
        var row = cb.closest(".vs-modal-pick-row");
        if (row) {
          row.classList.toggle("is-selected", isChecked);
          row.classList.toggle("is-disabled", submitting || isBlocked);
        }
      });
    }

    function toggleSite(siteId, siteName, siteSiret, checked) {
      if (!siteId) return;
      if (checked) {
        if (!selectedMap[siteId] && Object.keys(selectedMap).length >= remainingQuota) {
          syncSelectionUI();
          return;
        }
        selectedMap[siteId] = { site_id: siteId, name: siteName || siteId, siret: siteSiret || "" };
      } else {
        delete selectedMap[siteId];
      }
      setPickerError("");
      syncSelectionUI();
    }

    function buildSelectableRow(hit) {
      var site = hit.site || {};
      var bits = [];
      if (site.siret) bits.push("SIRET " + site.siret);
      if (site.site_id) bits.push("AIOT " + site.site_id);
      if (site.city) bits.push(site.city + (site.dept ? " (" + site.dept + ")" : ""));

      var content = el("div", "vs-modal-pick-content");
      var head = el("div", "vs-row");
      head.appendChild(el("span", "vs-text-sm", site.name || site.site_id || ""));
      if (!hit.status_masked) head.appendChild(statusBadgeNode(site));
      content.appendChild(head);
      content.appendChild(el("div", "vs-text-xs vs-text-dim tabular-nums", bits.join(" · ")));

      if (hit.is_watched) {
        var watchedRow = el("div", "vs-modal-row");
        watchedRow.appendChild(content);
        watchedRow.appendChild(el("span", "vs-badge vs-badge-clear shrink-0", "Déjà suivi"));
        return watchedRow;
      }

      var label = el("label", "vs-modal-pick-row");
      var cb = document.createElement("input");
      cb.type = "checkbox";
      cb.className = "vs-checkbox vs-focus";
      cb.setAttribute("data-pick-site-id", site.site_id || "");
      cb.addEventListener("change", function () {
        toggleSite(site.site_id || "", site.name || site.site_id || "", site.siret || "", cb.checked);
      });
      label.appendChild(cb);
      label.appendChild(content);
      return label;
    }

    function hydrateSsrRows() {
      var ssrRows = cfg.listEl.querySelectorAll("[data-onboarding-ssr-row]");
      ssrRows.forEach(function (row) {
        var siteId = row.getAttribute("data-site-id") || "";
        var siteName = row.getAttribute("data-site-name") || siteId;
        var siteSiret = row.getAttribute("data-site-siret") || "";
        var infoNode = row.querySelector(".min-w-0");
        if (!siteId || !infoNode) return;
        var label = el("label", "vs-modal-pick-row");
        var cb = document.createElement("input");
        cb.type = "checkbox";
        cb.className = "vs-checkbox vs-focus";
        cb.setAttribute("data-pick-site-id", siteId);
        cb.addEventListener("change", function () {
          toggleSite(siteId, siteName, siteSiret, cb.checked);
        });
        infoNode.className = "vs-modal-pick-content";
        label.appendChild(cb);
        label.appendChild(infoNode);
        row.replaceWith(label);
      });
      if (cfg.barEl) cfg.barEl.classList.remove("hidden");
    }

    function runSearch() {
      var mySeq = ++reqSeq;
      if (cfg.countEl) cfg.countEl.textContent = "Recherche dans le catalogue pré-indexé…";
      var qs = new URLSearchParams({ q: cfg.inputEl.value.trim(), limit: "20" }).toString();
      fetchJson("/api/catalog/search?" + qs, {
        credentials: "same-origin",
        headers: { "Accept": "application/json" }
      }, "Recherche impossible.")
        .then(function (data) {
          if (mySeq !== reqSeq) return;
          var results = Array.isArray(data.results) ? data.results : [];
          var hqList = Array.isArray(data.hq_suggestions) ? data.hq_suggestions : [];
          var frag = document.createDocumentFragment();
          if (results.length > 0) {
            if (cfg.countEl) cfg.countEl.textContent = results.length + (results.length > 1 ? " établissements trouvés" : " établissement trouvé");
            results.forEach(function (h) { frag.appendChild(buildSelectableRow(h)); });
          } else if (hqList.length > 0) {
            if (cfg.countEl) cfg.countEl.textContent = "Siège social non ICPE · " + hqList.length + " site(s) sur le SIREN " + (data.hq_siren || "");
            frag.appendChild(el("div", "vs-alert-box vs-alert-warn", "Ce SIRET correspond probablement à un siège social non ICPE. Établissements industriels pré-indexés sous le même SIREN :"));
            hqList.forEach(function (h) { frag.appendChild(buildSelectableRow(h)); });
          } else {
            if (cfg.countEl) cfg.countEl.textContent = "0 établissement trouvé";
            frag.appendChild(el("div", "vs-empty-box", "Aucun établissement ICPE pré-indexé ne correspond à cette recherche."));
          }
          cfg.listEl.replaceChildren(frag);
          syncSelectionUI();
        })
        .catch(function () { if (mySeq === reqSeq && cfg.countEl) cfg.countEl.textContent = "Impossible de charger les résultats."; });
    }

    cfg.inputEl.addEventListener("input", function () { window.clearTimeout(timer); timer = window.setTimeout(runSearch, 200); });
    on(cfg.clearBtnEl, "click", function () {
      selectedMap = {};
      setPickerError("");
      syncSelectionUI();
    });
    on(cfg.submitBtnEl, "click", function () {
      var ids = Object.keys(selectedMap);
      if (submitting || ids.length === 0 || ids.length > remainingQuota) return;
      submitting = true;
      setPickerError("");
      syncSelectionUI();
      fetchJson("/api/watchlist/add-batch", {
        method: "POST",
        credentials: "same-origin",
        headers: { "Content-Type": "application/json", "X-CSRF-Token": getCsrfToken() },
        body: JSON.stringify({ site_ids: ids })
      }, "Ajout impossible.")
        .then(function (body) {
          var target = /^\/[A-Za-z0-9/_-]*$/.test(cfg.nextUrl || "") ? cfg.nextUrl : "/";
          var flashKey = Number((body && body.added_count) || 0) === 1 ? "site_added" : "sites_added_batch";
          window.location.href = target + "?flash=" + flashKey;
        })
        .catch(function (err) {
          submitting = false;
          setPickerError(err && err.message ? err.message : "Ajout impossible.");
          syncSelectionUI();
        });
    });

    if (cfg.hydrateSsr) hydrateSsrRows();
    syncSelectionUI();

    return {
      runSearch: runSearch,
      reset: function () {
        selectedMap = {};
        submitting = false;
        if (cfg.inputEl) cfg.inputEl.value = "";
        setPickerError("");
        syncSelectionUI();
      }
    };
  }

  var addModal = $("add-site-modal");
  var modalPicker = createCatalogPicker({
    hostEl: addModal,
    inputEl: $("catalog-search-input"),
    listEl: $("catalog-list"),
    countEl: $("catalog-results-count"),
    trayEl: $("catalog-selected-tray"),
    trayLabelEl: $("catalog-selected-label"),
    chipsEl: $("catalog-selected-chips"),
    clearBtnEl: $("catalog-clear-selection"),
    quotaAlertEl: $("catalog-quota-alert"),
    quotaAlertTextEl: $("catalog-quota-alert-text"),
    errorEl: $("catalog-batch-error"),
    submitBtnEl: $("catalog-batch-add-btn"),
    nextUrl: window.location.pathname
  });
  document.querySelectorAll("[data-open-add-modal]").forEach(function (btn) {
    btn.addEventListener("click", function (e) {
      if (modalPicker) modalPicker.reset();
      openModal(addModal, "#catalog-search-input", e.currentTarget);
      if (modalPicker) modalPicker.runSearch();
    });
  });
  bindModalClose(addModal, ["close-add-modal"]);

  createCatalogPicker({
    hostEl: $("portfolio-empty-onboarding"),
    inputEl: $("empty-onboarding-search"),
    listEl: $("empty-onboarding-results"),
    countEl: $("empty-onboarding-count"),
    trayEl: $("onboarding-selected-tray"),
    trayLabelEl: $("onboarding-selected-label"),
    chipsEl: $("onboarding-selected-chips"),
    clearBtnEl: $("onboarding-clear-selection"),
    quotaAlertEl: $("onboarding-quota-alert"),
    quotaAlertTextEl: $("onboarding-quota-alert-text"),
    errorEl: $("onboarding-batch-error"),
    submitBtnEl: $("onboarding-batch-add-btn"),
    barEl: $("onboarding-batch-bar"),
    hydrateSsr: true,
    nextUrl: "/"
  });

  /* 4. Two-Step Paid Batch CSV Drag-and-Drop Modal */
  var csvModal = $("batch-csv-modal");
  var csvState = { report: null, filter: "ALL", selectedIds: {} };
  function showCsvError(msg) { setText("csv-upload-error", msg || ""); setHidden("csv-upload-error", !msg); }
  function showCsvStep(step) {
    var isVal = step === 2;
    setHidden("csv-step-upload", isVal);
    setHidden("csv-step-validate", !isVal);
    setText("batch-csv-step-subtitle", isVal
      ? "Étape 2 / 2 · Vérifiez les établissements détectés avant import"
      : "Étape 1 / 2 · Déposez votre fichier CSV ou collez vos SIRET");
  }
  function updateCsvSelectionUI() {
    var count = Object.keys(csvState.selectedIds).length;
    var rem = csvState.report ? Number(csvState.report.remaining_quota || 0) : 0;
    setText("csv-selection-summary", count + (count > 1 ? " établissements sélectionnés" : " établissement sélectionné") + " · quota restant : " + rem);
    if ($("csv-confirm-import-btn")) $("csv-confirm-import-btn").disabled = count === 0 || count > rem;
  }
  function makeCsvCheckbox(siteId, caption) {
    var lbl = el("label", "vs-row shrink-0");
    var cb = document.createElement("input");
    cb.type = "checkbox";
    cb.className = "vs-checkbox vs-focus";
    cb.checked = Boolean(csvState.selectedIds[siteId]);
    cb.addEventListener("change", function () {
      if (cb.checked) csvState.selectedIds[siteId] = true;
      else delete csvState.selectedIds[siteId];
      updateCsvSelectionUI();
    });
    lbl.appendChild(cb);
    lbl.appendChild(el("span", "vs-text-xs", caption));
    return lbl;
  }
  function renderCsvRows() {
    var host = $("csv-validation-list");
    if (!host || !csvState.report) return;
    var filtered = (csvState.report.rows || []).filter(function (r) {
      if (csvState.filter === "IMPORTABLE") return r.status === "READY" || r.status === "HQ_MATCH";
      if (csvState.filter === "ISSUES") return r.status !== "READY";
      return true;
    });
    var frag = document.createDocumentFragment();
    if (filtered.length === 0) {
      frag.appendChild(el("div", "vs-empty-box", "Aucune ligne ne correspond à ce filtre."));
      host.replaceChildren(frag);
      return;
    }
    filtered.forEach(function (row) {
      var wrap = el("div", "vs-modal-row");
      var left = el("div", "vs-stack-xs min-w-0");
      var top = el("div", "vs-row");
      var meta = CSV_STATUS_META[row.status] || ["vs-badge-neutral", row.status];
      top.appendChild(el("span", "vs-badge " + meta[0], meta[1]));
      top.appendChild(el("span", "font-mono tabular-nums", row.raw_siret || "—"));
      if (row.matched_site && row.matched_site.name) top.appendChild(el("span", "vs-text-sm", row.matched_site.name));
      left.appendChild(top);
      if (row.reason) left.appendChild(el("div", "vs-text-xs vs-text-muted", "Ligne " + row.line_number + " · " + row.reason));
      if (row.status === "READY" && row.matched_site) {
        wrap.appendChild(left);
        wrap.appendChild(makeCsvCheckbox(row.matched_site.site_id, "Importer"));
      } else if (row.status === "HQ_MATCH" && Array.isArray(row.siren_candidates)) {
        var box = el("div", "vs-stack-xs");
        row.siren_candidates.forEach(function (c) {
          box.appendChild(makeCsvCheckbox(c.site_id, (c.name || c.site_id) + (c.city ? " (" + c.city + ")" : "")));
        });
        left.appendChild(box);
        wrap.appendChild(left);
      } else {
        wrap.appendChild(left);
      }
      frag.appendChild(wrap);
    });
    host.replaceChildren(frag);
  }
  function applyCsvPreview(report) {
    csvState.report = report;
    csvState.filter = "ALL";
    csvState.selectedIds = {};
    var rem = Number(report.remaining_quota || 0);
    var picked = 0;
    (report.rows || []).forEach(function (r) {
      if (r.status === "READY" && r.matched_site && picked < rem && !csvState.selectedIds[r.matched_site.site_id]) {
        csvState.selectedIds[r.matched_site.site_id] = true;
        picked += 1;
      }
    });
    setText("csv-file-meta", "Fichier analysé : " + (report.filename || "import.csv") + " (" + (report.total_rows || 0) + " lignes)");
    setText("csv-stat-ready", report.ready_count || 0);
    setText("csv-stat-hq", report.hq_match_count || 0);
    setText("csv-stat-dup", report.duplicate_count || 0);
    setText("csv-stat-invalid", (report.invalid_count || 0) + (report.unknown_count || 0));
    document.querySelectorAll("[data-csv-filter]").forEach(function (b) {
      var active = b.getAttribute("data-csv-filter") === "ALL";
      b.classList.toggle("is-active", active);
      b.setAttribute("aria-pressed", String(active));
    });
    showCsvStep(2);
    renderCsvRows();
    updateCsvSelectionUI();
  }
  function submitCsvPreview(fileObj) {
    showCsvError("");
    var fd = new FormData();
    if (fileObj) {
      if (!ALLOWED_CSV_EXT.test(fileObj.name || "")) { showCsvError("Seuls les fichiers .csv ou .txt sont acceptés."); return; }
      if (fileObj.size > MAX_CSV_BYTES) { showCsvError("Fichier trop volumineux (limite maximale : 512 Ko)."); return; }
      fd.append("file", fileObj);
    } else {
      var pasted = $("csv-paste-input") ? $("csv-paste-input").value.trim() : "";
      if (!pasted) { showCsvError("Déposez un fichier CSV ou collez au moins un numéro SIRET."); return; }
      if (pasted.length > MAX_CSV_BYTES) { showCsvError("Texte trop volumineux (limite maximale : 512 Ko)."); return; }
      fd.append("raw_text", pasted);
      fd.append("filename", "saisie_siret.csv");
    }
    fetchJson("/api/csv/preview", { method: "POST", credentials: "same-origin", headers: { "X-CSRF-Token": getCsrfToken() }, body: fd }, "Analyse CSV impossible.")
      .then(applyCsvPreview)
      .catch(function (err) { showCsvError(err && err.message ? err.message : "Analyse CSV impossible."); });
  }

  function bindCsvDropzone(dzEl, inputEl, onFile) {
    if (!dzEl || !inputEl) return;
    dzEl.addEventListener("click", function () { inputEl.click(); });
    dzEl.addEventListener("keydown", function (e) { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); inputEl.click(); } });
    dzEl.addEventListener("dragover", function (e) { e.preventDefault(); dzEl.classList.add("is-dragover"); });
    dzEl.addEventListener("dragleave", function () { dzEl.classList.remove("is-dragover"); });
    dzEl.addEventListener("drop", function (e) {
      e.preventDefault();
      dzEl.classList.remove("is-dragover");
      if (e.dataTransfer && e.dataTransfer.files && e.dataTransfer.files[0]) onFile(e.dataTransfer.files[0]);
    });
    inputEl.addEventListener("change", function () { if (inputEl.files && inputEl.files[0]) { onFile(inputEl.files[0]); inputEl.value = ""; } });
  }

  document.querySelectorAll("[data-open-csv-modal]").forEach(function (btn) {
    btn.addEventListener("click", function (e) { showCsvError(""); showCsvStep(1); openModal(csvModal, "#csv-dropzone", e.currentTarget); });
  });
  bindModalClose(csvModal, ["close-batch-csv-modal", "csv-cancel-btn"]);
  on($("csv-back-upload-btn"), "click", function () { showCsvStep(1); });
  on($("csv-analyze-btn"), "click", function () { submitCsvPreview(null); });
  bindCsvDropzone($("csv-dropzone"), $("csv-file-input"), submitCsvPreview);
  document.querySelectorAll("[data-csv-filter]").forEach(function (btn) {
    btn.addEventListener("click", function () {
      csvState.filter = btn.getAttribute("data-csv-filter") || "ALL";
      document.querySelectorAll("[data-csv-filter]").forEach(function (o) {
        var act = o === btn;
        o.classList.toggle("is-active", act);
        o.setAttribute("aria-pressed", String(act));
      });
      renderCsvRows();
    });
  });
  on($("csv-confirm-import-btn"), "click", function () {
    var ids = Object.keys(csvState.selectedIds);
    if (ids.length === 0) return;
    $("csv-confirm-import-btn").disabled = true;
    fetchJson("/api/csv/confirm", {
      method: "POST",
      credentials: "same-origin",
      headers: { "Content-Type": "application/json", "X-CSRF-Token": getCsrfToken() },
      body: JSON.stringify({ site_ids: ids })
    }, "Import impossible.")
      .then(function () { window.location.href = "/?flash=csv_imported"; })
      .catch(function (err) { $("csv-confirm-import-btn").disabled = false; showToast(err && err.message ? err.message : "Import impossible."); });
  });

  /* 4b. Free Read-Only Aggregate CSV Diagnostic Modal (k >= 10) */
  var freeDiagModal = $("free-csv-diagnostic-modal");
  function showFreeDiagError(msg) { setText("free-diag-error", msg || ""); setHidden("free-diag-error", !msg); }
  function showFreeDiagStep(showResult) {
    setHidden("free-diag-step-upload", showResult);
    setHidden("free-diag-result", !showResult);
  }
  function renderFreeDiagResult(report) {
    var total = Number(report.total_rows || 0);
    var valid = Number(report.valid_sirets_count || 0);
    setText("free-diag-meta", "Fichier analysé : " + (report.filename || "parc.csv") + " · " + total + " ligne(s), " + valid + " SIRET valide(s)");
    setText("free-diag-matched", Number(report.matched_icpe_count || 0));
    setText("free-diag-hq", Number(report.hq_siren_detected_count || 0));
    setText("free-diag-unknown", Number(report.unknown_count || 0));
    setText("free-diag-invalid", Number(report.invalid_count || 0));
    var suppressed = Boolean(report.risk_suppressed_below_min_batch);
    setHidden("free-diag-suppressed-box", !suppressed);
    setHidden("free-diag-risk-panel", suppressed);
    if (!suppressed) {
      setText("free-diag-apmd", report.apmd_active_count === null ? 0 : Number(report.apmd_active_count || 0));
      setText("free-diag-overdue", report.overdue_count === null ? 0 : Number(report.overdue_count || 0));
      setText("free-diag-suspension", report.suspension_risk_count === null ? 0 : Number(report.suspension_risk_count || 0));
      setText("free-diag-lifted", report.lifted_count === null ? 0 : Number(report.lifted_count || 0));
    }
    showFreeDiagStep(true);
  }
  function submitFreeDiagnostic(fileObj) {
    showFreeDiagError("");
    var fd = new FormData();
    if (fileObj) {
      if (!ALLOWED_CSV_EXT.test(fileObj.name || "")) { showFreeDiagError("Seuls les fichiers .csv ou .txt sont acceptés."); return; }
      if (fileObj.size > MAX_DIAGNOSTIC_CSV_BYTES) { showFreeDiagError("Fichier trop volumineux (limite maximale : 2 Mo)."); return; }
      fd.append("file", fileObj);
    } else {
      var pasted = $("free-diag-paste-input") ? $("free-diag-paste-input").value.trim() : "";
      if (!pasted) { showFreeDiagError("Déposez un fichier CSV ou collez au moins un numéro SIRET."); return; }
      if (pasted.length > MAX_DIAGNOSTIC_CSV_BYTES) { showFreeDiagError("Texte trop volumineux (limite maximale : 2 Mo)."); return; }
      fd.append("raw_text", pasted);
      fd.append("filename", "diagnostic_siret.csv");
    }
    var btn = $("free-diag-analyze-btn");
    if (btn) { btn.disabled = true; btn.textContent = "Analyse en cours…"; }
    fetchJson("/api/csv/diagnostic", {
      method: "POST",
      credentials: "same-origin",
      headers: { "X-CSRF-Token": getCsrfToken() },
      body: fd
    }, "Diagnostic CSV impossible.")
      .then(renderFreeDiagResult)
      .catch(function (err) { showFreeDiagError(err && err.message ? err.message : "Diagnostic CSV impossible."); })
      .finally(function () { if (btn) { btn.disabled = false; btn.textContent = "Lancer le diagnostic agrégé →"; } });
  }
  if (freeDiagModal) {
    document.querySelectorAll("[data-open-free-diag-modal]").forEach(function (btn) {
      btn.addEventListener("click", function (e) {
        showFreeDiagError("");
        showFreeDiagStep(false);
        openModal(freeDiagModal, "#free-diag-dropzone", e.currentTarget);
      });
    });
    bindModalClose(freeDiagModal, ["close-free-diag-modal", "free-diag-close-btn"]);
    on($("free-diag-reset-btn"), "click", function () { showFreeDiagError(""); showFreeDiagStep(false); });
    on($("free-diag-analyze-btn"), "click", function () { submitFreeDiagnostic(null); });
    bindCsvDropzone($("free-diag-dropzone"), $("free-diag-file-input"), submitFreeDiagnostic);
  }

  /* 4c. Deep-Link Auto-Open Diagnostic Modal (?open=diagnostic) */
  if (document.querySelector('[data-auto-open-diagnostic="true"]')) {
    if (freeDiagModal) {
      showFreeDiagError("");
      showFreeDiagStep(false);
      openModal(freeDiagModal, "#free-diag-dropzone", null);
    } else if (csvModal) {
      showCsvError("");
      showCsvStep(1);
      openModal(csvModal, "#csv-dropzone", null);
    }
    if (window.history && typeof window.history.replaceState === "function") {
      try {
        var cleanUrl = new URL(window.location.href);
        cleanUrl.searchParams.delete("open");
        var nextHref = cleanUrl.pathname + (cleanUrl.search || "") + (cleanUrl.hash || "");
        window.history.replaceState(null, "", nextHref);
      } catch (_err) {
        /* ignore malformed URL edge cases */
      }
    }
  }

  /* 4d. Independent Access Request Modal on /connexion */
  var indepModal = $("indep-access-modal");
  var indepForm = $("indep-access-form");
  function showIndepError(msg) { setText("indep-form-error", msg || ""); setHidden("indep-form-error", !msg); }
  function showIndepSuccess(msg) { setText("indep-form-success", msg || ""); setHidden("indep-form-success", !msg); }
  if (indepModal && indepForm) {
    document.querySelectorAll("[data-open-indep-modal]").forEach(function (btn) {
      btn.addEventListener("click", function (e) {
        showIndepError("");
        showIndepSuccess("");
        var submitBtn = $("submit-indep-btn");
        if (submitBtn) { submitBtn.disabled = false; submitBtn.textContent = "Envoyer ma demande"; }
        var authEmail = $("auth-email-input");
        var indepEmail = $("indep-email-input");
        if (authEmail && indepEmail && authEmail.value.trim()) {
          indepEmail.value = authEmail.value.trim();
        }
        openModal(indepModal, indepEmail && indepEmail.value.trim() ? "#indep-workspace-input" : "#indep-email-input", e.currentTarget);
      });
    });
    bindModalClose(indepModal, ["close-indep-modal", "cancel-indep-modal"]);
    indepForm.addEventListener("submit", function (e) {
      e.preventDefault();
      showIndepError("");
      showIndepSuccess("");
      var submitBtn = $("submit-indep-btn");
      if (submitBtn) { submitBtn.disabled = true; submitBtn.textContent = "Envoi en cours…"; }
      var fd = new FormData(indepForm);
      var csrfVal = ($("indep-csrf-input") && $("indep-csrf-input").value) || "";
      fetchJson("/connexion/demande-independant", {
        method: "POST",
        credentials: "same-origin",
        headers: {
          "Accept": "application/json",
          "X-CSRF-Token": csrfVal
        },
        body: fd
      }, "Impossible d'envoyer votre demande.")
        .then(function (data) {
          showIndepSuccess((data && data.message) || "Votre demande a bien été transmise.");
          if (submitBtn) { submitBtn.disabled = true; submitBtn.textContent = "Demande envoyée"; }
        })
        .catch(function (err) {
          showIndepError(err && err.message ? err.message : "Impossible d'envoyer votre demande.");
          if (submitBtn) { submitBtn.disabled = false; submitBtn.textContent = "Envoyer ma demande"; }
        });
    });
  }

  /* 5. Dossier 2-Step Inline Removal & 6. Members RGPD "SUPPRIMER" Gate */
  on($("dossier-remove-btn"), "click", function () { setHidden("dossier-remove-btn", true); setHidden("dossier-remove-confirm", false); });
  on($("dossier-remove-cancel"), "click", function () { setHidden("dossier-remove-confirm", true); setHidden("dossier-remove-btn", false); if ($("dossier-remove-btn")) $("dossier-remove-btn").focus(); });
  var rgpdIn = $("rgpd-delete-input");
  var rgpdBtn = $("rgpd-confirm-delete-btn");
  on($("rgpd-open-delete-btn"), "click", function () { setHidden("rgpd-delete-confirm-box", false); if (rgpdIn) rgpdIn.focus(); });
  on($("rgpd-cancel-delete-btn"), "click", function () { setHidden("rgpd-delete-confirm-box", true); setVal("rgpd-delete-input", ""); if (rgpdBtn) rgpdBtn.disabled = true; });
  on(rgpdIn, "input", function () { if (rgpdBtn) rgpdBtn.disabled = rgpdIn.value.trim() !== "SUPPRIMER"; });

  /* 7. Extension Annual/Monthly Toggle & Connectors Prefill */
  var annualBtn = $("billing-annual-btn");
  var monthlyBtn = $("billing-monthly-btn");
  var tierSel = $("ext-tier-select");
  var billingMode = ($("ext-billing-input") && $("ext-billing-input").value === "monthly") ? "monthly" : "annual";
  function syncExtensionPricing() {
    var ann = billingMode === "annual";
    var modeKey = ann ? "ann" : "mon";
    if (annualBtn) { annualBtn.classList.toggle("is-active", ann); annualBtn.setAttribute("aria-pressed", String(ann)); }
    if (monthlyBtn) { monthlyBtn.classList.toggle("is-active", !ann); monthlyBtn.setAttribute("aria-pressed", String(!ann)); }
    setVal("ext-billing-input", billingMode);
    ["essentiel", "portfolio", "enterprise"].forEach(function (k) {
      var p = TIER_PRICING[k][modeKey];
      setText("price-" + k + "-amount", p.amt);
      setText("price-" + k + "-billing", p.bill);
      setText("price-" + k + "-unit", p.unit);
    });
    setText("portfolio-addon-price", TIER_PRICING.portfolio[modeKey].pack);
    if (tierSel) {
      Array.prototype.forEach.call(tierSel.options, function (opt) {
        var spec = TIER_PRICING[opt.value];
        if (spec && spec[modeKey] && spec[modeKey].opt) opt.textContent = spec[modeKey].opt;
      });
      var picked = (TIER_PRICING[tierSel.value] || TIER_PRICING.portfolio)[modeKey];
      setText("extension-selection-pill", "Sélection : " + picked.pill);
    }
  }
  if (annualBtn && monthlyBtn) {
    annualBtn.addEventListener("click", function () { billingMode = "annual"; syncExtensionPricing(); });
    monthlyBtn.addEventListener("click", function () { billingMode = "monthly"; syncExtensionPricing(); });
    on(tierSel, "change", syncExtensionPricing);
    document.querySelectorAll("[data-select-tier]").forEach(function (btn) {
      btn.addEventListener("click", function () {
        setVal("ext-tier-select", btn.getAttribute("data-select-tier") || "portfolio");
        syncExtensionPricing();
        if ($("extension-form-card")) $("extension-form-card").scrollIntoView({ behavior: "smooth", block: "start" });
      });
    });
    syncExtensionPricing();
  }
  if ($("api-req-mode")) {
    document.querySelectorAll("[data-connector-cta]").forEach(function (btn) {
      btn.addEventListener("click", function () { setVal("api-req-mode", btn.getAttribute("data-connector-cta") || "teams_slack"); $("api-req-mode").focus(); });
    });
  }

  /* 8. Admin Edit Workspace Modal Prefill */
  var adminModal = $("admin-edit-modal");
  var adminForm = $("admin-edit-form");
  var adminTierSel = $("admin-tier-select");
  if (adminModal && adminForm) {
    document.querySelectorAll("[data-admin-edit-ws]").forEach(function (btn) {
      btn.addEventListener("click", function (e) {
        var wsId = btn.getAttribute("data-ws-id") || "";
        adminForm.action = "/admin/espaces/" + encodeURIComponent(wsId);
        setText("admin-modal-ws-name", btn.getAttribute("data-ws-name") || wsId);
        setVal("admin-tier-select", btn.getAttribute("data-ws-tier") || "free");
        setVal("admin-siret-limit", btn.getAttribute("data-ws-siret-limit") || "5");
        setVal("admin-member-limit", btn.getAttribute("data-ws-member-limit") || "1");
        setVal("admin-status-select", btn.getAttribute("data-ws-status") || "active");
        if ($("admin-gate-checkbox")) $("admin-gate-checkbox").checked = btn.getAttribute("data-ws-gate") === "1";
        setVal("admin-note-input", btn.getAttribute("data-ws-note") || "");
        setVal("admin-members-textarea", btn.getAttribute("data-ws-members-lines") || "");
        setText("admin-current-members", btn.getAttribute("data-ws-members") || "Aucun membre");
        openModal(adminModal, "#admin-tier-select", e.currentTarget);
      });
    });
    on(adminTierSel, "change", function () {
      var opt = adminTierSel.options[adminTierSel.selectedIndex];
      if (!opt) return;
      if (opt.getAttribute("data-default-siret")) setVal("admin-siret-limit", opt.getAttribute("data-default-siret"));
      if (opt.getAttribute("data-default-members")) setVal("admin-member-limit", opt.getAttribute("data-default-members"));
      if ($("admin-gate-checkbox") && opt.getAttribute("data-default-gate")) $("admin-gate-checkbox").checked = opt.getAttribute("data-default-gate") === "1";
    });
    bindModalClose(adminModal, ["close-admin-modal", "cancel-admin-modal"]);
  }

  /* 9. Auto-Submit Filter Selects & Digest Switch Label Sync */
  document.querySelectorAll('select[data-auto-submit="true"]').forEach(function (sel) {
    sel.addEventListener("change", function () { if (sel.form) sel.form.submit(); });
  });
  var digestToggle = $("digest-enabled-toggle");
  on(digestToggle, "change", function () {
    setText("digest-enabled-label", digestToggle.checked ? "Actives" : "En pause");
  });
})();

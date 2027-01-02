/* AVD Workbench Phase 1 3-pane controller (docs/workbench-spec.md).
   Community research project, not for production, provided as is; not affiliated with the author's employer or Microsoft.
   Zero innerHTML; https:-only links; zero in-app approve buttons. */

(function (global) {
  "use strict";

  const DEMO_ARTIFACTS = {
    posture: {
      schemaVersion: "estate-posture/v1",
      layer: 0,
      meta: { scrubberVersion: "1.0.0", egressMode: "redacted", untrusted: true },
      payload: {
        planes: [
          { id: "azure", status: "ok", gapCount: 1 },
          { id: "entra", status: "ok", gapCount: 1 },
          { id: "intune", status: "ok", gapCount: 1 },
          { id: "m365", status: "ok", gapCount: 1 },
          { id: "power-platform", status: "ok", gapCount: 1 }
        ],
        poolSummaries: [
          { poolRef: "hp-pooled-01", hostCount: 4, healthyCount: 4, activeSessions: 18, status: "healthy" }
        ],
        poolCount: 1,
        activeL1Quarantines: [
          {
            hostRef: "sh-pooled-05",
            readOnly: true,
            revertCountdownSeconds: 720,
            autoscaleDoubleBillingRisk: true,
            l3ChecklistRef: "l3-sec-hold-01"
          }
        ],
        quarantineCount: 1,
        logAnalyticsMeters: {
          dailyQuotaGb: 0.05,
          billingAccountPaygGb: "unknown",
          estimatedBillableIngestionGb: 0,
          paidScanGb: 0,
          overQuotaDetected: false
        }
      }
    },
    plan: {
      schemaVersion: "plan-gate-inspector/v1",
      layer: 0,
      meta: { scrubberVersion: "1.0.0", egressMode: "redacted", untrusted: true },
      payload: {
        planId: "plan-20261108-01",
        fullPlanHash64: "9a4f1c2e8b1034d567e890ab12cd34ef567890abcdef1234567890abcdef1234",
        actionId: "host.restart-agent",
        actionKind: "host-action",
        autonomyTier: "L2",
        gateStatus: "ready",
        blastRadius: "1 of 6 session hosts (0 active sessions)",
        preconditions: [
          { name: "allowNewSession", status: "pass", blocking: false },
          { name: "heartbeatFresh", status: "pass", blocking: false },
          { name: "powerLocked", status: "pass", blocking: false },
          { name: "scalingExcluded", status: "pass", blocking: false },
          { name: "serviceHealthClear", status: "pass", blocking: false }
        ],
        rollback: "Restore allowNewSession=true on sh-pooled-03",
        approvalRoute: "https://github.com/avd-ops/avd-toolkit/actions?plan=plan-20261108-01",
        oversight: (global.AVD_BUDDY_FIXTURES && global.AVD_BUDDY_FIXTURES.DEMO_PLAN_OVERSIGHT) || {
          level: "L2",
          ceilingLevel: "L2",
          promotionEligible: false,
          scores: {
            reversibility: 1,
            blastRadius: 1,
            securityAndIdentity: 2,
            cost: 0,
            userImpact: 1,
            confidence: 1,
            novelty: 2
          },
          overriddenFactors: ["securityAndIdentity"],
          reasons: ["Host drain requires out-of-band approval in GitHub."]
        },
        stateDiff: (global.AVD_BUDDY_FIXTURES && global.AVD_BUDDY_FIXTURES.DEMO_PLAN_STATE_DIFF) || {
          boundPlanHash64: "9a4f1c2e8b1034d567e890ab12cd34ef567890abcdef1234567890abcdef1234",
          rows: [
            { field: "allowNewSession", before: true, after: false, status: "changed", untrustedPreview: false },
            { field: "agentServiceState", before: "unknown", after: "restarting", status: "unknown", untrustedPreview: false },
            { field: "expectedEffect", before: null, after: "Drains sh-pooled-03 and restarts RDAgentBootLoader service.", status: "changed", untrustedPreview: true }
          ],
          truncatedFields: [],
          hasUnknownBaseline: true
        }
      }
    },
    mission: (global.AVD_BUDDY_FIXTURES && global.AVD_BUDDY_FIXTURES.missionOverview) || {
      schemaVersion: "mission-overview/v1",
      layer: 1,
      meta: { scrubberVersion: "1.0.0", egressMode: "redacted", untrusted: true },
      redacted: true,
      _untrusted: true,
      payload: {
        missionId: "msn-demo000000000000000000000001",
        goal: { title: "Mission Overview", line: "No mission loaded yet." },
        attention: [],
        threads: [],
        specialists: [],
        trace: [],
        droppedCount: 0,
        closeout: {
          status: "completed",
          costStatus: "zero_deterministic",
          tokenCostUsd: 0,
          bindingRemainingUsd: 0,
          claimCounts: { supported: 0, citationVerified: 0, unsupported: 0, unchecked: 0 },
          pendingPlansCount: 0
        }
      }
    },
    evidence: {
      schemaVersion: "evidence-console/v1",
      layer: 0,
      meta: { scrubberVersion: "1.0.0", egressMode: "redacted", untrusted: true },
      payload: {
        queries: [
          { kqlId: "wvd-agent-health-latest-7d", tablePlan: "analytics", status: "dry-run", maxTimespan: "P7D", rowCap: 200, estimatedScanGb: 0.5 },
          { kqlId: "wvd-session-diagnostics-basic-24h", tablePlan: "basic", status: "refused", maxTimespan: "PT24H", rowCap: 100, estimatedScanGb: 5.0 }
        ],
        logAnalyticsCap: { prepaidBasicAuxGb: 0, analyticsDailyQuotaGb: 0.05 },
        snippets: []
      }
    },
    deploy: {
      schemaVersion: "deploy-blueprint/v1",
      layer: 0,
      meta: { scrubberVersion: "1.0.0", egressMode: "redacted", untrusted: true },
      payload: {
        parametersFilePath: "parameters/demo-eus2.parameters.json",
        cloudEnvironment: "commercial",
        validationStatus: "passed",
        monthlyEstimateUsd: 0
      }
    },
    benchmark: {
      schemaVersion: "benchmark-optimize/v1",
      layer: 0,
      meta: { scrubberVersion: "1.0.0", egressMode: "redacted", untrusted: true },
      payload: {
        curveMode: "paired-ab",
        source: "synthetic",
        verdict: "inconclusive",
        completionRate: 1.0,
        timeoutRate: 0.0,
        costSettled: true
      }
    },
    placement: (global.AVD_BUDDY_FIXTURES && (global.AVD_BUDDY_FIXTURES.DEMO_WORKLOAD_PLACEMENT || global.AVD_BUDDY_FIXTURES.workloadPlacement)) || null
  };

  const ADOPTER_THEME_KEY = "avd-ops-adopter-theme";
  const VALID_PALETTES = new Set(["teal", "cobalt", "slate", "forest", "amber"]);
  const VALID_FONTS = new Set(["grotesk-inter", "grotesk-plex", "system-sans", "editorial-serif", "grotesk-sans"]);
  const DEFAULT_HOSTED_ZONE_A_BASE = "https://avd-ops.app/";
  const STATIC_LEARN_ALLOWLIST = new Set([
    "https://learn.microsoft.com/azure/virtual-desktop/azure-local-overview",
    "https://learn.microsoft.com/azure/virtual-desktop/hybrid-overview",
    "https://learn.microsoft.com/azure/virtual-desktop/deploy-azure-virtual-desktop-hybrid",
    "https://learn.microsoft.com/azure/virtual-desktop/licensing",
    "https://learn.microsoft.com/azure/azure-local/concepts/billing",
    "https://learn.microsoft.com/azure/azure-local/manage/disconnected-operations-overview",
    "https://learn.microsoft.com/azure/azure-arc/servers/overview"
  ]);
  const PLACEMENT_LABELS = {
    "azure": "Azure",
    "azure-local": "Azure Local",
    "avd-hybrid": "AVD Hybrid",
    "mixed": "Mixed"
  };
  const SVG_NS = "http://www.w3.org/2000/svg";
  const CENTER_ATTENTION_CODES = new Set([
    "kill_switch_active",
    "needs_you_out_of_band",
    "stalled_specialist",
    "tool_timeout",
    "budget_cap_hit",
    "c26_cloud_blocked"
  ]);
  const MISSION_ONLY_ATTENTION_CODES = new Set([
    "f5_empty_retrieval",
    "unconfirmed_claims",
    "provider_failover",
    "replay_truncated"
  ]);
  const THREAD_STATUS_ORDER = { blocked: 0, active: 1, verifying: 2, done: 3 };
  const PLANE_KEYS = ["azure", "avd", "entra", "intune", "m365", "power-platform"];
  const PLANE_LABELS = {
    "azure": "Azure",
    "avd": "AVD",
    "entra": "Entra",
    "intune": "Intune",
    "m365": "M365",
    "power-platform": "PAC"
  };
  const ACTION_PLANE_MAP = {
    "entra.user.revoke-sessions": "entra",
    "entra.group.member-change": "entra",
    "intune.device.sync": "intune",
    "m365.user.license-change": "m365",
    "avd.host.toggle-drain": "avd",
    "azure.vm.deallocate": "azure",
    "pac.env.toggle-admin-mode": "power-platform"
  };
  const VALID_CLOUDS = new Set(["commercial", "usgov-gcc", "usgov-gcchigh", "usgov-dod"]);
  const L2_LIGHT_ACTIONS = new Set(["intune.device.sync", "avd.host.toggle-drain"]);
  const DUAL_TARGET_VERBS = {
    "entra.group.member-change": ["add", "remove"],
    "m365.user.license-change": ["assign", "unassign"]
  };
  const ENTITY_SEARCH_DEBOUNCE_MS = 300;
  const ENTITY_SEARCH_TIMEOUT_MS = 4000;
  const ENTITY_SEARCH_TOP = 25;
  const ENTITY_SEARCH_MAX_PAGES = 2;
  const ALLOWED_ARTIFACT_TABS = new Set(["posture", "entity", "mission", "plan", "evidence", "deploy", "benchmark", "placement"]);
  const SAFE_ID_RE = /^[A-Za-z0-9_.:@-]{1,96}$/;
  const BIDI_CTRL_RE = /[\u0000-\u001F\u007F\u200E\u200F\u202A-\u202E\u2066-\u2069]/;
  const PLAN_HASH64_RE = /^[0-9a-f]{64}$/;
  const CLAIM_LABELS = {
    supported: "Supported",
    citation_verified: "Citation verified",
    unsupported: "Unsupported",
    unchecked: "Unchecked"
  };
  const OVERSIGHT_FACTORS = [
    ["reversibility", "Reversibility"],
    ["blastRadius", "Blast radius"],
    ["securityAndIdentity", "Security & identity"],
    ["cost", "Cost"],
    ["userImpact", "User impact"],
    ["confidence", "Confidence"],
    ["novelty", "Novelty"]
  ];
  const SPECIALIST_SHORT = {
    "readiness": "Readiness",
    "deploy": "Deploy",
    "hosts-and-cloudpcs": "Hosts",
    "intune-policy": "Intune",
    "images-and-apps": "Images",
    "users-and-access": "Access",
    "cost-and-licensing": "Cost"
  };

  function createLookupMap() {
    if (typeof Map === "function") return new Map();
    return {
      _d: Object.create(null),
      get(k) { return this._d[k]; },
      set(k, v) { this._d[k] = v; },
      has(k) { return Object.prototype.hasOwnProperty.call(this._d, k); },
      clear() { this._d = Object.create(null); }
    };
  }

  let runtimeTier = "demo";
  let isUnauthenticated = false;
  let isStaticDemo = false;
  let hostedStaticBaseUrl = DEFAULT_HOSTED_ZONE_A_BASE;
  let missionEnabled = true;
  let placementEnabled = true;
  let currentMissionEnv = null;
  let currentPlacementEnv = null;
  let currentPostureEnv = null;
  let currentInboxItems = [];
  let currentInboxStatus = "ok";
  let currentEntity360 = null;
  let currentEntityResourcePath = "";
  let currentEntityDisplayLabel = "";
  let currentPlanEnv = null;
  let selectedPlane = "all";
  let localCsrfToken = "";
  let localExchangePromise = null;
  let pendingDeepLinkPlanHash = "";
  let activeProfile = {
    profileId: "demo-commercial",
    label: "Contoso Commercial",
    cloud: "commercial",
    badgeColorToken: "commercial"
  };
  let localProfiles = [];
  let searchDebounceTimer = null;
  let searchAbortController = null;
  let activeTab = "posture";
  let traceDrawerEl = null;
  let lastHighlightedEl = null;
  const traceBySeq = createLookupMap();
  const traceByRefId = createLookupMap();
  const evidenceByRefId = createLookupMap();

  function safeStaticBaseUrl(rawUrl) {
    try {
      const u = new URL(String(rawUrl || ""));
      if (u.protocol !== "https:" || u.username || u.password || u.port) return DEFAULT_HOSTED_ZONE_A_BASE;
      const href = u.origin + u.pathname;
      return href.endsWith("/") ? href : href + "/";
    } catch (_err) {
      return DEFAULT_HOSTED_ZONE_A_BASE;
    }
  }

  function resolveZoneAHref(subpath) {
    const clean = String(subpath || "").replace(/^\/+/, "");
    if (runtimeTier === "hosted") {
      return hostedStaticBaseUrl + clean;
    }
    if (runtimeTier === "demo") {
      const mapped = clean === "assess/" ? "intake/" : clean;
      return hostedStaticBaseUrl + mapped;
    }
    return clean;
  }

  function readAdopterTheme() {
    try {
      const raw = window.localStorage.getItem(ADOPTER_THEME_KEY);
      if (!raw) return { presetId: "teal", fontId: "grotesk-inter" };
      const parsed = JSON.parse(raw);
      return {
        presetId: parsed && VALID_PALETTES.has(parsed.presetId) ? parsed.presetId : "teal",
        fontId: parsed && VALID_FONTS.has(parsed.fontId) ? parsed.fontId : "grotesk-inter"
      };
    } catch (_err) {
      return { presetId: "teal", fontId: "grotesk-inter" };
    }
  }

  function applyAdopterTheme(cfg) {
    if (typeof document === "undefined" || !document.documentElement) return;
    const root = document.documentElement;
    if (cfg.presetId && cfg.presetId !== "teal") root.setAttribute("data-palette", cfg.presetId);
    else root.removeAttribute("data-palette");
    if (cfg.fontId && cfg.fontId !== "grotesk-inter") root.setAttribute("data-font", cfg.fontId);
    else root.removeAttribute("data-font");
  }

  function wireAdopterTheme() {
    const current = readAdopterTheme();
    applyAdopterTheme(current);
    const paletteSel = document.getElementById("setting-palette");
    const fontSel = document.getElementById("setting-font");
    if (paletteSel) paletteSel.value = current.presetId;
    if (fontSel) fontSel.value = current.fontId;

    function persist() {
      const next = {
        presetId: paletteSel && VALID_PALETTES.has(paletteSel.value) ? paletteSel.value : "teal",
        fontId: fontSel && VALID_FONTS.has(fontSel.value) ? fontSel.value : "grotesk-inter"
      };
      applyAdopterTheme(next);
      try {
        window.localStorage.setItem(ADOPTER_THEME_KEY, JSON.stringify(next));
      } catch (_err) {
      }
    }

    if (paletteSel) paletteSel.addEventListener("change", persist);
    if (fontSel) fontSel.addEventListener("change", persist);
  }

  function el(tag, className, text) {
    const node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined && text !== null) node.textContent = String(text);
    return node;
  }

  function safeApprovalHref(rawUrl) {
    try {
      const u = new URL(String(rawUrl || ""));
      if (u.protocol !== "https:" || u.hostname !== "github.com" || u.username || u.password || u.port) return null;
      if (u.pathname.includes("%2f") || u.pathname.includes("%2F")) return null;
      if (!u.pathname.startsWith("/avd-ops/")) return null;
      return u.toString();
    } catch (_err) {
      return null;
    }
  }

  function safeLearnHref(rawUrl) {
    try {
      const u = new URL(String(rawUrl || ""));
      if (u.protocol !== "https:" || u.username || u.password || u.port) return null;
      if (u.hostname !== "learn.microsoft.com" || u.search || u.hash) return null;
      const href = u.toString();
      return STATIC_LEARN_ALLOWLIST.has(href) ? href : null;
    } catch (_err) {
      return null;
    }
  }

  function isLocalHost() {
    const h = (typeof window !== "undefined" && window.location && typeof window.location.hostname === "string"
      ? window.location.hostname : "").toLowerCase();
    return h === "127.0.0.1";
  }

  function isExplicitSimQuery() {
    try {
      const sp = new URLSearchParams((typeof window !== "undefined" && window.location && window.location.search) || "");
      return sp.get("sim") === "1" || sp.get("demo") === "1";
    } catch (_err) {
      return false;
    }
  }

  function extractUuid(val) {
    const m = String(val || "").match(/([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})/i);
    return m ? m[1].toLowerCase() : "";
  }

  function isLocalExecuteAllowed() {
    return runtimeTier === "local" && isLocalHost() && !isExplicitSimQuery();
  }

  function extractPlanHashFromHash(rawHash) {
    const s = String(rawHash || "");
    const m = s.match(/#\/?plan\/([0-9a-f]{64})/i) || s.match(/[&#?]plan=([0-9a-f]{64})/i);
    return m ? m[1].toLowerCase() : "";
  }

  function renderProfileBadge() {
    const badge = document.getElementById("wb-env-badge");
    if (!badge) return;
    const cloud = VALID_CLOUDS.has(activeProfile.cloud) ? activeProfile.cloud : "commercial";
    const pid = activeProfile.profileId || "demo-commercial";
    badge.textContent = pid + " · " + cloud;
    badge.setAttribute("data-cloud", cloud);
    badge.setAttribute("title", "Profile: " + (activeProfile.label || pid) + " (" + cloud + ")");
  }

  function syncProfileSwitcher() {
    const sel = document.getElementById("wb-profile-select");
    if (!sel) return;
    if (!isLocalExecuteAllowed()) {
      sel.hidden = true;
      return;
    }
    sel.replaceChildren();
    const list = localProfiles.length ? localProfiles : [activeProfile];
    for (const prof of list) {
      if (!prof || !prof.profileId) continue;
      const opt = el("option", "", (prof.label || prof.profileId) + " (" + (prof.cloud || "commercial") + ")");
      opt.value = prof.profileId;
      sel.appendChild(opt);
    }
    sel.value = activeProfile.profileId || (list[0] && list[0].profileId) || "";
    sel.hidden = false;
  }

  async function loadLocalSessionAndProfiles() {
    if (!isLocalExecuteAllowed()) return;
    try {
      const [sRes, pRes] = await Promise.all([
        fetch("/api/local/session", { headers: { Accept: "application/json" }, cache: "no-store" }),
        fetch("/api/local/profiles", { headers: { Accept: "application/json" }, cache: "no-store" })
      ]);
      if (sRes && sRes.ok) {
        const sData = await sRes.json().catch(() => null);
        if (sData && sData.activeProfile) activeProfile = sData.activeProfile;
        else if (sData && sData.profileId) activeProfile = sData;
      }
      if (pRes && pRes.ok) {
        const pData = await pRes.json().catch(() => null);
        const items = Array.isArray(pData) ? pData : (pData && Array.isArray(pData.profiles) ? pData.profiles : []);
        if (items.length) localProfiles = items;
        const active = items.find((x) => x && x.active);
        if (active) activeProfile = active;
      }
    } catch (_err) {
    }
    renderProfileBadge();
    syncProfileSwitcher();
  }

  function setPlaneFilter(plane) {
    selectedPlane = plane === "all" || PLANE_KEYS.includes(plane) ? plane : "all";
    document.querySelectorAll(".wb-plane-pill").forEach((btn) => {
      const p = btn.getAttribute("data-plane") || "all";
      btn.setAttribute("aria-pressed", p === selectedPlane ? "true" : "false");
    });
    renderInbox(currentInboxItems, currentInboxStatus);
    if (currentPostureEnv) renderPosture(currentPostureEnv);
    if (currentEntity360) renderEntity360(currentEntity360);
  }

  function copyTextWithFeedback(text, btn, defaultLabel) {
    const val = String(text || "");
    if (!val) return;
    if (typeof navigator !== "undefined" && navigator.clipboard && typeof navigator.clipboard.writeText === "function") {
      navigator.clipboard.writeText(val).catch(() => {});
    }
    if (btn) {
      btn.textContent = "Copied F1 CLI";
      setTimeout(() => { btn.textContent = defaultLabel; }, 1500);
    }
  }

  function getF1CliBackup(actionId, entity) {
    const fx = global.AVD_BUDDY_FIXTURES;
    if (entity && entity.cliBackups && entity.cliBackups[actionId]) {
      const b = entity.cliBackups[actionId];
      if (typeof b === "string" && b.trim()) return b;
      if (b && typeof b === "object" && typeof b.command === "string" && b.command.trim()) return b.command;
    }
    if (fx && fx.ACTION_META && fx.ACTION_META[actionId] && fx.ACTION_META[actionId].cli) {
      return fx.ACTION_META[actionId].cli;
    }
    return "avd-workbench f1 --action " + String(actionId || "avd.host.toggle-drain") + " --cloud " + String((entity && entity.cloud) || activeProfile.cloud || "commercial");
  }

  function waitAbortable(ms, signal) {
    return new Promise((resolve, reject) => {
      if (signal && signal.aborted) return reject(new Error("aborted"));
      const tid = setTimeout(() => {
        if (signal && typeof signal.removeEventListener === "function") signal.removeEventListener("abort", onAbort);
        resolve();
      }, ms);
      function onAbort() {
        clearTimeout(tid);
        reject(new Error("aborted"));
      }
      if (signal && typeof signal.addEventListener === "function") {
        signal.addEventListener("abort", onAbort, { once: true });
      }
    });
  }

  async function fetchWithTimeoutAnd429(url, opts, outerSignal, onRetryNotice) {
    let attempts = 0;
    while (attempts < 2) {
      attempts += 1;
      const ctrl = typeof AbortController === "function" ? new AbortController() : null;
      let timedOut = false;
      const tid = ctrl ? setTimeout(() => { timedOut = true; ctrl.abort(); }, ENTITY_SEARCH_TIMEOUT_MS) : null;
      const onOuterAbort = () => { if (ctrl) ctrl.abort(); };
      if (outerSignal && typeof outerSignal.addEventListener === "function") {
        if (outerSignal.aborted) {
          if (tid) clearTimeout(tid);
          throw new Error("aborted");
        }
        outerSignal.addEventListener("abort", onOuterAbort, { once: true });
      }
      try {
        const res = await fetch(url, Object.assign({}, opts || {}, ctrl ? { signal: ctrl.signal } : {}));
        if (tid) clearTimeout(tid);
        if (outerSignal && typeof outerSignal.removeEventListener === "function") outerSignal.removeEventListener("abort", onOuterAbort);
        if (res.status === 429 && attempts < 2) {
          const raRaw = res.headers && typeof res.headers.get === "function" ? res.headers.get("retry-after") : "";
          const raSec = parseInt(String(raRaw || ""), 10);
          const delayMs = Number.isFinite(raSec) && raSec > 0 ? Math.min(10000, Math.max(500, raSec * 1000)) : 1500;
          if (typeof onRetryNotice === "function") onRetryNotice(delayMs);
          await waitAbortable(delayMs, outerSignal);
          continue;
        }
        return res;
      } catch (err) {
        if (tid) clearTimeout(tid);
        if (outerSignal && typeof outerSignal.removeEventListener === "function") outerSignal.removeEventListener("abort", onOuterAbort);
        if (timedOut) {
          const toErr = new Error("timeout");
          toErr.isPlaneTimeout = true;
          throw toErr;
        }
        throw err;
      }
    }
    throw new Error("rate-limited");
  }

  function renderSixPlaneGrid(root, postureDoc) {
    if (!postureDoc || !postureDoc.planes || Array.isArray(postureDoc.planes)) return;
    const keys = selectedPlane === "all" ? PLANE_KEYS : [selectedPlane];
    root.appendChild(el("h3", "wb-art-h", "Six-plane posture (" + String(postureDoc.cloud || activeProfile.cloud || "commercial") + ")"));
    const grid = el("div", "wb-plane-grid");
    for (const key of keys) {
      const entry = postureDoc.planes[key] || { status: "disabled", gapCount: 0, summaryCounters: {} };
      const card = el("div", "wb-plane-card");
      const head = el("div", "wb-plane-head");
      head.appendChild(el("strong", "", PLANE_LABELS[key] || key));
      const st = String(entry.status || "ok");
      head.appendChild(el("span", "wb-plane-status wb-plane-status--" + st, st));
      card.appendChild(head);
      card.appendChild(el("span", "wb-art-meta", "Gaps: " + String(Number(entry.gapCount) || 0)));
      const counters = entry.summaryCounters && typeof entry.summaryCounters === "object"
        ? Object.entries(entry.summaryCounters).map(([k, v]) => k + ": " + String(v)).join(" · ")
        : "";
      if (counters) card.appendChild(el("span", "wb-art-sub", counters));
      if (entry.degradedReason) card.appendChild(el("span", "wb-art-sub", String(entry.degradedReason)));
      grid.appendChild(card);
    }
    root.appendChild(grid);
  }

  function renderUtcmAndFederationCards(root, cloudId) {
    const fx = global.AVD_BUDDY_FIXTURES || {};
    const gov = typeof cloudId === "string" && cloudId.startsWith("usgov");
    const u = fx.DEMO_UTCM_DRIFTS && fx.DEMO_UTCM_DRIFTS[gov ? "usgov" : "commercial"];
    if (u) {
      root.appendChild(el("h3", "wb-art-h", "UTCM drift"));
      const c = el("div", "wb-art-card wb-utcm-card");
      if (u.status === "unsupported-cloud") c.appendChild(el("span", "wb-status-pill wb-status-unsupported", "Unsupported in sovereign cloud"));
      else {
        const b = u.byPlane || {};
        c.appendChild(el("p", "wb-art-sub", (Number(u.activeCount) || 0) + " active · Entra " + (Number(b.entra) || 0) + " · Intune " + (Number(b.intune) || 0) + " · M365 " + (Number(b.m365) || 0)));
      }
      root.appendChild(c);
    }
    const f = fx.DEMO_FEDERATION_CATALOG;
    if (f && Array.isArray(f.servers)) {
      root.appendChild(el("h3", "wb-art-h", "Federated MCP"));
      const ul = el("ul", "wb-art-list wb-fed-list");
      for (const s of f.servers) ul.appendChild(el("li", "wb-art-row", s.serverId + " ==" + s.pinnedVersion + " · " + ((gov && s.requiresCommercialOptIn) ? "unsupported-cloud" : s.status)));
      root.appendChild(ul);
    }
    const c = el("div", "wb-clickops-slot"); root.appendChild(c);
    _lz("clickops.js?v=1", "AVD_WORKBENCH_CLICKOPS", "sha384-85zYuLdDvDhu7B9EMFJfllAzClqpuBrARg5FMvLYaV6xVJRSjdPQm+QzFTA0BqDC")
      .then((m) => m && m.mount(c, { isLocalExecuteAllowed: isLocalExecuteAllowed(), cloud: cloudId || "commercial", getCsrfToken: () => localCsrfToken }));
  }
  const _lzC = {};
  function _lz(src, g, sri) {
    if (global[g]) return Promise.resolve(global[g]);
    return _lzC[src] || (_lzC[src] = new Promise((r) => {
      const s = typeof document !== "undefined" && document.head && document.createElement("script");
      if (!s) return r(null);
      s.src = src; s.defer = true;
      if (sri) { s.crossOrigin = "anonymous"; s.integrity = sri; }
      s.addEventListener("load", () => r(global[g] || null), { once: true });
      s.addEventListener("error", () => { delete _lzC[src]; r(null); }, { once: true });
      document.head.appendChild(s);
    }));
  }

  function renderPosture(env) {
    const root = document.getElementById("wb-posture-body");
    if (!root) return;
    if (env && typeof env.runtimeTier === "string" && env.runtimeTier) {
      runtimeTier = env.runtimeTier;
    }
    currentPostureEnv = env || null;
    root.replaceChildren();
    const p = (env && env.payload) ? env.payload : (env || {});
    if (p && p.planes && !Array.isArray(p.planes)) {
      const pCloud = String(p.cloud || activeProfile.cloud);
      root.appendChild(el("p", "wb-art-meta", "Layer 0 · five-plane-posture/v1 · profile: " + String(p.profileId || activeProfile.profileId) + " · cloud: " + pCloud));
      renderSixPlaneGrid(root, p);
      renderUtcmAndFederationCards(root, pCloud);
      return;
    }
    root.appendChild(el("p", "wb-art-meta", "Layer 0 · " + ((env && env.schemaVersion) || "estate-posture/v1") + " · redacted: " + String(Boolean(env && env.redacted))));
    if (global.AVD_BUDDY_FIXTURES && global.AVD_BUDDY_FIXTURES.DEMO_FIVE_PLANE_POSTURE) {
      renderSixPlaneGrid(root, global.AVD_BUDDY_FIXTURES.DEMO_FIVE_PLANE_POSTURE);
    }
    renderUtcmAndFederationCards(root, activeProfile && activeProfile.cloud);

    const showAvd = selectedPlane === "all" || selectedPlane === "avd";
    const showAzure = selectedPlane === "all" || selectedPlane === "azure";
    let hasHybridPool = false;
    if (showAvd) {
      const poolHead = el("h3", "wb-art-h", "Host pools (" + String(p.poolCount || 0) + " post-exclusion)");
      root.appendChild(poolHead);
      const poolList = el("ul", "wb-art-list");
      for (const pool of p.poolSummaries || []) {
        const row = el("li", "wb-art-row");
        row.appendChild(document.createTextNode(
          String(pool.poolRef || "pool-unknown") + " · " + String(pool.healthyCount ?? 0) + "/" + String(pool.hostCount ?? 0) + " healthy · " + String(pool.activeSessions ?? 0) + " sessions"
        ));
        if (pool && typeof pool.hostPlacement === "string" && Object.prototype.hasOwnProperty.call(PLACEMENT_LABELS, pool.hostPlacement)) {
          row.appendChild(document.createTextNode(" "));
          row.appendChild(el("span", "wb-placement-badge", PLACEMENT_LABELS[pool.hostPlacement]));
          if (pool.hostPlacement === "avd-hybrid") {
            hasHybridPool = true;
          }
        }
        poolList.appendChild(row);
      }
      root.appendChild(poolList);
    }

    if (showAzure && p.azureLocal && typeof p.azureLocal === "object" && !Array.isArray(p.azureLocal)) {
      root.appendChild(el("h3", "wb-art-h", "Azure Local & Arc posture"));
      const azCard = el("div", "wb-art-card");
      const al = p.azureLocal;
      azCard.appendChild(el("div", "wb-art-sub", "Clusters: " + String(Number(al.clusters) || 0) + " (23H2+: " + String(Number(al.clustersRegistered23h2Plus) || 0) + ")"));
      azCard.appendChild(el("div", "wb-art-sub", "Custom locations: " + String(Number(al.customLocations) || 0) + " · VM instances: " + String(Number(al.vmInstances) || 0)));
      azCard.appendChild(el("div", "wb-art-sub", "Connected Machine agent connected: " + String(Number(al.connectedMachineAgentConnected) || 0)));
      root.appendChild(azCard);
    }

    if (showAvd && (p.hybridIdleSpendWarning === true || hasHybridPool)) {
      const warnCard = el("div", "wb-art-card wb-caution-card");
      warnCard.appendChild(el("strong", "", "AVD Hybrid idle-spend warning"));
      warnCard.appendChild(el("div", "wb-art-sub", "External hypervisor/cloud schedules own 24/7 idle-cost control on avd-hybrid pools (AVD Autoscale and Start VM on Connect are ignored)."));
      root.appendChild(warnCard);
    }

    if (showAvd) {
      const l1Head = el("h3", "wb-art-h", "L1 quarantines — read-only (" + String(p.quarantineCount || 0) + ")");
      root.appendChild(l1Head);
      for (const q of p.activeL1Quarantines || []) {
        const card = el("div", "wb-art-card wb-caution-card");
        card.appendChild(el("strong", "", q.hostRef + " (alert-only observer)"));
        const mins = Math.ceil((Number(q.revertCountdownSeconds) || 0) / 60);
        card.appendChild(el("div", "wb-art-sub", "Auto-revert countdown: " + mins + "m"));
        card.appendChild(el("div", "wb-art-sub", "Autoscale double-billing check: " + (q.autoscaleDoubleBillingRisk ? "active" : "clear")));
        root.appendChild(card);
      }
    }

    if (showAzure) {
      const meters = p.logAnalyticsMeters || {};
      root.appendChild(el("h3", "wb-art-h", "Log Analytics meters"));
      const mCard = el("div", "wb-art-card");
      mCard.appendChild(el("div", "wb-art-sub", "Daily Analytics quota: " + String(meters.dailyQuotaGb ?? 0.05) + " GB"));
      mCard.appendChild(el("div", "wb-art-sub", "Billing Account PAYG: " + String(meters.billingAccountPaygGb ?? "unknown")));
      mCard.appendChild(el("div", "wb-art-sub", "Paid scan GB: " + String(meters.paidScanGb ?? 0)));
      root.appendChild(mCard);
    }

    root.appendChild(el("h3", "wb-art-h", "Assess & status tools (Zone A)"));
    const assessLink = el("a", "cta ghost wb-route-link", "Open Assessment portal");
    assessLink.setAttribute("href", resolveZoneAHref("assess/"));
    if (runtimeTier === "hosted") {
      assessLink.target = "_blank";
      assessLink.rel = "noopener noreferrer";
    }
    root.appendChild(assessLink);

    const statusLink = el("a", "cta ghost wb-route-link", "Open Estate status dashboard");
    statusLink.setAttribute("href", resolveZoneAHref("status/"));
    if (runtimeTier === "hosted") {
      statusLink.target = "_blank";
      statusLink.rel = "noopener noreferrer";
    }
    root.appendChild(statusLink);
  }

  function svgEl(tag, attrs, text) {
    const node = document.createElementNS(SVG_NS, tag);
    if (attrs) {
      for (const key of Object.keys(attrs)) {
        node.setAttribute(key, String(attrs[key]));
      }
    }
    if (text !== undefined && text !== null) node.textContent = String(text);
    return node;
  }

  function appendDevId(parent, code) {
    parent.appendChild(document.createTextNode(" "));
    parent.appendChild(el("span", "dev-id", "(" + code + ")"));
  }

  function validateSteerId(rawId) {
    if (typeof rawId !== "string") return null;
    if (!rawId || rawId.length > 96) return null;
    if (rawId.indexOf("/") !== -1 || rawId.indexOf("\\") !== -1) return null;
    if (BIDI_CTRL_RE.test(rawId)) return null;
    if (!SAFE_ID_RE.test(rawId)) return null;
    return rawId;
  }

  function prefillComposerDraft(action, targetType, rawId) {
    const safeId = validateSteerId(rawId);
    if (!safeId) return false;
    const prefix = targetType === "plan"
      ? (safeId.startsWith("plan-") ? "" : "plan-")
      : (targetType === "seq" ? (safeId.startsWith("seq-") ? "" : "seq-") : "");
    const token = "@" + prefix + safeId;
    let draft = "";
    if (action === "challenge") {
      draft = "/redteam " + token + " check rollback preconditions";
    } else if (action === "explain") {
      draft = "Explain why " + token;
    } else {
      draft = "Ask about " + token;
    }
    const input = document.getElementById("composer-input");
    if (!input) return false;
    input.value = draft;
    if (typeof input.focus === "function") input.focus();
    return true;
  }

  function makeSteerBar(targetType, rawId) {
    const safeId = validateSteerId(rawId);
    if (!safeId) return null;
    const bar = el("div", "wb-steer-bar");
    bar.setAttribute("role", "group");
    bar.setAttribute("aria-label", "Draft steering prompts");
    const defs = [
      ["ask", "Ask about this"],
      ["challenge", "Challenge"],
      ["explain", "Explain why"]
    ];
    for (const pair of defs) {
      const btn = el("button", "wb-steer-btn", pair[1]);
      btn.type = "button";
      btn.addEventListener("click", () => {
        prefillComposerDraft(pair[0], targetType, safeId);
      });
      bar.appendChild(btn);
    }
    return bar;
  }

  function highlightNode(node) {
    if (lastHighlightedEl && lastHighlightedEl.classList) {
      lastHighlightedEl.classList.remove("wb-cite-highlight");
    }
    if (!node) return;
    lastHighlightedEl = node;
    if (node.classList) node.classList.add("wb-cite-highlight");
    if (typeof node.scrollIntoView === "function") {
      node.scrollIntoView({ behavior: "smooth", block: "center" });
    }
  }

  function jumpToCitation(rawRef) {
    const key = validateSteerId(String(rawRef || ""));
    if (!key) return false;
    if (evidenceByRefId.has(key)) {
      pendingHighlightRef = key;
      selectTab("evidence", { openPane: true });
      highlightNode(evidenceByRefId.get(key));
      return true;
    }
    if (missionEnabled && (traceByRefId.has(key) || traceBySeq.has(key))) {
      pendingHighlightRef = key;
      selectTab("mission", { openPane: true });
      if (traceDrawerEl) traceDrawerEl.open = true;
      highlightNode(traceByRefId.has(key) ? traceByRefId.get(key) : traceBySeq.get(key));
      return true;
    }
    return false;
  }

  function buildSpecialistFlowSvg(specialists, claimCounts) {
    const specs = Array.isArray(specialists) ? specialists.slice(0, 7) : [];
    const counts = claimCounts || {};
    const totalIssues = (Number(counts.unsupported) || 0) + (Number(counts.unchecked) || 0);
    const labelSummary = "Mission flow: Coordinator to " + String(specs.length) + " specialist(s) to Claim Check";
    const svg = svgEl("svg", {
      role: "img",
      viewBox: "0 0 360 96",
      class: "wb-flow-svg",
      "aria-label": labelSummary
    });
    svg.appendChild(svgEl("title", null, labelSummary));

    const coordX = 6;
    const coordY = 30;
    const coordW = 72;
    const coordH = 36;
    const claimX = 282;
    const claimY = 30;
    const claimW = 72;
    const claimH = 36;
    const specX = 122;
    const specW = 116;

    const count = specs.length || 1;
    const gap = count > 4 ? 2 : 4;
    const availH = 88 - gap * (count - 1);
    const nodeH = Math.max(11, Math.min(26, Math.floor(availH / count)));
    const totalH = count * nodeH + (count - 1) * gap;
    const startY = Math.floor((96 - totalH) / 2);

    const nodesGroup = svgEl("g");
    const edgesGroup = svgEl("g");
    svg.appendChild(edgesGroup);
    svg.appendChild(nodesGroup);

    if (specs.length === 0) {
      edgesGroup.appendChild(svgEl("line", {
        x1: coordX + coordW, y1: 48, x2: claimX, y2: 48, class: "wb-flow-edge"
      }));
    } else {
      for (let i = 0; i < specs.length; i += 1) {
        const sp = specs[i] || {};
        const status = typeof sp.status === "string" ? sp.status : "queued";
        const y = startY + i * (nodeH + gap);
        const cy = y + Math.floor(nodeH / 2);
        edgesGroup.appendChild(svgEl("line", {
          x1: coordX + coordW, y1: 48, x2: specX, y2: cy, class: "wb-flow-edge"
        }));
        edgesGroup.appendChild(svgEl("line", {
          x1: specX + specW, y1: cy, x2: claimX, y2: 48, class: "wb-flow-edge"
        }));
        const g = svgEl("g", { class: "wb-flow-node wb-flow-node--" + status });
        g.appendChild(svgEl("rect", { x: specX, y: y, width: specW, height: nodeH, rx: 4 }));
        const shortName = SPECIALIST_SHORT[sp.id] || String(sp.id || "spec");
        const statusLabels = {
          queued: "WAIT",
          running: "RUN",
          verifying: "CHECK",
          done: "DONE",
          failed: "FAIL",
          skipped: "SKIP"
        };
        const statusTag = statusLabels[status] || status.toUpperCase().slice(0, 5);
        g.appendChild(svgEl("text", {
          x: specX + 6,
          y: cy + 3,
          class: "wb-flow-label"
        }, shortName + " · " + statusTag));
        nodesGroup.appendChild(g);
      }
    }

    const coordG = svgEl("g", { class: "wb-flow-node wb-flow-node--done" });
    coordG.appendChild(svgEl("rect", { x: coordX, y: coordY, width: coordW, height: coordH, rx: 5 }));
    coordG.appendChild(svgEl("text", { x: coordX + 36, y: coordY + 16, "text-anchor": "middle", class: "wb-flow-label" }, "Coord."));
    coordG.appendChild(svgEl("text", { x: coordX + 36, y: coordY + 28, "text-anchor": "middle", class: "wb-flow-label" }, "OK"));
    nodesGroup.appendChild(coordG);

    const claimClass = totalIssues > 0 ? "wb-flow-node wb-flow-node--verifying" : "wb-flow-node wb-flow-node--done";
    const claimG = svgEl("g", { class: claimClass });
    claimG.appendChild(svgEl("rect", { x: claimX, y: claimY, width: claimW, height: claimH, rx: 5 }));
    claimG.appendChild(svgEl("text", { x: claimX + 36, y: claimY + 16, "text-anchor": "middle", class: "wb-flow-label" }, "Claims"));
    claimG.appendChild(svgEl("text", {
      x: claimX + 36,
      y: claimY + 28,
      "text-anchor": "middle",
      class: "wb-flow-label"
    }, totalIssues > 0 ? String(totalIssues) + " OPEN" : "CLEAR"));
    nodesGroup.appendChild(claimG);

    return svg;
  }

  function formatUsdOrNA(val) {
    if (val === null || val === undefined || typeof val !== "number" || !Number.isFinite(val)) return "n/a";
    return "$" + val.toFixed(2);
  }

  function renderMission(env) {
    const root = document.getElementById("wb-mission-body");
    if (!root) return;
    root.replaceChildren();
    traceBySeq.clear();
    traceByRefId.clear();
    traceDrawerEl = null;
    if (!missionEnabled) return;

    const p = (env && env.payload) || {};
    currentMissionEnv = env || null;

    const meta = el("p", "wb-art-meta", "Layer " + String(env && env.layer !== undefined ? env.layer : 1) + " · " + ((env && env.schemaVersion) || "mission-overview/v1") + " · read-only");
    root.appendChild(meta);

    const goal = p.goal || {};
    const threads = Array.isArray(p.threads) ? p.threads.slice() : [];
    const doneCount = threads.filter((t) => t && t.status === "done").length;
    const overviewCard = el("div", "wb-art-card wb-mission-overview");
    overviewCard.appendChild(el("strong", "wb-mission-title", String(goal.title || "Mission Overview")));
    overviewCard.appendChild(el("p", "wb-art-sub", String(goal.line || "Deterministic read-only mission summary.")));

    const progressWrap = el("div", "wb-mission-progress");
    const pct = threads.length > 0 ? Math.round((doneCount / threads.length) * 100) : 0;
    const barLabel = threads.length > 0
      ? String(doneCount) + "/" + String(threads.length) + " threads done (" + String(pct) + "%)"
      : "0 active threads (empty state)";
    progressWrap.appendChild(el("span", "wb-art-sub", barLabel));
    const meter = el("progress", "wb-mission-bar");
    meter.setAttribute("max", String(threads.length || 1));
    meter.setAttribute("value", String(doneCount));
    meter.setAttribute("aria-label", barLabel);
    progressWrap.appendChild(meter);
    overviewCard.appendChild(progressWrap);
    const placeBadge = el("button", "wb-steer-btn wb-mission-place-badge", "Open Placement & TCO");
    placeBadge.type = "button";
    placeBadge.id = "wb-mission-placement-badge";
    placeBadge.hidden = !placementEnabled;
    placeBadge.addEventListener("click", () => selectTab("placement", { openPane: true }));
    overviewCard.appendChild(placeBadge);
    root.appendChild(overviewCard);

    const closeout = p.closeout || {};
    const claimCounts = closeout.claimCounts || {};
    root.appendChild(el("h3", "wb-art-h", "Execution flow"));
    root.appendChild(buildSpecialistFlowSvg(p.specialists, claimCounts));

    const attention = Array.isArray(p.attention) ? p.attention : [];
    const missionNotes = attention.filter((a) => a && MISSION_ONLY_ATTENTION_CODES.has(a.reasonCode));
    const dropped = Number(p.droppedCount) || 0;
    if (missionNotes.length > 0 || dropped > 0) {
      const noteCard = el("div", "wb-art-card wb-caution-card");
      noteCard.appendChild(el("strong", "", "Mission notices"));
      if (dropped > 0) {
        noteCard.appendChild(el("p", "wb-art-sub", "replay_truncated: " + String(dropped) + " earlier trace event(s) evicted to stay within 32 KB."));
      }
      for (const note of missionNotes) {
        if (note.reasonCode === "replay_truncated" && dropped > 0) continue;
        noteCard.appendChild(el("p", "wb-art-sub", String(note.reasonCode) + ": " + String(note.summary || "")));
      }
      root.appendChild(noteCard);
    }

    root.appendChild(el("h3", "wb-art-h", "Outcome threads (" + String(threads.length) + ")"));
    if (threads.length === 0) {
      root.appendChild(el("p", "wb-art-sub wb-mission-empty", "No outcome threads recorded for this mission."));
    } else {
      const sortedThreads = threads
        .map((t, idx) => ({ t: t || {}, idx: idx }))
        .sort((a, b) => {
          const oa = Object.prototype.hasOwnProperty.call(THREAD_STATUS_ORDER, a.t.status) ? THREAD_STATUS_ORDER[a.t.status] : 9;
          const ob = Object.prototype.hasOwnProperty.call(THREAD_STATUS_ORDER, b.t.status) ? THREAD_STATUS_ORDER[b.t.status] : 9;
          return oa !== ob ? oa - ob : a.idx - b.idx;
        });
      const list = el("div", "wb-mission-threads");
      for (const entry of sortedThreads) {
        const th = entry.t;
        const card = el("div", "wb-art-card wb-mission-thread wb-mission-thread--" + String(th.status || "active"));
        const head = el("div", "wb-mission-thread-head");
        head.appendChild(el("strong", "", String(th.title || th.id || "Thread")));
        head.appendChild(el("span", "wb-mission-status", String(th.status || "active")));
        card.appendChild(head);
        card.appendChild(el("p", "wb-art-sub", String(th.outcome || "")));
        if (Array.isArray(th.specialists) && th.specialists.length > 0) {
          card.appendChild(el("span", "wb-art-meta", "Specialists: " + th.specialists.join(", ")));
        }
        const steer = makeSteerBar("ref", th.id);
        if (steer) card.appendChild(steer);
        list.appendChild(card);
      }
      root.appendChild(list);
    }

    const specs = Array.isArray(p.specialists) ? p.specialists : [];
    root.appendChild(el("h3", "wb-art-h", "Specialist roster (" + String(specs.length) + ")"));
    if (specs.length === 0) {
      root.appendChild(el("p", "wb-art-sub", "No specialists dispatched."));
    } else {
      const roster = el("ul", "wb-art-list wb-mission-roster");
      for (const sp of specs) {
        const steps = sp && sp.stepsUsed !== undefined ? " · steps " + String(sp.stepsUsed) : "";
        roster.appendChild(el("li", "wb-art-row", String(sp.id || "unknown") + " · " + String(sp.status || "queued") + steps));
      }
      root.appendChild(roster);
    }

    const trace = Array.isArray(p.trace) ? p.trace : [];
    const drawer = el("details", "wb-trace-drawer");
    drawer.appendChild(el("summary", "wb-trace-summary", "Trace drawer (" + String(trace.length) + " events" + (dropped > 0 ? ", " + String(dropped) + " dropped" : "") + ")"));
    if (dropped > 0) {
      drawer.appendChild(el("p", "wb-art-sub wb-caution-card", "replay_truncated: showing newest " + String(trace.length) + " event(s); " + String(dropped) + " earlier event(s) dropped."));
    }
    const traceList = el("ol", "wb-trace-list");
    for (const ev of trace) {
      if (!ev || typeof ev !== "object") continue;
      const seqStr = String(ev.seq !== undefined ? ev.seq : "");
      const row = el("li", "wb-trace-row");
      const head = el("div", "wb-trace-head");
      head.appendChild(el("span", "wb-trace-seq", "#" + seqStr));
      head.appendChild(el("strong", "wb-trace-actor", String(ev.actor || "coordinator")));
      head.appendChild(el("span", "wb-art-meta", String(ev.kind || "tool_call")));
      if (ev.claimStatus && Object.prototype.hasOwnProperty.call(CLAIM_LABELS, ev.claimStatus)) {
        head.appendChild(el("span", "wb-claim-badge wb-claim--" + ev.claimStatus, CLAIM_LABELS[ev.claimStatus]));
      }
      row.appendChild(head);
      row.appendChild(el("p", "wb-art-sub", String(ev.summary || "")));

      if (typeof ev.refId === "string" && validateSteerId(ev.refId)) {
        const refBtn = el("button", "wb-cite-pill", ev.refId);
        refBtn.type = "button";
        refBtn.addEventListener("click", () => {
          jumpToCitation(ev.refId);
        });
        row.appendChild(refBtn);
        traceByRefId.set(ev.refId, row);
      }

      const steer = makeSteerBar("seq", seqStr);
      if (steer) row.appendChild(steer);
      if (seqStr) traceBySeq.set(seqStr, row);
      traceList.appendChild(row);
    }
    drawer.appendChild(traceList);
    traceDrawerEl = drawer;
    root.appendChild(drawer);

    root.appendChild(el("h3", "wb-art-h", "Closeout summary"));
    const closeCard = el("div", "wb-art-card wb-mission-closeout");
    closeCard.appendChild(el("div", "wb-art-sub", "Status: " + String(closeout.status || "completed") + " · Cost: " + String(closeout.costStatus || "zero_deterministic")));
    closeCard.appendChild(el("div", "wb-art-sub", "Token cost: " + formatUsdOrNA(closeout.tokenCostUsd) + " · Remaining cap: " + formatUsdOrNA(closeout.bindingRemainingUsd)));
    closeCard.appendChild(el("div", "wb-art-sub", "Pending plans (out-of-band): " + String(Number(closeout.pendingPlansCount) || 0)));

    const badgeRow = el("div", "wb-claim-counts");
    const countPairs = [
      ["supported", claimCounts.supported],
      ["citation_verified", claimCounts.citationVerified],
      ["unsupported", claimCounts.unsupported],
      ["unchecked", claimCounts.unchecked]
    ];
    for (const pair of countPairs) {
      badgeRow.appendChild(el("span", "wb-claim-badge wb-claim--" + pair[0], CLAIM_LABELS[pair[0]] + ": " + String(Number(pair[1]) || 0)));
    }
    closeCard.appendChild(badgeRow);
    root.appendChild(closeCard);
  }

  function renderAttentionStrip(missionEnv) {
    const strip = document.getElementById("wb-attention-strip");
    if (!strip) return;
    strip.replaceChildren();
    if (!missionEnabled || !missionEnv || !missionEnv.payload) {
      strip.hidden = true;
      return;
    }
    const p = missionEnv.payload;
    const attention = Array.isArray(p.attention) ? p.attention : [];
    const centerAlerts = attention.filter((a) => a && CENTER_ATTENTION_CODES.has(a.reasonCode));
    const threads = Array.isArray(p.threads) ? p.threads : [];
    const specs = Array.isArray(p.specialists) ? p.specialists : [];
    const isActive = threads.some((t) => t && t.status === "active") || specs.some((s) => s && s.status === "running");

    if (!isActive && centerAlerts.length === 0) {
      strip.hidden = true;
      return;
    }
    strip.hidden = false;

    if (isActive) {
      const done = threads.filter((t) => t && t.status === "done").length;
      const progChip = el("button", "wb-attention-chip wb-attention-chip--active", "Mission active · " + String(done) + "/" + String(threads.length) + " done");
      progChip.type = "button";
      progChip.addEventListener("click", () => selectTab("mission", { openPane: true }));
      strip.appendChild(progChip);
    }

    for (const alert of centerAlerts) {
      const chip = el("button", "wb-attention-chip wb-attention-chip--" + String(alert.reasonCode), "");
      chip.type = "button";
      chip.appendChild(document.createTextNode(String(alert.summary || alert.reasonCode)));
      if (alert.reasonCode === "c26_cloud_blocked") {
        appendDevId(chip, "C26");
      }
      if (alert.reasonCode === "needs_you_out_of_band") {
        chip.addEventListener("click", () => selectTab("plan", { openPane: true }));
      } else {
        chip.addEventListener("click", () => selectTab("mission", { openPane: true }));
      }
      strip.appendChild(chip);
    }
  }

  function renderInbox(items, inboxStatus) {
    currentInboxItems = Array.isArray(items) ? items.slice() : [];
    currentInboxStatus = inboxStatus;
    const list = document.getElementById("wb-inbox-list");
    if (!list) return;
    list.replaceChildren();
    if (!Array.isArray(items) || items.length === 0 || inboxStatus === "unavailable") {
      list.appendChild(el("li", "wb-inbox-empty", "No signals loaded yet."));
      return;
    }
    let rendered = 0;
    for (const item of items) {
      if (!item || typeof item !== "object") continue;
      if (selectedPlane !== "all" && typeof item.plane === "string" && item.plane !== selectedPlane) continue;
      const rawTab = typeof item.artifactTab === "string" ? item.artifactTab : "";
      if (!ALLOWED_ARTIFACT_TABS.has(rawTab)) continue;
      if (rawTab === "mission" && !missionEnabled) continue;
      const title = typeof item.title === "string" ? item.title.trim() : "";
      if (!title) continue;
      const li = document.createElement("li");
      const btn = el("button", "wb-inbox-item", title);
      btn.type = "button";
      if (typeof item.detail === "string" && item.detail.trim()) {
        btn.setAttribute("title", item.detail.trim());
      }
      btn.addEventListener("click", () => selectTab(rawTab, { openPane: true }));
      li.appendChild(btn);
      list.appendChild(li);
      rendered += 1;
    }
    if (rendered === 0) {
      list.appendChild(el("li", "wb-inbox-empty", selectedPlane === "all" ? "No signals loaded yet." : "No signals for " + (PLANE_LABELS[selectedPlane] || selectedPlane) + "."));
    }
  }

  function buildDefaultActionParams(actionId, entity) {
    const sections = (entity && entity.planeSections) || {};
    if (actionId === "avd.host.toggle-drain") {
      const curAllow = sections.avd && sections.avd.summary && sections.avd.summary.allowNewSession;
      return { allowNewSession: typeof curAllow === "boolean" ? !curAllow : false };
    }
    if (actionId === "pac.env.toggle-admin-mode") {
      const pacSum = (sections["power-platform"] && sections["power-platform"].summary) || {};
      const curState = String(pacSum.runtimeState || "");
      const envUuid = extractUuid(pacSum.environmentId || (entity && entity.opaqueRef));
      return { environmentId: envUuid, state: curState === "AdminMode" ? "Enabled" : "AdminMode" };
    }
    if (actionId === "entra.group.member-change") {
      return {
        groupId: entity && entity.entityType === "group" ? extractUuid(entity.opaqueRef) : "",
        userId: entity && entity.entityType === "user" ? extractUuid(entity.opaqueRef) : "",
        verb: "add"
      };
    }
    if (actionId === "m365.user.license-change") {
      return {
        userId: entity && entity.entityType === "user" ? extractUuid(entity.opaqueRef) : "",
        skuId: "",
        verb: "assign"
      };
    }
    return {};
  }

  async function previewActionForEntity(actionId, entity, overrideParams, statusEl) {
    const params = overrideParams || buildDefaultActionParams(actionId, entity);
    if (isLocalExecuteAllowed()) {
      const targetRef = {
        entityType: entity.entityType,
        opaqueRef: entity.opaqueRef,
        displayLabel: entity.displayLabel || currentEntityDisplayLabel || entity.opaqueRef
      };
      const resPath = (entity && entity.resourcePath) || currentEntityResourcePath || "";
      if (resPath) targetRef.resourcePath = resPath;
      try {
        const res = await fetch("/api/local/plan", {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            "X-AVD-CSRF": localCsrfToken
          },
          body: JSON.stringify({
            actionId: actionId,
            targetRef: targetRef,
            params: params
          })
        });
        if (res.ok) {
          const planDoc = await res.json();
          renderPlan(planDoc);
          selectTab("plan", { openPane: true, skipLoad: true });
          return;
        }
        const errDoc = await res.json().catch(() => ({}));
        if (statusEl) {
          statusEl.textContent = "Preview rejected (" + String(res.status) + "): " + String(errDoc.detail || errDoc.error || "invalid-request");
        }
        return;
      } catch (_err) {
        if (statusEl) statusEl.textContent = "Local plan preview request failed.";
        return;
      }
    }
    if (global.AVD_BUDDY_FIXTURES && typeof global.AVD_BUDDY_FIXTURES.buildDemoL2Plan === "function") {
      const simPlan = global.AVD_BUDDY_FIXTURES.buildDemoL2Plan(actionId, entity);
      simPlan.params = params;
      renderPlan(simPlan);
      selectTab("plan", { openPane: true, skipLoad: true });
    }
  }

  function renderEntity360(entity) {
    const root = document.getElementById("wb-entity-body");
    if (!root) return;
    currentEntity360 = entity || null;
    if (entity && typeof entity.resourcePath === "string" && entity.resourcePath) {
      currentEntityResourcePath = entity.resourcePath;
    }
    if (entity && typeof entity.displayLabel === "string" && entity.displayLabel) {
      currentEntityDisplayLabel = entity.displayLabel;
    }
    root.replaceChildren();
    if (!entity || typeof entity !== "object") {
      root.appendChild(el("p", "wb-art-sub", "Press Ctrl+K to search users, devices, groups, VMs, or PAC environments."));
      return;
    }
    root.appendChild(el("p", "wb-art-meta", "Layer 0 · entity-360/v1 · " + String(entity.entityType || "entity") + " · " + String(entity.cloud || activeProfile.cloud || "commercial")));
    const headCard = el("div", "wb-art-card");
    headCard.appendChild(el("strong", "", String(entity.displayLabel || currentEntityDisplayLabel || entity.opaqueRef || "unknown")));
    headCard.appendChild(el("span", "wb-art-meta", "Ref: " + String(entity.opaqueRef || "") + " · Profile: " + String(entity.profileId || activeProfile.profileId)));
    if (currentEntityResourcePath) {
      headCard.appendChild(el("span", "wb-art-meta", "Resource: " + currentEntityResourcePath));
    }
    root.appendChild(headCard);

    const sections = entity.planeSections && typeof entity.planeSections === "object" ? entity.planeSections : {};
    const keys = selectedPlane === "all" ? PLANE_KEYS : [selectedPlane];
    root.appendChild(el("h3", "wb-art-h", "Correlated plane sections"));
    let secCount = 0;
    for (const k of keys) {
      const sec = sections[k];
      if (!sec) continue;
      secCount += 1;
      const card = el("div", "wb-plane-card");
      const head = el("div", "wb-plane-head");
      head.appendChild(el("strong", "", PLANE_LABELS[k] || k));
      const st = String(sec.status || "ok");
      head.appendChild(el("span", "wb-plane-status wb-plane-status--" + st, st));
      card.appendChild(head);
      if (sec.reason) card.appendChild(el("span", "wb-art-sub", String(sec.reason)));
      if (sec.summary && typeof sec.summary === "object") {
        const kv = Object.entries(sec.summary).map(([sk, sv]) => sk + ": " + String(sv)).join(" · ");
        if (kv) card.appendChild(el("span", "wb-art-sub", kv));
      }
      root.appendChild(card);
    }
    if (secCount === 0) {
      root.appendChild(el("p", "wb-art-sub", "No plane sections match the active filter."));
    }

    const actions = (Array.isArray(entity.availableActions) ? entity.availableActions : []).filter((a) =>
      selectedPlane === "all" || ACTION_PLANE_MAP[a] === selectedPlane
    );
    root.appendChild(el("h3", "wb-art-h", "0-token quick actions (" + String(actions.length) + ")"));
    if (actions.length === 0) {
      root.appendChild(el("p", "wb-art-sub", "No actions available for this plane filter."));
      return;
    }
    let idx = 0;
    for (const act of actions) {
      idx += 1;
      const card = el("div", "wb-art-card");
      card.appendChild(el("strong", "", String(act)));
      const defaults = buildDefaultActionParams(act, entity);
      const paramGetters = [];
      function addParamSelect(field, optsList, initVal) {
        const cid = "wb-p-" + String(idx) + "-" + field;
        const lbl = el("label", "wb-art-meta", field + ":");
        lbl.htmlFor = cid;
        const sel = el("select", "wb-l2-verb-select");
        sel.id = cid;
        sel.setAttribute("aria-label", act + " " + field);
        for (const [val, txt] of optsList) {
          const o = el("option", "", txt);
          o.value = val;
          sel.appendChild(o);
        }
        sel.value = String(initVal);
        card.appendChild(lbl);
        card.appendChild(sel);
        paramGetters.push([field, () => sel.value]);
      }
      function addParamInput(field, initVal, ph) {
        const cid = "wb-p-" + String(idx) + "-" + field;
        const lbl = el("label", "wb-art-meta", field + ":");
        lbl.htmlFor = cid;
        const inp = el("input", "wb-l2-confirm-input");
        inp.id = cid;
        inp.type = "text";
        inp.value = String(initVal || "");
        inp.placeholder = ph;
        inp.autocomplete = "off";
        inp.setAttribute("aria-label", act + " " + field);
        card.appendChild(lbl);
        card.appendChild(inp);
        paramGetters.push([field, () => inp.value.trim()]);
      }
      if (act === "avd.host.toggle-drain") {
        addParamSelect("allowNewSession", [["false", "false (Drain)"], ["true", "true (Allow)"]], String(defaults.allowNewSession));
      } else if (act === "pac.env.toggle-admin-mode") {
        addParamInput("environmentId", defaults.environmentId, "Environment UUID");
        addParamSelect("state", [["AdminMode", "AdminMode"], ["Enabled", "Enabled"]], defaults.state);
      } else if (act === "entra.group.member-change") {
        addParamInput("groupId", defaults.groupId, "Group UUID");
        addParamInput("userId", defaults.userId, "User UUID");
        addParamSelect("verb", [["add", "add"], ["remove", "remove"]], defaults.verb);
      } else if (act === "m365.user.license-change") {
        addParamInput("userId", defaults.userId, "User UUID");
        addParamInput("skuId", defaults.skuId, "SKU UUID");
        addParamSelect("verb", [["assign", "assign"], ["unassign", "unassign"]], defaults.verb);
      }

      const statusLine = el("span", "wb-art-sub", "");
      const row = el("div", "wb-action-row");
      const prevBtn = el("button", "wb-steer-btn", isLocalExecuteAllowed() ? "Preview Plan" : "Preview (Read-only)");
      prevBtn.type = "button";
      prevBtn.addEventListener("click", () => {
        const collected = {};
        for (const [k, getFn] of paramGetters) {
          const v = getFn();
          collected[k] = k === "allowNewSession" ? v === "true" : v;
        }
        return previewActionForEntity(act, entity, collected, statusLine);
      });
      row.appendChild(prevBtn);

      const f1Cmd = getF1CliBackup(act, entity);
      const copyBtn = el("button", "wb-steer-btn", "Copy F1 CLI backup");
      copyBtn.type = "button";
      copyBtn.addEventListener("click", () => copyTextWithFeedback(f1Cmd, copyBtn, "Copy F1 CLI backup"));
      row.appendChild(copyBtn);

      const safeRef = validateSteerId(String(entity.opaqueRef || ""));
      if (safeRef) {
        const draftBtn = el("button", "wb-steer-btn", "Draft prompt");
        draftBtn.type = "button";
        draftBtn.addEventListener("click", () => prefillComposerDraft("ask", "ref", safeRef));
        row.appendChild(draftBtn);
      }
      card.appendChild(row);
      card.appendChild(statusLine);
      root.appendChild(card);
    }
  }

  async function openEntity360(entityType, opaqueRef, resourcePath, displayLabel) {
    currentEntityResourcePath = typeof resourcePath === "string" ? resourcePath : "";
    currentEntityDisplayLabel = typeof displayLabel === "string" ? displayLabel : "";
    if (isLocalExecuteAllowed()) {
      try {
        const url = "/api/local/entity360?entityType=" + encodeURIComponent(entityType) +
          "&opaqueRef=" + encodeURIComponent(opaqueRef) +
          (currentEntityResourcePath ? "&resourcePath=" + encodeURIComponent(currentEntityResourcePath) : "");
        const res = await fetchWithTimeoutAnd429(url, { headers: { Accept: "application/json" }, cache: "no-store" });
        if (res && res.ok) {
          const doc = await res.json();
          renderEntity360(doc);
          selectTab("entity", { openPane: true, skipLoad: true });
          return;
        }
      } catch (_err) {
      }
    }
    const fx = global.AVD_BUDDY_FIXTURES;
    const hit = fx && fx.DEMO_ENTITY_360 && fx.DEMO_ENTITY_360[opaqueRef];
    if (hit) {
      renderEntity360(hit);
      selectTab("entity", { openPane: true, skipLoad: true });
    }
  }

  function renderWitnessVerdictCard(c, v) {
    c.replaceChildren();
    if (!v) return;
    const s = String(v.verdict || "error"), card = el("div", "wb-art-card wb-witness-card wb-witness-" + s);
    card.appendChild(el("strong", "", "Witness: " + s.toUpperCase() + " (" + String(v.modelFamily || "?") + ")"));
    card.appendChild(el("p", "wb-art-sub", String(v.witnessId || "") + " · Gate: " + (v.deterministicGatePassed ? "PASS" : "FAIL") + (v.rationale ? " · " + v.rationale : "")));
    const add = (a, f) => { if (Array.isArray(a) && a.length) { const ul = el("ul", "wb-art-list"); a.forEach((x) => ul.appendChild(el("li", "wb-art-row", f(x)))); card.appendChild(ul); } };
    add(v.factChecks, (x) => "[" + x.status + "] " + x.claim);
    add(v.missedRisks, (x) => "Risk: " + x);
    add(v.preconditionGaps, (x) => "Gap: " + x);
    c.appendChild(card);
  }

  function renderLocalL2Plan(root, p) {
    const target = p.targetRef || {};
    const allowExec = isLocalExecuteAllowed();
    let activeWitness = p.witnessVerdict || null;
    root.appendChild(el("p", "wb-art-meta", "Layer 0 · local-l2-plan/v1 · " + String(p.riskTier || "L2-Standard") + (allowExec ? " · Tier 1 local gate" : " · read-only preview (zero write path in UI)")));

    const card = el("div", "wb-art-card");
    card.appendChild(el("strong", "", String(p.actionId || "unknown") + " -> " + String(target.displayLabel || target.opaqueRef || "")));
    card.appendChild(el("p", "wb-art-sub", "Plan ID: " + String(p.planId || "unknown") + " · Expires: " + String(p.expiresAtUtc || "")));
    card.appendChild(el("code", "wb-hash-full", String(p.planHash64 || "")));
    root.appendChild(card);

    if (p.beforeState && typeof p.beforeState === "object") {
      root.appendChild(el("h3", "wb-art-h", "Before state"));
      const list = el("ul", "wb-art-list");
      for (const [k, v] of Object.entries(p.beforeState)) {
        list.appendChild(el("li", "wb-art-row", k + ": " + String(v)));
      }
      root.appendChild(list);
    }

    root.appendChild(el("h3", "wb-art-h", "Preconditions (unknown = blocking)"));
    const preList = el("ul", "wb-art-list");
    let hasBlocking = false;
    for (const pre of p.preconditions || []) {
      if (pre.blocking && pre.status !== "pass") hasBlocking = true;
      const mark = pre.status === "pass" ? "[x]" : (pre.status === "unknown" ? "[?]" : "[!]");
      preList.appendChild(el("li", "wb-art-row", mark + " " + String(pre.name || "") + " (" + String(pre.status || "unknown") + ") — " + String(pre.detail || "")));
    }
    root.appendChild(preList);

    const cli = (p.cliBackup && p.cliBackup.command) || getF1CliBackup(p.actionId, { cloud: p.cloud });
    root.appendChild(el("h3", "wb-art-h", "F1 CLI backup"));
    const pre = el("pre", "wb-l2-cli-box", cli);
    root.appendChild(pre);
    const copyBtn = el("button", "wb-steer-btn", "Copy F1 CLI backup");
    copyBtn.type = "button";
    copyBtn.addEventListener("click", () => copyTextWithFeedback(cli, copyBtn, "Copy F1 CLI backup"));
    root.appendChild(copyBtn);

    if (p.handoff && p.handoff.cliConfirmCommand) {
      root.appendChild(el("p", "wb-art-meta", "CLI confirm: " + String(p.handoff.cliConfirmCommand)));
    }

    const wHost = el("div", "wb-witness-host");
    const wBtn = el("button", "wb-steer-btn wb-witness-trigger", "Second Opinion (Witness)");
    wBtn.type = "button";
    root.appendChild(el("h3", "wb-art-h", "Witness gate"));
    root.appendChild(wBtn);
    root.appendChild(wHost);
    if (activeWitness) renderWitnessVerdictCard(wHost, activeWitness);
    if (!allowExec) {
      wBtn.addEventListener("click", () => {
        const d = (global.AVD_BUDDY_FIXTURES || {}).DEMO_WITNESS_VERDICT;
        if (d) renderWitnessVerdictCard(wHost, activeWitness = (activeWitness && activeWitness.verdict === "dissent") ? d.approve : d.dissent);
      });
      const ro = el("div", "wb-art-card wb-caution-card");
      ro.appendChild(el("strong", "", "Read-only preview (Tier 0 / Tier 2)"));
      ro.appendChild(el("p", "wb-art-sub", "Execution is disabled outside the Tier 1 local loopback bridge. Copy the F1 CLI backup or run avd-workbench locally."));
      root.appendChild(ro);
      return;
    }

    const gate = el("div", "wb-l2-gate");
    const isLight = L2_LIGHT_ACTIONS.has(p.actionId) || p.riskTier === "L2-Light";
    const expectedConfirm = String(target.displayLabel || target.opaqueRef || "");
    const planParams = p.params && typeof p.params === "object" ? p.params : {};
    const acceptedConfirmValues = new Set();
    for (const v of [target.displayLabel, target.opaqueRef, target.resourcePath, planParams.groupId, planParams.userId, planParams.environmentId]) {
      if (typeof v === "string" && v.trim()) acceptedConfirmValues.add(v.trim());
    }
    if (typeof target.opaqueRef === "string" && target.opaqueRef.includes(":")) {
      acceptedConfirmValues.add(target.opaqueRef.split(":").slice(1).join(":").trim());
    }
    let confirmInput = null;
    let verbSelect = null;

    if (!isLight) {
      const lbl = el("label", "wb-art-sub", "Type target to confirm (" + expectedConfirm + "):");
      lbl.htmlFor = "wb-l2-confirm-input";
      confirmInput = el("input", "wb-l2-confirm-input");
      confirmInput.id = "wb-l2-confirm-input";
      confirmInput.type = "text";
      confirmInput.placeholder = expectedConfirm;
      confirmInput.autocomplete = "off";
      confirmInput.setAttribute("aria-label", "Type target to confirm (" + expectedConfirm + ")");
      gate.appendChild(lbl);
      gate.appendChild(confirmInput);

      const verbs = DUAL_TARGET_VERBS[p.actionId];
      if (Array.isArray(verbs)) {
        const vLbl = el("label", "wb-art-sub", "Operation verb:");
        vLbl.htmlFor = "wb-l2-verb-select";
        verbSelect = el("select", "wb-l2-verb-select");
        verbSelect.id = "wb-l2-verb-select";
        verbSelect.setAttribute("aria-label", "Operation verb");
        for (const v of verbs) {
          const opt = el("option", "", v);
          opt.value = v;
          verbSelect.appendChild(opt);
        }
        if (typeof planParams.verb === "string" && verbs.includes(planParams.verb)) {
          verbSelect.value = planParams.verb;
        }
        gate.appendChild(vLbl);
        gate.appendChild(verbSelect);
      }
    }

    const execBtn = el("button", "wb-l2-exec-btn", "Confirm & Execute (Local)");
    execBtn.type = "button";
    const feedback = el("p", "wb-art-sub", hasBlocking ? "Blocked by failing or unknown precondition." : "");

    const ovWrap = el("div", "wb-witness-override");
    ovWrap.hidden = true;
    const ovLbl = el("label", "wb-art-sub", "Override reason (>= 8 chars):");
    ovLbl.htmlFor = "wb-witness-override-reason";
    const ovInput = el("input", "wb-l2-confirm-input");
    ovInput.id = "wb-witness-override-reason";
    ovInput.type = "text";
    ovInput.autocomplete = "off";
    ovInput.setAttribute("aria-label", "Witness override justification");
    ovWrap.appendChild(ovLbl);
    ovWrap.appendChild(ovInput);
    gate.appendChild(ovWrap);

    const wBlock = () => {
      if (!activeWitness) return 0;
      if (activeWitness.deterministicGatePassed === false) return 2;
      const st = String(activeWitness.verdict || "error");
      return (st === "dissent" || (st === "error" && activeWitness.witnessPolicy === "required")) ? 1 : 0;
    };

    function updateExecDisabled() {
      const wb = wBlock();
      ovWrap.hidden = wb !== 1;
      if (hasBlocking || wb === 2) {
        execBtn.disabled = true;
        if (wb === 2) feedback.textContent = "Deterministic gate failed (non-overridable).";
        return;
      }
      if (wb === 1 && ovInput.value.trim().length < 8) {
        execBtn.disabled = true;
        feedback.textContent = "Blocked by witness; enter >= 8 char override reason.";
        return;
      }
      execBtn.disabled = confirmInput ? !acceptedConfirmValues.has(confirmInput.value.trim()) : false;
    }
    updateExecDisabled();
    if (confirmInput) confirmInput.addEventListener("input", updateExecDisabled);
    ovInput.addEventListener("input", updateExecDisabled);

    wBtn.addEventListener("click", async () => {
      wBtn.disabled = true;
      feedback.textContent = "Checking witness...";
      try {
        const res = await fetch("/api/local/witness", { method: "POST", headers: { "Content-Type": "application/json", "X-AVD-CSRF": localCsrfToken }, body: JSON.stringify({ planHash64: p.planHash64 }) });
        const d = await res.json().catch(() => ({}));
        if (!res.ok) feedback.textContent = "Witness error (" + res.status + "): " + String(d.error || d.detail || "unavailable");
        else { activeWitness = d; renderWitnessVerdictCard(wHost, d); feedback.textContent = "Witness: " + String(d.verdict || "error"); }
      } catch (_e) { feedback.textContent = "Witness request failed."; }
      finally { wBtn.disabled = false; updateExecDisabled(); }
    });

    execBtn.addEventListener("click", async () => {
      execBtn.disabled = true;
      feedback.textContent = "Executing on Tier 1 local bridge...";
      try {
        const payload = { planHash64: p.planHash64, jti: p.jti };
        if (wBlock() === 1 && ovInput.value.trim().length >= 8) {
          payload.witnessOverride = { witnessId: String(activeWitness.witnessId || ""), planHash64: p.planHash64, reason: ovInput.value.trim() };
        }
        if (isLight) {
          payload.operatorConfirmed = true;
        } else {
          const typed = confirmInput ? confirmInput.value.trim() : expectedConfirm;
          const matched = acceptedConfirmValues.has(typed);
          if (p.actionId === "entra.group.member-change") {
            payload.confirmInput = {
              groupId: matched ? String(planParams.groupId || typed) : typed,
              userId: String(planParams.userId || ""),
              verb: verbSelect ? verbSelect.value : String(planParams.verb || "add")
            };
          } else if (p.actionId === "m365.user.license-change") {
            payload.confirmInput = {
              userId: matched ? String(planParams.userId || typed) : typed,
              skuId: String(planParams.skuId || ""),
              verb: verbSelect ? verbSelect.value : String(planParams.verb || "assign")
            };
          } else {
            payload.confirmInput = typed;
          }
        }
        const res = await fetch("/api/local/execute", {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            "X-AVD-CSRF": localCsrfToken
          },
          body: JSON.stringify(payload)
        });
        const data = await res.json().catch(() => ({}));
        if (!res.ok) {
          feedback.textContent = "Refused (" + String(res.status) + "): " + String(data.error || data.detail || "execution-refused");
          updateExecDisabled();
          return;
        }
        const rb = (data.rollbackRef && data.rollbackRef.manualHint) || "";
        feedback.textContent = "Executed " + String(data.executionId || "") + " · verify: " + String(data.verifyStatus || "unknown") + (rb ? " · Rollback: " + rb : "");
      } catch (_err) {
        feedback.textContent = "Local bridge execution request failed.";
        updateExecDisabled();
      }
    });

    gate.appendChild(execBtn);
    gate.appendChild(feedback);
    root.appendChild(gate);
  }

  function renderPlan(env) {
    const root = document.getElementById("wb-plan-body");
    if (!root) return;
    currentPlanEnv = env || null;
    root.replaceChildren();
    const p = (env && env.payload) ? env.payload : (env || {});
    if (p && p.planHash64 && p.riskTier && p.cliBackup) {
      renderLocalL2Plan(root, p);
      return;
    }
    root.appendChild(el("p", "wb-art-meta", "Layer 0 · " + (p.autonomyTier || "L2") + " out-of-band · zero approve button"));

    const card = el("div", "wb-art-card");
    card.appendChild(el("strong", "", (p.actionId || "unknown") + " (" + (p.gateStatus || "preview") + ")"));
    card.appendChild(el("p", "wb-art-sub", "Plan ID: " + (p.planId || "unknown")));
    card.appendChild(el("p", "wb-art-sub", "Blast radius: " + (p.blastRadius || "single-host")));
    const fullHash = String(p.fullPlanHash64 || "");
    const hashEl = el("code", "wb-hash-full", fullHash);
    card.appendChild(hashEl);
    const planToken = PLAN_HASH64_RE.test(fullHash) ? fullHash.slice(0, 12) : String(p.planId || "");
    const planSteer = makeSteerBar("plan", planToken);
    if (planSteer) card.appendChild(planSteer);
    root.appendChild(card);

    root.appendChild(el("h3", "wb-art-h", "Preconditions (unknown = blocking)"));
    const preList = el("ul", "wb-art-list");
    for (const pre of p.preconditions || []) {
      const mark = pre.status === "pass" ? "[x]" : (pre.status === "unknown" ? "[?]" : "[!]");
      preList.appendChild(el("li", "wb-art-row", mark + " " + pre.name + " (" + pre.status + ")"));
    }
    root.appendChild(preList);

    if (p.stateDiff && typeof p.stateDiff === "object") {
      const diff = p.stateDiff;
      const diffHead = el("h3", "wb-art-h", "Before/After state diff");
      appendDevId(diffHead, "C11");
      root.appendChild(diffHead);

      const boundHash = String(diff.boundPlanHash64 || "");
      const hashMismatch = !PLAN_HASH64_RE.test(fullHash) || boundHash !== fullHash;
      if (hashMismatch) {
        const warn = el("div", "wb-art-card wb-caution-card");
        warn.appendChild(el("strong", "", "Blocking: state diff hash mismatch"));
        warn.appendChild(el("p", "wb-art-sub", "stateDiff.boundPlanHash64 does not match fullPlanHash64. Do not rely on this preview."));
        root.appendChild(warn);
      } else if (diff.hasUnknownBaseline) {
        const warn = el("div", "wb-art-card wb-caution-card");
        warn.appendChild(el("strong", "", "Blocking: unknown baseline field(s)"));
        warn.appendChild(el("p", "wb-art-sub", "Missing or unknown baseline values must be verified before out-of-band approval."));
        root.appendChild(warn);
      }

      const table = el("table", "wb-diff-table");
      const thead = document.createElement("thead");
      const hRow = document.createElement("tr");
      for (const col of ["Field", "Before", "After", "Status"]) {
        hRow.appendChild(el("th", "", col));
      }
      thead.appendChild(hRow);
      table.appendChild(thead);

      const tbody = document.createElement("tbody");
      for (const r of Array.isArray(diff.rows) ? diff.rows : []) {
        if (!r || typeof r !== "object") continue;
        const rowClass = r.status === "unknown"
          ? "wb-diff-row wb-diff-row--unknown"
          : (r.status === "changed" ? "wb-diff-row wb-diff-row--changed" : "wb-diff-row");
        const tr = el("tr", rowClass);
        const fieldTd = el("td", "", String(r.field || ""));
        if (r.untrustedPreview) {
          fieldTd.appendChild(document.createTextNode(" "));
          fieldTd.appendChild(el("span", "wb-claim-badge wb-claim--unchecked", "untrusted preview"));
        }
        const beforeText = r.status === "unknown" || r.before === "unknown" || (r.before === null && !r.untrustedPreview)
          ? "unknown (blocking)"
          : (r.before === null ? "—" : String(r.before));
        const afterText = r.after === null ? "—" : String(r.after);
        tr.appendChild(fieldTd);
        tr.appendChild(el("td", "", beforeText));
        tr.appendChild(el("td", "", afterText));
        tr.appendChild(el("td", "", hashMismatch ? "unverified" : String(r.status || "unknown")));
        tbody.appendChild(tr);
      }
      table.appendChild(tbody);
      root.appendChild(table);

      if (Array.isArray(diff.truncatedFields) && diff.truncatedFields.length > 0) {
        root.appendChild(el("p", "wb-art-meta", "Truncated diff fields (" + String(diff.truncatedFields.length) + "): " + diff.truncatedFields.join(", ")));
      }
    }

    if (p.oversight && typeof p.oversight === "object") {
      const ov = p.oversight;
      const ovHead = el("h3", "wb-art-h", "Oversight rubric (L0–L3)");
      appendDevId(ovHead, "C15");
      root.appendChild(ovHead);

      const ovCard = el("div", "wb-art-card");
      ovCard.appendChild(el("strong", "", "Level: " + String(ov.level || "L2") + " · Ceiling: " + String(ov.ceilingLevel || "L2") + " · Promotion eligible: " + (ov.promotionEligible ? "yes" : "no")));

      const grid = el("div", "wb-oversight-grid");
      const scores = ov.scores && typeof ov.scores === "object" ? ov.scores : {};
      const overridden = new Set(Array.isArray(ov.overriddenFactors) ? ov.overriddenFactors : []);
      for (const pair of OVERSIGHT_FACTORS) {
        const key = pair[0];
        const label = pair[1];
        const cell = el("div", overridden.has(key) ? "wb-oversight-cell wb-oversight-cell--override" : "wb-oversight-cell");
        cell.appendChild(el("span", "wb-oversight-name", label + (overridden.has(key) ? " *" : "")));
        const val = scores[key];
        cell.appendChild(el("strong", "wb-oversight-score", (val !== undefined && val !== null ? String(val) : "2") + "/3"));
        grid.appendChild(cell);
      }
      ovCard.appendChild(grid);

      if (Array.isArray(ov.overriddenFactors) && ov.overriddenFactors.length > 0) {
        ovCard.appendChild(el("p", "wb-art-meta", "* Overridden by gate evidence: " + ov.overriddenFactors.join(", ")));
      }
      for (const reason of Array.isArray(ov.reasons) ? ov.reasons : []) {
        ovCard.appendChild(el("p", "wb-art-sub", String(reason)));
      }
      root.appendChild(ovCard);
    }

    root.appendChild(el("p", "wb-art-sub", "Rollback: " + String(p.rollback || "explicit rollback required")));

    const href = safeApprovalHref(p.approvalRoute);
    if (href) {
      const link = el("a", "cta ghost wb-route-link", "Review and approve in GitHub");
      link.href = href;
      link.target = "_blank";
      link.rel = "noopener noreferrer nofollow";
      root.appendChild(link);
    }
  }

  function renderEvidence(env) {
    const root = document.getElementById("wb-evidence-body");
    if (!root) return;
    root.replaceChildren();
    evidenceByRefId.clear();
    const p = (env && env.payload) || {};
    const cap = p.logAnalyticsCap || {};
    const metaEl = el("p", "wb-art-meta", "Basic/Aux prepaid cap: " + String(cap.prepaidBasicAuxGb ?? 0) + " GB · Analytics quota: " + String(cap.analyticsDailyQuotaGb ?? 0.05) + " GB/day");
    appendDevId(metaEl, "C15");
    root.appendChild(metaEl);
    const list = el("ul", "wb-art-list");
    for (const q of p.queries || []) {
      const row = el("li", "wb-art-row wb-art-stack");
      row.appendChild(el("strong", "", q.kqlId));
      row.appendChild(el("span", "wb-art-sub", q.tablePlan + " · " + q.status + " · max " + q.maxTimespan + " · est " + q.estimatedScanGb + " GB"));
      if (typeof q.kqlId === "string" && validateSteerId(q.kqlId)) {
        evidenceByRefId.set(q.kqlId, row);
      }
      list.appendChild(row);
    }
    root.appendChild(list);

    if (p.timelineCard || p.scheduledBrief) {
      const s = el("div", "wb-trace-list"); s.id = "wb-monitoring-timeline-slot"; root.appendChild(s);
      const draw = (m) => {
        if (!m || !s.isConnected) return;
        s.replaceChildren();
        if (p.scheduledBrief && m.renderScheduledBriefCard) {
          const b = el("div"); s.appendChild(b); m.renderScheduledBriefCard(b, p.scheduledBrief);
        }
        if (p.timelineCard && !(p.scheduledBrief && p.scheduledBrief.timelineCard)) {
          const t = el("div"); s.appendChild(t); m.renderSessionTimelineCard(t, p.timelineCard);
        }
      };
      _lz("monitoring-card.js?v=2", "AvdMonitoringCard").then(draw);
    }
  }

  function renderDeploy(env) {
    const root = document.getElementById("wb-deploy-body");
    if (!root) return;
    root.replaceChildren();
    const p = (env && env.payload) || {};
    const isByo = Boolean(
      (env && env.schemaVersion === "byo-blueprint/v1") ||
      p.deployerContract === "none" ||
      p.schema === "byo-deployer-handoff/v1"
    );

    if (isByo) {
      root.appendChild(el("p", "wb-art-meta", "Layer 0 · " + ((env && env.schemaVersion) || "byo-blueprint/v1") + " · BYO deployer handoff"));
      const card = el("div", "wb-art-card");
      const titleRow = el("div", "");
      titleRow.appendChild(el("strong", "", "BYO Deployer Handoff"));
      if (typeof p.hostPlacement === "string" && Object.prototype.hasOwnProperty.call(PLACEMENT_LABELS, p.hostPlacement)) {
        titleRow.appendChild(document.createTextNode(" "));
        titleRow.appendChild(el("span", "wb-placement-badge", PLACEMENT_LABELS[p.hostPlacement]));
      }
      card.appendChild(titleRow);
      card.appendChild(el("p", "wb-art-sub", "deployerContract: none · reasonCode: " + String(p.reasonCode || "byo-deployer-required")));
      if (p.reason) {
        card.appendChild(el("p", "wb-art-sub", String(p.reason)));
      }
      card.appendChild(el("p", "wb-art-sub", "Cloud: " + String(p.cloud || "commercial") + " · Connectivity: " + String(p.connectivity || "connected") + " · Identity: " + String(p.identityConstraints || "undecided") + " · Profile storage: " + String(p.profileStorageType || "local-smb")));
      root.appendChild(card);

      if (p.hostPlacement === "avd-hybrid" || p.hostPlacement === "mixed") {
        const warnCard = el("div", "wb-art-card wb-caution-card");
        warnCard.appendChild(el("strong", "", "AVD Hybrid idle-spend warning"));
        warnCard.appendChild(el("div", "wb-art-sub", "External hypervisor/cloud schedules own 24/7 idle-cost control (AVD Autoscale and Start VM on Connect are ignored)."));
        root.appendChild(warnCard);
      }

      if (Array.isArray(p.billingDisclosures) && p.billingDisclosures.length > 0) {
        root.appendChild(el("h3", "wb-art-h", "Billing disclosures"));
        const bList = el("ul", "wb-art-list");
        for (const item of p.billingDisclosures) {
          if (!item || typeof item !== "object") continue;
          const li = el("li", "wb-art-row wb-art-stack");
          const status = item.pricingStatus === "manual-ceiling" && Number(item.manualCeilingUsd) > 0
            ? "manual ceiling: $" + String(item.manualCeilingUsd)
            : String(item.pricingStatus || "unknown");
          li.appendChild(el("strong", "", String(item.area || item.id || "Billing") + " (" + status + ")"));
          li.appendChild(el("span", "wb-art-sub", String(item.note || "")));
          bList.appendChild(li);
        }
        root.appendChild(bList);
      }

      if (Array.isArray(p.teardownDisclosures) && p.teardownDisclosures.length > 0) {
        root.appendChild(el("h3", "wb-art-h", "Teardown & residual-cost disclosures"));
        const tList = el("ul", "wb-art-list");
        for (const item of p.teardownDisclosures) {
          if (!item || typeof item !== "object") continue;
          const li = el("li", "wb-art-row wb-art-stack");
          li.appendChild(el("strong", "", String(item.item || item.id || "Teardown")));
          li.appendChild(el("span", "wb-art-sub", String(item.detail || "")));
          tList.appendChild(li);
        }
        root.appendChild(tList);
      }

      if (Array.isArray(p.arcOnboardingChecklist) && p.arcOnboardingChecklist.length > 0) {
        root.appendChild(el("h3", "wb-art-h", "Arc onboarding checklist"));
        const aList = el("ul", "wb-art-list");
        for (const step of p.arcOnboardingChecklist) {
          if (!step || typeof step !== "object") continue;
          const li = el("li", "wb-art-row wb-art-stack");
          const reqLabel = step.required ? "required" : "optional";
          li.appendChild(el("strong", "", String(step.plane || "host") + " · " + reqLabel));
          li.appendChild(el("span", "wb-art-sub", String(step.step || "")));
          aList.appendChild(li);
        }
        root.appendChild(aList);
      }

      if (Array.isArray(p.learnLinks) && p.learnLinks.length > 0) {
        const validLinks = [];
        for (const rawUrl of p.learnLinks) {
          const href = safeLearnHref(rawUrl);
          if (href) validLinks.push(href);
        }
        if (validLinks.length > 0) {
          root.appendChild(el("h3", "wb-art-h", "Microsoft Learn references"));
          const lList = el("ul", "wb-art-list");
          for (const href of validLinks) {
            const li = el("li", "wb-art-row");
            const a = el("a", "wb-route-link", href);
            a.href = href;
            a.target = "_blank";
            a.rel = "noopener noreferrer nofollow";
            li.appendChild(a);
            lList.appendChild(li);
          }
          root.appendChild(lList);
        }
      }

      root.appendChild(el("p", "wb-art-sub", "Zero write path in UI; BYO deployer handoff emits no automated Bicep/HCL templates."));
      const link = el("a", "cta ghost wb-route-link", "Open FederalAVD deploy stepper");
      link.setAttribute("href", "deploy/");
      root.appendChild(link);
      return;
    }

    root.appendChild(el("p", "wb-art-meta", "Layer 0 · " + ((env && env.schemaVersion) || "deploy-blueprint/v1") + " · read-only preview"));
    const card = el("div", "wb-art-card");
    card.appendChild(el("strong", "", String(p.parametersFilePath || "parameters/demo.parameters.json")));
    card.appendChild(el("p", "wb-art-sub", "Cloud: " + String(p.cloudEnvironment || "commercial") + " · Validated: " + String(p.validationStatus || p.status || "checked")));
    const price = p.priceEstimate || {};
    if (price.monthlyUsd !== undefined) {
      card.appendChild(el("p", "wb-art-sub", "Monthly estimate: $" + String(price.monthlyUsd) + " (" + String(price.source || "retail") + ")"));
    } else if (p.monthlyEstimateUsd !== undefined) {
      card.appendChild(el("p", "wb-art-sub", "Monthly estimate: $" + String(p.monthlyEstimateUsd)));
    }
    root.appendChild(card);
    root.appendChild(el("p", "wb-art-sub", "Zero write path in UI; export creates an allowlisted draft PR bundle only."));
    const link = el("a", "cta ghost wb-route-link", "Open FederalAVD deploy stepper");
    link.setAttribute("href", "deploy/");
    root.appendChild(link);
  }

  function renderBenchmark(env) {
    const root = document.getElementById("wb-benchmark-body");
    if (!root) return;
    root.replaceChildren();
    const p = (env && env.payload) || {};
    root.appendChild(el("p", "wb-art-meta", "Layer 0 · " + (env.schemaVersion || "benchmark-optimize/v1") + " · " + String(p.curveMode || "paired-ab")));
    const card = el("div", "wb-art-card");
    card.appendChild(el("strong", "", "Verdict: " + String(p.verdict || p.status || "evaluated")));
    card.appendChild(el("p", "wb-art-sub", "Source: " + String(p.source || "synthetic") + " · Cost settled: " + String(Boolean(p.costSettled))));
    const metrics = p.metrics || p;
    if (metrics.completionRate !== undefined) {
      card.appendChild(el("p", "wb-art-sub", "Completion: " + String(Math.round(Number(metrics.completionRate) * 100)) + "% · Timeouts: " + String(Math.round(Number(metrics.timeoutRate || 0) * 100)) + "%"));
    }
    root.appendChild(card);
  }

  function renderPlacement(env) {
    const root = document.getElementById("wb-placement-body");
    if (!root) return;
    root.replaceChildren();
    if (!placementEnabled) return;
    const s = String, u = formatUsdOrNA;
    function card(cls, title, lines) {
      const c = el("div", cls);
      c.appendChild(el("strong", "", title));
      for (const ln of lines) if (ln) c.appendChild(el("div", "wb-art-sub", ln));
      root.appendChild(c);
    }
    if (!env || env.error || !env.payload || !env.payload.plan) {
      root.appendChild(el("p", "wb-art-meta", "Layer 0 · workload-placement/v1 · unavailable"));
      card("wb-art-card wb-caution-card", "Workload placement unavailable", [s((env && (env.message || env.detail || env.error)) || "Unavailable.")]);
      return;
    }
    currentPlacementEnv = env;
    const p = env.payload, plan = p.plan || {}, est = plan.estateSummary || {}, ux = p.uxGateSummary || {}, tco = plan.tcoDisclosure || {};
    const cohorts = Array.isArray(plan.cohorts) ? plan.cohorts : [];
    const stale = Boolean(plan.stalePriceSnapshot) || p.sourceStatus !== "ok" || (Array.isArray(p.sourceWarnings) && p.sourceWarnings.length > 0);
    root.appendChild(el("p", "wb-art-meta", "Layer " + s(env.layer ?? 0) + " · " + s(env.schemaVersion || "workload-placement/v1") + " · redacted: " + s(Boolean(env.redacted))));
    card(stale ? "wb-art-card wb-caution-card" : "wb-art-card",
      "Source: " + s(p.sourceStatus || "ok") + (plan.stalePriceSnapshot ? " (stale)" : ""),
      [
        s(plan.cloudEnvironment || "") + " · " + s(plan.region || "") + " · " + s(p.targetFocus || "all") + " · " + s(p.mode || "demo"),
        "Priced: " + s(plan.pricedAtUtc || "") + " · " + s(plan.pricingBasis || ""),
        plan.sovereignNotice ? s(plan.sovereignNotice) : ""
      ]);
    if (typeof p.aiBudgetNote === "string" && p.aiBudgetNote.trim()) {
      card("wb-art-card wb-place-note-card", "AI budget note", [p.aiBudgetNote.trim()]);
    }
    card("wb-art-card", "Recurring TCO", [
      "Priced: " + u(est.pricedCompleteTotalUsd) + "/mo · Partial: " + u(est.partialSubtotalUsd) + "/mo · Unpriced: " + s(Number(est.unpricedCohortCount) || 0),
      "k>=10: " + s(Boolean(tco.survivingCohortsOnly)) + (plan.hasSuppressedSmallCohorts ? " (suppressed)" : "")
    ]);
    card("wb-art-card wb-place-lz-card", "Layer C FOR (landing-zone)", [
      u(est.forStandingLandingZoneMonthlyUsd) + "/mo · Preset: " + s(tco.includedForPreset || "none") + " · Separate from per-pool sort"
    ]);
    const blk = Number(ux.blockedCohortCount) || 0;
    const uxLines = Array.isArray(ux.reasons) && ux.reasons.length ? ["Reasons: " + ux.reasons.join(", ")] : [];
    for (const c of cohorts) {
      const r = c && c.currentVsRightsized;
      if (r) uxLines.push(s(c.cohortId || "") + ": " + s(r.currentVmSku || r.currentTarget || "") + " (" + s(r.currentHostCount ?? "?") + "h, " + u(r.currentMonthlyTco) + ") -> " + s(r.rightsizedVmSku || r.rightsizedTarget || "") + " (" + s(r.rightsizedHostCount ?? "?") + "h, " + u(r.rightsizedMonthlyTco) + ") · " + s(r.downsizeStatus || "allowed"));
    }
    card(blk > 0 ? "wb-art-card wb-caution-card" : "wb-art-card", "UX gate: " + (blk > 0 ? s(blk) + " blocked" : "clear"), uxLines);
    const traps = Array.isArray(p.riTrapCohorts) ? p.riTrapCohorts : [];
    if (traps.length) {
      card("wb-art-card wb-caution-card", "RI-trap (" + s(traps.length) + ")", traps.map((t) =>
        s(t.cohortId || "") + " · " + s(t.candidateId || "") + ": " + s(t.autoscaleDutyCyclePct ?? 0) + "% < " + s(t.breakEvenUtilizationPct ?? 0) + "%"));
    }
    const elims = [];
    for (const coh of cohorts) {
      if (!coh) continue;
      root.appendChild(el("h3", "wb-art-h", s(coh.cohortId || "cohort") + " · " + s(coh.personaId || "") + (coh.userCount !== undefined ? " · " + s(coh.userCount) + "u" : "") + " · " + s(coh.regionalCapacityStatus || "")));
      const cands = (Array.isArray(coh.candidates) ? coh.candidates.slice() : []).sort((a, b) =>
        (typeof a.recurringMonthlyTco === "number" ? a.recurringMonthlyTco : Infinity) -
        (typeof b.recurringMonthlyTco === "number" ? b.recurringMonthlyTco : Infinity));
      const tbl = el("table", "wb-diff-table"), thead = document.createElement("thead"), hr = document.createElement("tr"), tbody = document.createElement("tbody");
      for (const col of ["Candidate", "Target", "Ops", "Pareto", "Monthly"]) hr.appendChild(el("th", "", col));
      thead.appendChild(hr);
      tbl.appendChild(thead);
      for (const c of cands) {
        if (!c) continue;
        const tr = el("tr", c.isParetoOptimal ? "wb-diff-row wb-place-pareto" : "wb-diff-row");
        for (const v of [s(c.candidateId || c.target || ""), s(c.target || ""), s(c.opsOverheadTier || ""), c.isParetoOptimal ? "Optimal" : "—", typeof c.recurringMonthlyTco === "number" ? u(c.recurringMonthlyTco) : s(c.status || "quote")]) {
          tr.appendChild(el("td", "", v));
        }
        tbody.appendChild(tr);
      }
      tbl.appendChild(tbody);
      root.appendChild(tbl);
      for (const e of Array.isArray(coh.eliminatedTargets) ? coh.eliminatedTargets : []) elims.push(e);
    }
    root.appendChild(el("h3", "wb-art-h", "Why Not (" + s(elims.length) + ")"));
    if (!elims.length) {
      root.appendChild(el("p", "wb-art-sub", "None."));
    } else {
      const ul = el("ul", "wb-art-list");
      for (const e of elims) {
        if (!e) continue;
        const li = el("li", "wb-art-row wb-art-stack");
        li.appendChild(el("strong", "", s(e.target || "") + " [" + s(e.stage || "") + "]"));
        li.appendChild(el("span", "wb-art-sub", s(e.ruleId || "") + " · " + s(e.citationId || "") + " — " + s(e.reason || "")));
        ul.appendChild(li);
      }
      root.appendChild(ul);
    }
  }

  let pendingHighlightRef = null;

  function applyPendingHighlight(tabKind) {
    if (!pendingHighlightRef) return;
    const key = pendingHighlightRef;
    if (tabKind === "evidence" && evidenceByRefId.has(key)) {
      pendingHighlightRef = null;
      highlightNode(evidenceByRefId.get(key));
    } else if (tabKind === "mission") {
      const node = traceByRefId.has(key) ? traceByRefId.get(key) : (traceBySeq.has(key) ? traceBySeq.get(key) : null);
      if (node) {
        pendingHighlightRef = null;
        if (traceDrawerEl) traceDrawerEl.open = true;
        highlightNode(node);
      }
    }
  }

  function setMissionEnabled(enabled) {
    missionEnabled = Boolean(enabled);
    const tab = document.getElementById("tab-mission");
    const panel = document.getElementById("panel-mission");
    const strip = document.getElementById("wb-attention-strip");
    if (tab) tab.hidden = !missionEnabled;
    if (!missionEnabled) {
      if (panel) panel.hidden = true;
      if (strip) {
        strip.hidden = true;
        strip.replaceChildren();
      }
      if (activeTab === "mission") {
        selectTab("posture");
      }
    } else if (currentMissionEnv) {
      renderAttentionStrip(currentMissionEnv);
    }
  }

  function setPlacementEnabled(enabled) {
    placementEnabled = Boolean(enabled);
    const tab = document.getElementById("tab-placement");
    const panel = document.getElementById("panel-placement");
    const badge = document.getElementById("wb-mission-placement-badge");
    if (tab) tab.hidden = !placementEnabled;
    if (badge) badge.hidden = !placementEnabled;
    if (typeof document.querySelector === "function") {
      for (const cmd of ["artifact:placement", "slash:/rightsize", "slash:/place"]) {
        const ci = document.querySelector('.wb-cmd-item[data-cmd="' + cmd + '"]');
        if (ci) ci.hidden = !placementEnabled;
      }
    }
    if (!placementEnabled) {
      if (panel) panel.hidden = true;
      const body = document.getElementById("wb-placement-body");
      if (body) body.replaceChildren();
      if (activeTab === "placement") {
        selectTab("posture");
      }
    }
  }

  function onMissionUpdate(missionEnv) {
    if (!missionEnabled || !missionEnv || typeof missionEnv !== "object") return;
    currentMissionEnv = missionEnv;
    renderAttentionStrip(missionEnv);
    if (activeTab === "mission" || document.getElementById("wb-mission-body")) {
      renderMission(missionEnv);
      applyPendingHighlight("mission");
    }
  }

  function onPlacementUpdate(placementEnv) {
    if (!placementEnabled || !placementEnv || typeof placementEnv !== "object") return;
    currentPlacementEnv = placementEnv;
    if (activeTab === "placement" || document.getElementById("wb-placement-body")) {
      renderPlacement(placementEnv);
    }
  }

  function onStatusUpdate(statusData) {
    if (!statusData || typeof statusData !== "object") return;
    if (typeof statusData.runtimeTier === "string" && statusData.runtimeTier) {
      runtimeTier = statusData.runtimeTier;
    }
    if (typeof statusData.missionOverviewEnabled === "boolean") {
      setMissionEnabled(statusData.missionOverviewEnabled);
    }
    if (typeof statusData.workloadPlacementEnabled === "boolean") {
      setPlacementEnabled(statusData.workloadPlacementEnabled);
    }
    if (Object.prototype.hasOwnProperty.call(statusData, "inboxItems") || Object.prototype.hasOwnProperty.call(statusData, "inboxStatus")) {
      renderInbox(statusData.inboxItems, statusData.inboxStatus);
    }
    if (statusData.missionOverview && typeof statusData.missionOverview === "object") {
      onMissionUpdate(statusData.missionOverview);
    }
  }

  function getMissionFixture() {
    if (global.AVD_BUDDY_FIXTURES && global.AVD_BUDDY_FIXTURES.missionOverview) {
      return global.AVD_BUDDY_FIXTURES.missionOverview;
    }
    return DEMO_ARTIFACTS.mission;
  }

  async function loadArtifact(kind, opts) {
    if (kind === "entity") {
      renderEntity360(currentEntity360);
      return;
    }
    const renderers = {
      posture: renderPosture,
      mission: renderMission,
      plan: renderPlan,
      evidence: renderEvidence,
      deploy: renderDeploy,
      benchmark: renderBenchmark,
      placement: renderPlacement
    };
    const renderer = renderers[kind];
    if (!renderer) return;
    if (kind === "mission" && !missionEnabled) return;
    if (kind === "placement" && !placementEnabled) {
      setPlacementEnabled(false);
      return;
    }
    let isSim = false;
    try {
      const sp = new URLSearchParams(window.location.search);
      isSim = sp.get("sim") === "1" || sp.get("demo") === "1";
    } catch (_err) {
      isSim = false;
    }
    if (!isSim && !isStaticDemo && !isUnauthenticated && typeof window !== "undefined" && window.__avdWorkbenchStatusPromise) {
      try {
        const st = await window.__avdWorkbenchStatusPromise;
        if (st && st.status === 404) {
          runtimeTier = "demo";
          isStaticDemo = true;
        } else if (st && st.status === 401) {
          isUnauthenticated = true;
        }
      } catch (_err) { /* fall through */ }
    }
    const placeFallback = currentPlacementEnv || DEMO_ARTIFACTS.placement;
    if (isSim || isStaticDemo) {
      let env = kind === "mission" ? (currentMissionEnv || getMissionFixture()) : (kind === "placement" ? placeFallback : DEMO_ARTIFACTS[kind]);
      if (kind === "plan" && opts && opts.planHash64 && global.AVD_BUDDY_FIXTURES && typeof global.AVD_BUDDY_FIXTURES.buildDemoL2Plan === "function") {
        env = global.AVD_BUDDY_FIXTURES.buildDemoL2Plan("avd.host.toggle-drain");
      }
      renderer(env);
      if (kind === "mission") renderAttentionStrip(env);
      applyPendingHighlight(kind);
      return;
    }
    if (isUnauthenticated) return;
    if (isLocalExecuteAllowed()) {
      if (kind === "posture") {
        try {
          const lRes = await fetch("/api/local/posture", { headers: { Accept: "application/json" }, cache: "no-store" });
          if (lRes && lRes.ok) {
            renderPosture(await lRes.json());
            return;
          }
        } catch (_err) { /* fall through to /api/artifacts/posture */ }
      }
      if (kind === "plan" && opts && opts.planHash64) {
        try {
          const pRes = await fetch("/api/local/plan?planHash64=" + encodeURIComponent(opts.planHash64), { headers: { Accept: "application/json" }, cache: "no-store" });
          if (pRes && pRes.ok) {
            renderPlan(await pRes.json());
            return;
          }
        } catch (_err) { /* fall through */ }
      }
    }
    if (kind === "posture" && !isLocalExecuteAllowed()) {
      try {
        const f = await fetch("/api/artifacts/five-plane-posture", { headers: { Accept: "application/json" }, cache: "no-store" });
        if (f.status === 401) { isUnauthenticated = true; return; }
        if (f.ok) { const d = await f.json(); if (d && d.schemaVersion === "five-plane-posture/v1") { renderer(d); applyPendingHighlight(kind); return; } }
        if (f.status === 502 || f.status === 503) { const r = document.getElementById("wb-posture-body"); if (r) r.replaceChildren(el("p", "wb-art-meta", "Tier 2 posture unavailable (" + f.status + ").")); return; }
      } catch (_e) {}
    }
    const routeName = kind === "placement" ? "workload-placement" : kind;
    const focusParam = kind === "placement" && opts && opts.targetFocus ? "?focus=" + encodeURIComponent(String(opts.targetFocus)) : "";
    try {
      const res = await fetch("/api/artifacts/" + encodeURIComponent(routeName) + focusParam, {
        headers: { Accept: "application/json" },
        cache: "no-store"
      });
      if (res.status === 401) {
        isUnauthenticated = true;
        return;
      }
      if (kind === "placement" && res.status === 404) {
        try {
          const eb = await res.json();
          if (eb && eb.error === "workload-placement-disabled") {
            setPlacementEnabled(false);
            return;
          }
        } catch (_e) { /* fall through */ }
      }
      if (res.ok) {
        const data = await res.json();
        if (kind === "placement" && (!data || data.schemaVersion !== "workload-placement/v1")) {
          renderPlacement({ error: "tier2-placement-unavailable" });
          return;
        }
        renderer(data);
        if (kind === "mission") renderAttentionStrip(data);
        applyPendingHighlight(kind);
        return;
      }
    } catch (_err) { /* fallback */ }
    if (kind === "placement") {
      renderPlacement({ error: "tier2-placement-unavailable" });
      return;
    }
    const fallback = kind === "mission" ? (currentMissionEnv || getMissionFixture()) : DEMO_ARTIFACTS[kind];
    renderer(fallback);
    if (kind === "mission") renderAttentionStrip(fallback);
    applyPendingHighlight(kind);
  }

  function selectTab(kind, opts) {
    if (kind === "mission" && !missionEnabled) {
      kind = "posture";
    }
    if (kind === "placement" && !placementEnabled) {
      kind = "posture";
    }
    activeTab = kind;
    const tabs = Array.from(document.querySelectorAll(".wb-tab"));
    for (const t of tabs) {
      const active = t.getAttribute("data-tab") === kind;
      t.setAttribute("aria-selected", active ? "true" : "false");
      if (active && opts && opts.focus) t.focus();
      const panel = document.getElementById("panel-" + t.getAttribute("data-tab"));
      if (panel) {
        panel.hidden = !active;
        if (active) panel.setAttribute("tabindex", "0");
        else panel.removeAttribute("tabindex");
      }
    }
    if (!(opts && opts.skipLoad)) loadArtifact(kind, opts);
    if (opts && (opts.openPane || opts.open)) {
      const pane = document.getElementById("artifact-pane");
      if (pane) pane.classList.add("open");
      const btn = document.getElementById("wb-artifacts-toggle");
      if (btn) btn.setAttribute("aria-expanded", "true");
    }
  }

  function exchangeLocalFragmentToken() {
    if (localExchangePromise) return localExchangePromise;
    localExchangePromise = (async () => {
      if (isExplicitSimQuery()) return;
      const hash = (typeof window !== "undefined" && window.location && window.location.hash) || "";
      const planHash = extractPlanHashFromHash(hash);
      if (planHash) pendingDeepLinkPlanHash = planHash;
      if (!isLocalHost() || !hash.startsWith("#token=")) return;
      const rawBody = hash.slice("#token=".length);
      const amp = rawBody.indexOf("&");
      const tok = decodeURIComponent(amp >= 0 ? rawBody.slice(0, amp) : rawBody);
      const preserved = planHash ? "#/plan/" + planHash : "";
      if (typeof window !== "undefined" && window.history && typeof window.history.replaceState === "function") {
        window.history.replaceState(null, "", (window.location.pathname || "/") + (window.location.search || "") + preserved);
      }
      if (!tok) return;
      try {
        const res = await fetch("/api/local/exchange", {
          method: "POST",
          headers: { "X-AVD-Bootstrap-Token": tok }
        });
        if (res && res.ok) {
          const data = await res.json().catch(() => null);
          if (data && typeof data.csrfToken === "string") {
            localCsrfToken = data.csrfToken;
          }
        }
      } catch (_err) {
      }
    })();
    return localExchangePromise;
  }

  function wireDialog() {
    const dlg = document.getElementById("command-palette");
    const openBtn = document.getElementById("wb-cmdk-btn");
    const search = document.getElementById("cmd-palette-input");
    const items = Array.from(document.querySelectorAll(".wb-cmd-item"));
    const entityStatus = document.getElementById("cmd-entity-status");
    const entityList = document.getElementById("cmd-entity-results");
    if (!dlg) return;

    function clearEntityResults() {
      if (entityStatus) entityStatus.textContent = "";
      if (entityList) entityList.replaceChildren();
    }

    function filterRowsByPlane(rows) {
      if (selectedPlane === "all") return rows;
      return rows.filter((r) => {
        if (!r || typeof r !== "object") return false;
        if (typeof r.plane === "string" && r.plane) return r.plane === selectedPlane;
        if (Array.isArray(r.planes)) return r.planes.includes(selectedPlane);
        return true;
      });
    }

    function renderEntityResults(rows) {
      if (!entityList) return;
      entityList.replaceChildren();
      const filtered = filterRowsByPlane(Array.isArray(rows) ? rows : []);
      for (const row of filtered.slice(0, ENTITY_SEARCH_TOP)) {
        if (!row || !row.opaqueRef) continue;
        const li = document.createElement("li");
        const btn = el("button", "wb-cmd-item", "[" + String(row.entityType || "entity") + "] " + String(row.displayLabel || row.opaqueRef));
        btn.type = "button";
        btn.addEventListener("click", () => {
          dlg.close();
          openEntity360(row.entityType || "user", row.opaqueRef, row.resourcePath || "", row.displayLabel || "");
        });
        li.appendChild(btn);
        entityList.appendChild(li);
      }
      return filtered.length;
    }

    async function runEntitySearch(query) {
      if (searchAbortController) {
        searchAbortController.abort();
      }
      const trimmed = String(query || "").trim();
      if (trimmed.length < 2) {
        clearEntityResults();
        return;
      }
      const ctrl = typeof AbortController === "function" ? new AbortController() : null;
      searchAbortController = ctrl;
      if (isLocalExecuteAllowed()) {
        if (entityStatus) entityStatus.textContent = "Searching planes (4s cap, top 25)...";
        const url = "/api/local/search?q=" + encodeURIComponent(trimmed) +
          "&top=" + String(ENTITY_SEARCH_TOP) +
          "&max_pages=" + String(ENTITY_SEARCH_MAX_PAGES) +
          (selectedPlane !== "all" ? "&plane=" + encodeURIComponent(selectedPlane) : "");
        try {
          const res = await fetchWithTimeoutAnd429(
            url,
            { headers: { Accept: "application/json" }, cache: "no-store" },
            ctrl ? ctrl.signal : null,
            (delayMs) => {
              if (entityStatus) entityStatus.textContent = "Rate limited (429); retrying in " + String(Math.ceil(delayMs / 1000)) + "s...";
            }
          );
          if (res && res.ok) {
            const data = await res.json().catch(() => ({}));
            const rows = Array.isArray(data) ? data : (Array.isArray(data.items) ? data.items : (Array.isArray(data.results) ? data.results : []));
            const shown = renderEntityResults(rows);
            if (entityStatus) entityStatus.textContent = shown ? "Entity 360 results (" + String(Math.min(shown, ENTITY_SEARCH_TOP)) + "):" : "No entities matched.";
            return;
          }
          if (entityStatus) entityStatus.textContent = "Entity search unavailable (" + String(res ? res.status : "err") + ").";
        } catch (err) {
          if (err && err.isPlaneTimeout) {
            if (entityStatus) entityStatus.textContent = "Plane search timed out (4s).";
          } else if (err && err.message !== "aborted") {
            if (entityStatus) entityStatus.textContent = "Entity search failed.";
          }
        }
        return;
      }
      const fx = global.AVD_BUDDY_FIXTURES;
      const needle = trimmed.toLowerCase();
      const pool = (fx && Array.isArray(fx.DEMO_ENTITIES)) ? fx.DEMO_ENTITIES : [];
      const hits = pool.filter((e) => {
        const planeOk = selectedPlane === "all" || (Array.isArray(e.planes) && e.planes.includes(selectedPlane));
        const txt = (String(e.displayLabel || "") + " " + String(e.opaqueRef || "") + " " + String(e.entityType || "")).toLowerCase();
        return planeOk && txt.includes(needle);
      });
      if (entityStatus) entityStatus.textContent = hits.length ? "Entity 360 demo results (" + String(hits.length) + "):" : "No demo entities matched.";
      renderEntityResults(hits);
    }

    function openPalette() {
      if (!dlg.open) dlg.showModal();
      if (search) {
        search.value = "";
        filterItems("");
        clearEntityResults();
        search.focus();
      }
    }

    function filterItems(q) {
      const needle = String(q || "").trim().toLowerCase();
      for (const item of items) {
        const cmd = item.getAttribute("data-cmd") || "";
        const disabledPlacement = !placementEnabled && (cmd === "artifact:placement" || cmd === "slash:/rightsize" || cmd === "slash:/place");
        item.hidden = disabledPlacement || Boolean(needle && !item.textContent.toLowerCase().includes(needle));
      }
    }

    if (openBtn && !("commandForElement" in HTMLButtonElement.prototype)) {
      openBtn.addEventListener("click", openPalette);
    }

    document.addEventListener("keydown", (ev) => {
      if ((ev.ctrlKey || ev.metaKey) && ev.key.toLowerCase() === "k") {
        ev.preventDefault();
        openPalette();
      }
    });

    if (search) {
      search.addEventListener("input", () => {
        filterItems(search.value);
        if (searchDebounceTimer) clearTimeout(searchDebounceTimer);
        if (searchAbortController) searchAbortController.abort();
        const val = search.value;
        searchDebounceTimer = setTimeout(() => { runEntitySearch(val); }, ENTITY_SEARCH_DEBOUNCE_MS);
      });
    }

    if (!("closedBy" in HTMLDialogElement.prototype)) {
      let pressedOutside = false;
      const outside = (e) => {
        const r = dlg.getBoundingClientRect();
        return e.clientX < r.left || e.clientX > r.right || e.clientY < r.top || e.clientY > r.bottom;
      };
      dlg.addEventListener("pointerdown", (e) => { pressedOutside = outside(e); });
      dlg.addEventListener("pointerup", (e) => { if (pressedOutside && outside(e)) dlg.close(); });
    }

    dlg.addEventListener("close", () => {
      dlg.returnValue = "";
      if (searchDebounceTimer) clearTimeout(searchDebounceTimer);
      if (searchAbortController) searchAbortController.abort();
    });

    for (const item of items) {
      item.addEventListener("click", () => {
        const cmd = item.getAttribute("data-cmd") || "";
        dlg.close();
        if (cmd.startsWith("artifact:")) {
          selectTab(cmd.slice("artifact:".length), { openPane: true });
        } else if (cmd.startsWith("slash:")) {
          const input = document.getElementById("composer-input");
          if (input) {
            input.value = cmd.slice("slash:".length);
            input.focus();
          }
        } else if (cmd === "nav:status") {
          const pill = document.getElementById("switch-pill");
          if (pill) pill.click();
        } else if (cmd === "nav:settings") {
          const settingsBtn = document.getElementById("wb-settings-btn");
          if (settingsBtn) settingsBtn.click();
        }
      });
    }
  }

  function wireWorkbench() {
    const tabs = Array.from(document.querySelectorAll(".wb-tab"));
    for (let i = 0; i < tabs.length; i += 1) {
      tabs[i].addEventListener("click", () => selectTab(tabs[i].getAttribute("data-tab")));
      tabs[i].addEventListener("keydown", (ev) => {
        let next = -1;
        if (ev.key === "ArrowRight") next = (i + 1) % tabs.length;
        if (ev.key === "ArrowLeft") next = (i - 1 + tabs.length) % tabs.length;
        if (ev.key === "Home") next = 0;
        if (ev.key === "End") next = tabs.length - 1;
        if (next >= 0) {
          ev.preventDefault();
          selectTab(tabs[next].getAttribute("data-tab"), { focus: true });
        }
      });
    }

    document.querySelectorAll(".wb-plane-pill").forEach((btn) => {
      btn.addEventListener("click", () => setPlaneFilter(btn.getAttribute("data-plane") || "all"));
    });

    const profSel = document.getElementById("wb-profile-select");
    if (profSel) {
      profSel.addEventListener("change", async () => {
        if (!isLocalExecuteAllowed()) return;
        const pid = profSel.value;
        try {
          const res = await fetch("/api/local/profiles/activate", {
            method: "POST",
            headers: { "Content-Type": "application/json", "X-AVD-CSRF": localCsrfToken },
            body: JSON.stringify({ profileId: pid })
          });
          if (res && res.ok) {
            const data = await res.json().catch(() => null);
            if (data && typeof data.csrfToken === "string") {
              localCsrfToken = data.csrfToken;
            }
            if (data && data.activeProfile) activeProfile = data.activeProfile;
            else {
              const found = localProfiles.find((x) => x && x.profileId === pid);
              if (found) activeProfile = found;
            }
            currentPostureEnv = null;
            currentEntity360 = null;
            currentPlanEnv = null;
            renderProfileBadge();
            loadArtifact(activeTab);
          }
        } catch (_err) {
        }
      });
    }

    document.querySelectorAll("[data-open-artifact]").forEach((btn) => {
      btn.addEventListener("click", () => selectTab(btn.getAttribute("data-open-artifact"), { openPane: true }));
    });

    const toggleBtn = document.getElementById("wb-artifacts-toggle");
    const closeBtn = document.getElementById("wb-art-close");
    const pane = document.getElementById("artifact-pane");
    if (toggleBtn && pane) {
      toggleBtn.addEventListener("click", () => {
        const nextOpen = !pane.classList.contains("open");
        pane.classList.toggle("open", nextOpen);
        toggleBtn.setAttribute("aria-expanded", nextOpen ? "true" : "false");
      });
    }
    if (closeBtn && pane) {
      closeBtn.addEventListener("click", () => {
        pane.classList.remove("open");
        if (toggleBtn) toggleBtn.setAttribute("aria-expanded", "false");
      });
    }

    document.querySelectorAll("[data-slash]").forEach((btn) => {
      btn.addEventListener("click", () => {
        const input = document.getElementById("composer-input");
        if (input) {
          input.value = btn.getAttribute("data-slash") || "";
          input.focus();
        }
      });
    });

    document.querySelectorAll("[data-mention]").forEach((btn) => {
      btn.addEventListener("click", () => {
        const input = document.getElementById("composer-input");
        if (input) {
          const tok = btn.getAttribute("data-mention") || "";
          input.value = (input.value ? input.value + " " : "") + tok + " ";
          input.focus();
        }
      });
    });

    wireAdopterTheme();
    wireDialog();
    renderProfileBadge();
    syncProfileSwitcher();
    let isSim = false;
    try {
      const p = new URLSearchParams(window.location.search);
      isSim = p.get("sim") === "1" || p.get("demo") === "1";
    } catch (_err) {
      isSim = false;
    }
    if (isSim && global.AVD_BUDDY_FIXTURES) {
      renderInbox(global.AVD_BUDDY_FIXTURES.inboxItems || (global.AVD_BUDDY_FIXTURES.INITIAL_STATUS && global.AVD_BUDDY_FIXTURES.INITIAL_STATUS.inboxItems), "ok");
      if (global.AVD_BUDDY_FIXTURES.missionOverview) {
        onMissionUpdate(global.AVD_BUDDY_FIXTURES.missionOverview);
      }
    }
    const hashPlan = pendingDeepLinkPlanHash || extractPlanHashFromHash(typeof window !== "undefined" && window.location && window.location.hash);
    if (hashPlan) {
      selectTab("plan", { openPane: true, planHash64: hashPlan });
    } else {
      selectTab("posture");
    }
    if (typeof window !== "undefined" && typeof window.addEventListener === "function") {
      window.addEventListener("hashchange", () => {
        const nextPlan = extractPlanHashFromHash(window.location && window.location.hash);
        if (nextPlan) {
          selectTab("plan", { openPane: true, planHash64: nextPlan });
        }
      });
    }
  }

  function isBlockedGitHubPagesHost() {
    return (
      typeof window !== "undefined" &&
      typeof window.location !== "undefined" &&
      typeof window.location.hostname === "string" &&
      window.location.hostname.toLowerCase().endsWith(".github.io")
    );
  }

  async function detectRuntimeTier() {
    if (isBlockedGitHubPagesHost()) {
      return;
    }
    if (typeof window.AVD_WORKBENCH_STATIC_URL === "string" && window.AVD_WORKBENCH_STATIC_URL) {
      hostedStaticBaseUrl = safeStaticBaseUrl(window.AVD_WORKBENCH_STATIC_URL);
    }
    const params = new URLSearchParams(window.location.search);
    const host = (window.location.hostname || "").toLowerCase();
    if (
      window.location.protocol === "file:" ||
      params.get("sim") === "1" ||
      params.get("demo") === "1" ||
      host === "buddy.avd-ops.dev" ||
      host === "avd-ops.app"
    ) {
      runtimeTier = "demo";
      isStaticDemo = true;
      return;
    }
    try {
      const statusReq =
        window.__avdWorkbenchStatusPromise ||
        (window.__avdWorkbenchStatusPromise = fetch("/api/status", {
          headers: { Accept: "application/json" },
          cache: "no-store"
        }).then(async (r) => ({
          status: r.status,
          ok: r.ok,
          data: r.ok ? await r.json().catch(() => null) : null
        })));
      const res = await statusReq;
      if (res.status === 401) {
        isUnauthenticated = true;
        return;
      }
      if (res.status === 404) {
        runtimeTier = "demo";
        isStaticDemo = true;
        return;
      }
      if (res.ok && res.data) {
        isUnauthenticated = false;
        isStaticDemo = false;
        const statusData = res.data;
        if (statusData && typeof statusData.runtimeTier === "string" && statusData.runtimeTier) {
          runtimeTier = statusData.runtimeTier;
        }
        if (statusData && typeof statusData.zoneABaseUrl === "string" && statusData.zoneABaseUrl) {
          hostedStaticBaseUrl = safeStaticBaseUrl(statusData.zoneABaseUrl);
        }
        onStatusUpdate(statusData);
        if (isLocalExecuteAllowed()) {
          await loadLocalSessionAndProfiles();
        }
      }
    } catch (_err) {
    }
  }

  applyAdopterTheme(readAdopterTheme());

  const bridgeApi = {
    ensureLocalSession: exchangeLocalFragmentToken,
    onStatusUpdate: onStatusUpdate,
    onMissionUpdate: onMissionUpdate,
    onPlacementUpdate: onPlacementUpdate,
    setMissionEnabled: setMissionEnabled,
    setPlacementEnabled: setPlacementEnabled,
    selectTab: selectTab,
    renderInbox: renderInbox
  };

  const exportedApi = {
    PLANE_KEYS: PLANE_KEYS,
    ENTITY_SEARCH_DEBOUNCE_MS: ENTITY_SEARCH_DEBOUNCE_MS,
    ENTITY_SEARCH_TIMEOUT_MS: ENTITY_SEARCH_TIMEOUT_MS,
    ENTITY_SEARCH_TOP: ENTITY_SEARCH_TOP,
    ENTITY_SEARCH_MAX_PAGES: ENTITY_SEARCH_MAX_PAGES,
    PLACEMENT_LABELS: PLACEMENT_LABELS,
    STATIC_LEARN_ALLOWLIST: STATIC_LEARN_ALLOWLIST,
    CENTER_ATTENTION_CODES: CENTER_ATTENTION_CODES,
    MISSION_ONLY_ATTENTION_CODES: MISSION_ONLY_ATTENTION_CODES,
    safeLearnHref: safeLearnHref,
    renderPosture: renderPosture,
    renderEntity360: renderEntity360,
    openEntity360: openEntity360,
    renderMission: renderMission,
    renderPlan: renderPlan,
    renderEvidence: renderEvidence,
    renderDeploy: renderDeploy,
    renderBenchmark: renderBenchmark,
    renderPlacement: renderPlacement,
    renderAttentionStrip: renderAttentionStrip,
    renderInbox: renderInbox,
    setPlaneFilter: setPlaneFilter,
    exchangeLocalFragmentToken: exchangeLocalFragmentToken,
    prefillComposerDraft: prefillComposerDraft,
    setMissionEnabled: setMissionEnabled,
    setPlacementEnabled: setPlacementEnabled,
    selectTab: selectTab,
    loadArtifact: loadArtifact,
    jumpToCitation: jumpToCitation
  };
  if (typeof module === "object" && module && module.exports) {
    module.exports = exportedApi;
  }
  if (global) {
    global.AvdWorkbench = exportedApi;
    global.AVDWorkbenchBridge = bridgeApi;
  }

  if (typeof document !== "undefined" && typeof document.addEventListener === "function") {
    document.addEventListener("DOMContentLoaded", async () => {
      if (isBlockedGitHubPagesHost()) {
        return;
      }
      if (!isExplicitSimQuery()) {
        await exchangeLocalFragmentToken();
      }
      await detectRuntimeTier();
      wireWorkbench();
    });
  }
})(typeof window !== "undefined" ? window : globalThis);

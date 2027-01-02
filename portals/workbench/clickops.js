/* Lazy-loaded ClickOps runbook inspector and Tier 1 HITL runner (ADR 0086 Phase 3, clickops-runbook/v1).
   Community research project, not for production, provided as is; not affiliated with the author's employer or Microsoft.
   Pure DOM API (createElement / textContent); zero innerHTML; zero inline script/style; zero LLM runtime calls. */
(function (global) {
  "use strict";

  const DEMO_RUNBOOKS = [
    {
      runbookId: "clickops.m365.service-health-alert-prefs",
      title: "M365 Service Health Email Preferences",
      plane: "m365",
      riskTier: "L2-Standard",
      apiGap: true,
      apiRecheckAfter: "2027-07-01",
      pinnedOrigin: "https://admin.microsoft.com",
      runbookSha256: "catalog-sha256-pinned-locally",
      manualFallbackSteps: [
        "Open the pinned M365 Admin Center origin for your cloud and verify the active tenant header.",
        "Navigate to Health > Service health > Preferences > Email.",
        "Update the target notification preference and select Save."
      ]
    },
    {
      runbookId: "clickops.pac.monitor-alert-rule",
      title: "Power Platform Monitor Custom Alert Rule",
      plane: "power-platform",
      riskTier: "L2-Standard",
      apiGap: true,
      apiRecheckAfter: "2027-07-01",
      pinnedOrigin: "https://admin.powerplatform.microsoft.com",
      runbookSha256: "catalog-sha256-pinned-locally",
      manualFallbackSteps: [
        "Open the pinned Power Platform admin center origin for your cloud and verify the active tenant header.",
        "In the navigation pane, select Monitor > Alerts, then open the Alert rules tab (requires a managed environment).",
        "Select + Alert rule, complete the rule details, and select Save."
      ]
    },
    {
      runbookId: "clickops.entra.id-protection-risk-alerts",
      title: "Entra ID Protection Users at Risk Alert Settings",
      plane: "entra",
      riskTier: "L3",
      apiGap: true,
      apiRecheckAfter: "2027-07-01",
      pinnedOrigin: "https://entra.microsoft.com",
      runbookSha256: "catalog-sha256-pinned-locally",
      manualFallbackSteps: [
        "Open the pinned Microsoft Entra admin center origin for your cloud (Security Administrator + Entra ID P2 or Entra Suite).",
        "Navigate to ID Protection > Dashboard > Users at risk detected alerts.",
        "Review risk level and recipients, then select Save only after L3 approval."
      ]
    }
  ];

  function el(tag, cls, text) {
    const n = document.createElement(tag);
    if (cls) n.className = cls;
    if (text !== undefined && text !== null) n.textContent = String(text);
    return n;
  }

  function renderFallbackList(container, steps) {
    const det = el("details", "wb-clickops-fallback");
    det.appendChild(el("summary", "", "Manual fallback steps (" + String(steps.length) + ")"));
    const ol = el("ol", "wb-art-list");
    for (const s of steps) ol.appendChild(el("li", "wb-art-row", s));
    det.appendChild(ol);
    container.appendChild(det);
  }

  function mount(container, ctx) {
    if (!container) return;
    container.replaceChildren();
    const allowLocal = Boolean(ctx && ctx.isLocalExecuteAllowed);
    const csrf = (ctx && typeof ctx.getCsrfToken === "function") ? ctx.getCsrfToken() : "";
    const statusBox = el("div", "wb-art-meta", "");
    statusBox.setAttribute("aria-live", "polite");

    const drawList = (runbooks, cloud) => {
      container.replaceChildren();
      container.appendChild(el("h3", "wb-art-h", "ClickOps Runbooks (apiGap: true)"));
      container.appendChild(el("p", "wb-art-meta", (allowLocal ? "Tier 1 local headed HITL" : "Read-only inspection") + " · zero-LLM runtime · cloud: " + String(cloud || "commercial")));
      container.appendChild(statusBox);

      for (const rb of runbooks) {
        const card = el("div", "wb-art-card wb-clickops-card");
        card.appendChild(el("strong", "", rb.title || rb.runbookId));
        card.appendChild(el("div", "wb-art-sub", rb.runbookId + " · " + rb.plane + " · " + rb.riskTier + " · recheck " + rb.apiRecheckAfter));
        const origin = rb.pinnedOrigin || ((rb.allowedOriginsByCloud && rb.allowedOriginsByCloud[cloud]) ? rb.allowedOriginsByCloud[cloud][0] : "");
        if (origin) card.appendChild(el("div", "wb-art-sub", "Pinned origin: " + origin));
        card.appendChild(el("div", "wb-art-sub", "SHA-256: " + String(rb.runbookSha256 || "").slice(0, 12)));
        renderFallbackList(card, Array.isArray(rb.manualFallbackSteps) ? rb.manualFallbackSteps : []);

        if (allowLocal) {
          const targetInput = el("input", "wb-clickops-input");
          targetInput.type = "text";
          targetInput.placeholder = "Target ref (e.g. alert-group-01)";
          targetInput.setAttribute("aria-label", "Target reference for " + rb.runbookId);

          const confirmInput = el("input", "wb-clickops-input");
          confirmInput.type = "text";
          confirmInput.placeholder = rb.riskTier === "L3" ? "Type " + rb.runbookId + ":<target>" : "Type exact target to confirm";
          confirmInput.setAttribute("aria-label", "Typed confirmation for " + rb.runbookId);

          const overrideInput = el("input", "wb-clickops-input");
          overrideInput.type = "text";
          overrideInput.placeholder = "Override reason (>=8 chars) if witness dissents";
          overrideInput.setAttribute("aria-label", "Witness override reason for " + rb.runbookId);
          overrideInput.hidden = true;

          let previewToken = "";
          let planHash64 = "";
          let latestVerdict = null;

          const preBtn = el("button", "buddy-small-btn", "Preview (read-only)");
          preBtn.type = "button";
          const witBtn = el("button", "buddy-small-btn", "Witness");
          witBtn.type = "button";
          witBtn.disabled = true;
          const comBtn = el("button", "buddy-small-btn", "Commit");
          comBtn.type = "button";
          comBtn.disabled = true;

          const syncCommitState = () => {
            if (!previewToken || !latestVerdict) {
              comBtn.disabled = true;
              overrideInput.hidden = true;
              return;
            }
            const v = String(latestVerdict.verdict || "");
            if (latestVerdict.deterministicGatePassed !== true) {
              comBtn.disabled = true;
              overrideInput.hidden = true;
              return;
            }
            if (v === "approve" || v === "warn") {
              overrideInput.hidden = true;
              comBtn.disabled = false;
              return;
            }
            if (v === "dissent" || v === "error") {
              overrideInput.hidden = false;
              comBtn.disabled = overrideInput.value.trim().length < 8;
              return;
            }
            comBtn.disabled = true;
          };

          overrideInput.addEventListener("input", syncCommitState);

          const cardMsg = el("div", "wb-art-sub", "");
          cardMsg.setAttribute("aria-live", "polite");

          preBtn.addEventListener("click", async () => {
            const target = targetInput.value.trim();
            if (!target) {
              cardMsg.textContent = "Enter a target reference before preview.";
              return;
            }
            cardMsg.textContent = "Previewing...";
            latestVerdict = null;
            try {
              const res = await fetch("/api/local/clickops/preview", {
                method: "POST",
                headers: { "Content-Type": "application/json", "X-AVD-CSRF": csrf },
                body: JSON.stringify({ runbookId: rb.runbookId, targetRef: target })
              });
              const data = await res.json();
              if (!res.ok) {
                previewToken = "";
                planHash64 = "";
                witBtn.disabled = true;
                syncCommitState();
                cardMsg.textContent = "Blocked (" + String(data.error || res.status) + "): follow manual fallback steps.";
                return;
              }
              previewToken = data.previewToken || "";
              planHash64 = (data.plan && data.plan.planHash64) || "";
              witBtn.disabled = !planHash64;
              syncCommitState();
              cardMsg.textContent = "Previewed planHash64=" + String(planHash64).slice(0, 12) + " · run Witness before commit.";
            } catch (_err) {
              previewToken = "";
              planHash64 = "";
              witBtn.disabled = true;
              syncCommitState();
              cardMsg.textContent = "Preview unavailable; follow manual fallback steps.";
            }
          });

          witBtn.addEventListener("click", async () => {
            if (!planHash64) return;
            cardMsg.textContent = "Running cold witness...";
            try {
              const res = await fetch("/api/local/witness", {
                method: "POST",
                headers: { "Content-Type": "application/json", "X-AVD-CSRF": csrf },
                body: JSON.stringify({ planHash64: planHash64 })
              });
              const data = await res.json();
              if (!res.ok) {
                latestVerdict = null;
                syncCommitState();
                cardMsg.textContent = "Witness error (" + String(data.error || res.status) + ").";
                return;
              }
              latestVerdict = data;
              syncCommitState();
              const v = String(data.verdict || "error");
              const extra = (v === "dissent" || v === "error")
                ? (data.deterministicGatePassed === true ? " · provide override reason (>=8 chars) or revise." : " · deterministic block (non-overridable).")
                : " · ready for typed confirm + commit.";
              cardMsg.textContent = "Witness verdict: " + v + " (" + String(data.modelFamily || "witness") + ")" + extra;
            } catch (_err) {
              latestVerdict = null;
              syncCommitState();
              cardMsg.textContent = "Witness call failed; commit stays blocked.";
            }
          });

          comBtn.addEventListener("click", async () => {
            if (!previewToken || !latestVerdict) return;
            cardMsg.textContent = "Committing...";
            const body = { previewToken: previewToken, confirmText: confirmInput.value };
            const v = String(latestVerdict.verdict || "");
            if (v === "dissent" || v === "error") {
              body.witnessOverride = {
                witnessId: String(latestVerdict.witnessId || ""),
                planHash64: planHash64,
                reason: overrideInput.value.trim()
              };
            }
            try {
              const res = await fetch("/api/local/clickops/commit", {
                method: "POST",
                headers: { "Content-Type": "application/json", "X-AVD-CSRF": csrf },
                body: JSON.stringify(body)
              });
              const data = await res.json();
              if (!res.ok) {
                cardMsg.textContent = "Blocked (" + String(data.error || res.status) + "): " + String(data.detail || "see manual fallback.");
                return;
              }
              previewToken = "";
              planHash64 = "";
              latestVerdict = null;
              witBtn.disabled = true;
              syncCommitState();
              cardMsg.textContent = "Committed and verified.";
            } catch (_err) {
              cardMsg.textContent = "Commit failed; follow manual fallback steps.";
            }
          });

          const row = el("div", "wb-clickops-actions");
          row.appendChild(targetInput);
          row.appendChild(preBtn);
          row.appendChild(witBtn);
          row.appendChild(overrideInput);
          row.appendChild(confirmInput);
          row.appendChild(comBtn);
          card.appendChild(row);
          card.appendChild(cardMsg);
        }
        container.appendChild(card);
      }
    };

    if (!allowLocal) {
      drawList(DEMO_RUNBOOKS, (ctx && ctx.cloud) || "commercial");
      return;
    }

    fetch("/api/local/clickops/runbooks", { headers: { Accept: "application/json" }, cache: "no-store" })
      .then((res) => (res && res.ok ? res.json() : null))
      .then((data) => {
        if (data && Array.isArray(data.runbooks)) drawList(data.runbooks, data.cloud || "commercial");
        else drawList(DEMO_RUNBOOKS, (ctx && ctx.cloud) || "commercial");
      })
      .catch(() => drawList(DEMO_RUNBOOKS, (ctx && ctx.cloud) || "commercial"));
  }

  global.AVD_WORKBENCH_CLICKOPS = { mount: mount };
})(typeof window !== "undefined" ? window : globalThis);

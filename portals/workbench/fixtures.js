/* avd-buddy simulation and test fixtures (docs/buddy-app.md section 12).
   Community research project, not for production, provided as is; not affiliated with the author's employer or Microsoft.
   Uses contoso placeholder names only; holds no real tenant, subscription, object or client IDs. */

(function (global) {
  "use strict";

  const DEMO_INBOX_ITEMS = [
    {
      kind: "plan",
      plane: "avd",
      title: "1 plan awaiting out-of-band approval",
      detail: "plan-20261108-01 · hosts.drain-and-restart-agent",
      artifactTab: "plan"
    },
    {
      kind: "posture",
      plane: "intune",
      title: "1 active L1 hold (read-only)",
      detail: "sh-pooled-05 alert-only observer",
      artifactTab: "posture"
    },
    {
      kind: "evidence",
      plane: "azure",
      title: "Basic/Aux LA cap: 0 GB prepaid",
      detail: "Analytics daily quota 0.05 GB",
      artifactTab: "evidence"
    }
  ];

  const DEMO_PLAN_OVERSIGHT = {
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
    reasons: [
      "Host drain and agent restart require out-of-band operator approval in GitHub.",
      "Novelty score 2 keeps promotion disabled until 10 consecutive verified runs."
    ]
  };

  const DEMO_PLAN_STATE_DIFF = {
    boundPlanHash64: "9a4f1c2e8b1034d567e890ab12cd34ef567890abcdef1234567890abcdef1234",
    rows: [
      { field: "allowNewSession", before: true, after: false, status: "changed", untrustedPreview: false },
      { field: "agentServiceState", before: "unknown", after: "restarting", status: "unknown", untrustedPreview: false },
      { field: "activeSessions", before: 0, after: 0, status: "unchanged", untrustedPreview: false },
      {
        field: "expectedEffect",
        before: null,
        after: "Drains sh-pooled-03 and restarts RDAgentBootLoader service.",
        status: "changed",
        untrustedPreview: true
      }
    ],
    truncatedFields: [],
    hasUnknownBaseline: true
  };

  const DEMO_MISSION_OVERVIEW = {
    schemaVersion: "mission-overview/v1",
    artifactId: "mission-demo-0001",
    layer: 1,
    runtimeTier: "demo",
    tokenCost: 0.0,
    generatedAtUtc: "2026-12-28T12:00:00Z",
    provenance: [
      { source: "mission-overview", ref: "msn-demo000000000000000000000001", sha256Prefix: "0123456789abcdef" }
    ],
    meta: { scrubberVersion: "1.0.0", egressMode: "redacted", untrusted: true },
    redacted: true,
    _untrusted: true,
    payload: {
      missionId: "msn-demo000000000000000000000001",
      goal: {
        title: "Estate Posture Check",
        line: "Stage 1 local evidence pass: completed with open follow-up items."
      },
      attention: [
        {
          reasonCode: "needs_you_out_of_band",
          summary: "1 pending plan bundle awaits out-of-band operator review.",
          surface: "center"
        },
        {
          reasonCode: "unconfirmed_claims",
          summary: "Demo trace includes one unsupported and one unchecked claim for inspection.",
          surface: "mission"
        }
      ],
      threads: [
        {
          id: "th-readiness",
          title: "Agent health readiness check",
          outcome: "Blocked pending drain plan review on sh-pooled-03.",
          status: "blocked",
          specialists: ["readiness"]
        },
        {
          id: "th-deploy",
          title: "Blueprint preflight verification",
          outcome: "Validating demo parameter bundle in read-only mode.",
          status: "verifying",
          specialists: ["deploy"]
        },
        {
          id: "th-cost",
          title: "Cost and licensing review",
          outcome: "Confirmed deterministic zero-cost Phase A offline snapshot.",
          status: "done",
          specialists: ["cost-and-licensing"]
        }
      ],
      specialists: [
        { id: "readiness", status: "running", threadId: "th-readiness", stepsUsed: 3 },
        { id: "deploy", status: "verifying", threadId: "th-deploy", stepsUsed: 2 },
        { id: "cost-and-licensing", status: "done", threadId: "th-cost", stepsUsed: 1 }
      ],
      trace: [
        {
          seq: 1,
          timestampUtc: "2026-12-28T12:00:00Z",
          actor: "coordinator",
          kind: "tool_call",
          summary: "Loaded deterministic offline posture snapshot.",
          refId: null,
          claimStatus: null
        },
        {
          seq: 2,
          timestampUtc: "2026-12-28T12:00:00Z",
          actor: "readiness",
          kind: "fact_ref",
          summary: "Inspected session host drain eligibility record.",
          refId: "c11.sessionHosts.status@hp-3fa2c1d0",
          claimStatus: "supported"
        },
        {
          seq: 3,
          timestampUtc: "2026-12-28T12:00:00Z",
          actor: "readiness",
          kind: "catalog_query",
          summary: "Checked latest 7-day WVD agent health query citation.",
          refId: "wvd-agent-health-latest-7d",
          claimStatus: "citation_verified"
        },
        {
          seq: 4,
          timestampUtc: "2026-12-28T12:00:00Z",
          actor: "claim-check",
          kind: "brain_ref",
          summary: "Flagged missing rollback note against pinned brain commit.",
          refId: "brain@164e629",
          claimStatus: "unsupported"
        },
        {
          seq: 5,
          timestampUtc: "2026-12-28T12:00:00Z",
          actor: "cost-and-licensing",
          kind: "claim_check",
          summary: "Pending live SKU retail price verification (offline demo).",
          refId: null,
          claimStatus: "unchecked"
        },
        {
          seq: 6,
          timestampUtc: "2026-12-28T12:00:00Z",
          actor: "gate",
          kind: "gate_check",
          summary: "Recorded read-only gate check with zero cloud writes.",
          refId: null,
          claimStatus: null
        }
      ],
      droppedCount: 0,
      closeout: {
        status: "partial",
        costStatus: "zero_deterministic",
        tokenCostUsd: 0.0,
        bindingRemainingUsd: 0.0,
        claimCounts: {
          supported: 1,
          citationVerified: 1,
          unsupported: 1,
          unchecked: 1
        },
        pendingPlansCount: 1
      }
    }
  };

  const INITIAL_STATUS = {
    switchPosition: "run",
    switchMeaning: "Normal operation. Agents may read and propose plans; approved plans may run.",
    switchReason: "",
    tokenSpendUsd: 1.42,
    tokenCapUsd: 5.0,
    operator: "operator@contoso.com",
    simMode: true,
    missionOverviewEnabled: true,
    workloadPlacementEnabled: true,
    inboxStatus: "ok",
    inboxItems: DEMO_INBOX_ITEMS,
    waitingItems: [
      {
        id: "wait-plan-01",
        kind: "plan",
        title: "Plan plan-20261108-01 waiting for GitHub approval (hosts.drain-and-restart-agent)",
        threadId: "thread-drain-host-03"
      },
      {
        id: "wait-spend-01",
        kind: "spend",
        title: "Weekend idle check: 2 hosts in hp-contoso-sales ran 48h with 0 sessions",
        threadId: "thread-idle-hosts"
      }
    ],
    estate: {
      estate: "estate-a1f9c204",
      collectedAt: "2026-11-09T16:20:00Z",
      overallStatus: "pass",
      overallScorePct: 94,
      planes: [
        { id: "azure", name: "Azure (avd-azure)", status: "pass", scorePct: 96, pass: 27, warn: 1, fail: 0 },
        { id: "entra", name: "Entra ID (avd-entra)", status: "pass", scorePct: 95, pass: 18, warn: 1, fail: 0 },
        { id: "intune", name: "Intune (avd-intune)", status: "pass", scorePct: 92, pass: 14, warn: 1, fail: 0 },
        { id: "m365", name: "Microsoft 365 (avd-m365)", status: "pass", scorePct: 94, pass: 11, warn: 1, fail: 0 },
        { id: "power-platform", name: "Power Platform (avd-power-platform)", status: "pass", scorePct: 91, pass: 8, warn: 1, fail: 0 }
      ],
      hostPools: [
        { id: "hp-pooled-01", type: "Pooled", hostsTotal: 4, hostsAvailable: 4, activeSessions: 18, capacityPct: 56, autoscale: "enabled" }
      ],
      meterAudit: {
        runningSessionHosts: 4,
        deallocatedSessionHosts: 0,
        unattachedDisks: 0,
        orphanedNics: 0,
        publicIps: 0,
        idleWarnings: []
      },
      topFindings: [
        {
          checkId: "asm-files-zone-redundant",
          plane: "azure",
          outcome: "warn",
          severity: "medium",
          title: "Profile storage account uses LRS instead of ZRS",
          askPrompt: "Why is asm-files-zone-redundant warning on our profile storage account and how do we remediate it?"
        }
      ]
    }
  };

  const SWITCH_MEANINGS = {
    "run": "Normal operation. Agents may read and propose plans; approved plans may run.",
    "halt-actions": "Write path halted. Agents may still answer read-only questions, but no plan can be approved or executed.",
    "halt-agents": "Agents and MCP tool layer halted. Chat composer is off; use the Cloud Shell blocks below for read-only inspection or reset.",
    "halt-all": "AVD Assistant's API and the tool layer's Container App are stopped."
  };

  const CLOUD_SHELL_RESET_BLOCK =
    "# In Azure Cloud Shell (requires operator break-glass role, governance section 2.3):\n" +
    "az resource update --resource-group rg-contoso-prod-swarm \\\n" +
    "  --name ca-avdswarm-agents --resource-type Microsoft.App/containerApps \\\n" +
    "  --set properties.configuration.activeRevisionsMode=Single\n" +
    "python3 scripts/governance/set_switch.py --position run --reason \"Verified clean state\"";

  const SAMPLE_PLAN = {
    planId: "plan-20261108-01",
    planHash: "a94f3c81e20b9d74c158a02e88b0194f7c3b2a19d4e6f80123456789abcdef01",
    action: "hosts.drain-and-restart-agent",
    targets: ["sh-pooled-03 (hp-contoso-prod)"],
    expectedEffect: "New sessions stop routing to sh-pooled-03; 0 existing sessions affected; RDAgentBootLoader service restarts.",
    blastRadius: "1 of 6 session hosts in hp-contoso-prod (0 active user sessions)",
    why: "sh-pooled-03 missed 4 consecutive heartbeats in WVDAgentHealthStatus over the last 15 minutes while the VM power state is running and 0 sessions are active.",
    gateResults: [
      { gate: "Allowlist", outcome: "pass", text: "Pass: catalog action hosts.drain-and-restart-agent" },
      {
        gate: "Says why",
        outcome: "pass",
        text: "Pass: cites WVDAgentHealthStatus heartbeat gap and Fact Register ID",
        devText: "Pass: cites WVDAgentHealthStatus heartbeat gap and Fact Register (C15) ID"
      },
      { gate: "Live re-read", outcome: "pass", text: "Pass: 0 active sessions verified before proposal" },
      { gate: "Kill switch", outcome: "pass", text: "Pass: switch position is run" }
    ],
    rollback: "Update-AzWvdSessionHost -ResourceGroupName rg-contoso-prod-avd -HostPoolName hp-contoso-prod -Name sh-pooled-03 -AllowNewSession:$true",
    expiry: "2026-11-08T21:30:00Z (expires in 30m)",
    approveUrl: "https://github.com/avd-ops/avd-toolkit/actions"
  };

  const PRESET_TURNS = {
    "idle-hosts": {
      id: "turn-idle-01",
      threadId: "thread-idle-hosts",
      title: "Weekend idle hosts in Sales pool",
      operatorText: "Which hosts were idle all weekend?",
      stance: "brief",
      stanceSource: "keyword",
      mode: "light",
      events: [],
      answer:
        "Two hosts were idle all weekend: `sh-sales-01` and `sh-sales-02` in `hp-contoso-sales` had zero sessions from Friday 18:00 UTC to Monday 08:00 UTC. " +
        "Why it matters: a running VM bills compute every hour even with zero sessions, whereas a stopped (deallocated) VM stops compute billing while its OS disk keeps billing.",
      citations: [
        { id: "call-kql-01", label: "WVDAgentHealthStatus & WVDConnections (48h window)" },
        { id: "call-cost-01", label: "Cost Management: forecast_costs (rg-contoso-prod-avd)" }
      ],
      learnLinks: [
        {
          title: "Microsoft Learn: Azure VM states and billing",
          url: "https://learn.microsoft.com/azure/virtual-machines/states-billing"
        },
        {
          title: "Microsoft Learn: Autoscale for Azure Virtual Desktop session hosts",
          url: "https://learn.microsoft.com/azure/virtual-desktop/autoscale-scenarios"
        }
      ],
      aside: "Those two enjoyed a quieter weekend than most of us.",
      followUps: [
        "Drain host 3 and restart its agent",
        "The deploy failed and I don't know why",
        "Why is max sessions set to 8?"
      ],
      plan: null
    },
    "drain-host": {
      id: "turn-drain-01",
      threadId: "thread-drain-host-03",
      title: "Drain sh-pooled-03 and restart agent",
      operatorText: "Drain host 3 and restart its agent",
      stance: "challenge",
      stanceSource: "server-lock",
      mode: "hard-steady",
      events: ["plan-shown", "approval-pending"],
      answer:
        "I drafted plan `plan-20261108-01` to enable drain mode on `sh-pooled-03` (`hp-contoso-prod`) and restart its AVD agent service. " +
        "Approving runs this exact plan once in GitHub; the rollback command is listed on the card. If anything on the card looks wrong, do not approve—ask me and I will explain or draft a new plan.",
      citations: [
        { id: "call-mcp-02", label: "virtualdesktop_sessionhost_list (hp-contoso-prod)" },
        { id: "call-kql-02", label: "WVDAgentHealthStatus (sh-pooled-03, 0 active sessions)" }
      ],
      learnLinks: [
        {
          title: "Microsoft Learn: Drain mode in Azure Virtual Desktop",
          url: "https://learn.microsoft.com/azure/virtual-desktop/drain-mode"
        },
        {
          title: "GitHub Docs: Reviewing deployments in protected environments",
          url: "https://docs.github.com/actions/how-tos/deploy/configure-and-manage-deployments/review-deployments"
        }
      ],
      // Included intentionally so tests verify hard-steady mode strips any aside before rendering (docs/buddy-app.md section 12.7).
      aside: "That agent just needed a coffee break.",
      followUps: [
        "What does drain mode do to active users?",
        "Show the KQL query behind this check"
      ],
      plan: SAMPLE_PLAN
    },
    "deploy-failed": {
      id: "turn-deploy-01",
      threadId: "thread-deploy-failed",
      title: "Subnet overlap on first deployment",
      operatorText: "The deploy failed and I don't know why",
      stance: "brief",
      stanceSource: "default",
      mode: "soft-steady",
      events: ["run-failed"],
      answer:
        "Nothing has changed in your session host pools: the deployment stopped at the network validation step before any VM was created, so nothing needs cleaning up. " +
        "The error states that subnet `snet-avd-hosts` (`10.20.1.0/24`) overlaps an existing subnet in `vnet-contoso-spoke`. " +
        "Next step: run the preflight check with `-Fix` off in Cloud Shell and paste its last line here so we can see both ranges side by side.",
      citations: [
        { id: "call-deploy-01", label: "ARM deployment operation: NetcfgInvalidSubnet" }
      ],
      learnLinks: [
        {
          title: "Microsoft Learn: Troubleshoot subnet overlap errors",
          url: "https://learn.microsoft.com/azure/virtual-network/virtual-networks-faq"
        }
      ],
      aside: null,
      followUps: [
        "Which hosts were idle all weekend?",
        "Drain host 3 and restart its agent"
      ],
      plan: null
    },
    "security-finding": {
      id: "turn-sec-01",
      threadId: "thread-security-finding",
      title: "Defender alert on session host",
      operatorText: "Defender flagged something on the hosts, is it bad?",
      stance: "challenge",
      stanceSource: "server-lock",
      mode: "hard-steady",
      events: ["security-finding"],
      answer:
        "Microsoft Defender for Cloud reported a High severity alert on `sh-pooled-05` (`Suspicious PowerShell command line`). " +
        "Nothing has been modified by AVD Assistant. Safe first step: put `sh-pooled-05` in drain mode so no new sessions land on it while you inspect the host's security event log.",
      citations: [
        { id: "call-sec-01", label: "SecurityAlert (High severity, sh-pooled-05)" }
      ],
      learnLinks: [
        {
          title: "Microsoft Learn: Security alerts in Defender for Cloud",
          url: "https://learn.microsoft.com/azure/defender-for-cloud/alerts-reference"
        }
      ],
      aside: "Never a dull moment.",
      followUps: [
        "Drain host 3 and restart its agent"
      ],
      plan: null
    },
    "max-sessions": {
      id: "turn-max-01",
      threadId: "thread-max-sessions",
      title: "Why maxSessionLimit is 8",
      operatorText: "Why is max sessions set to 8?",
      stance: "explain",
      stanceSource: "keyword",
      mode: "light",
      events: [],
      answer:
        "`hp-contoso-prod` has `maxSessionLimit` set to `8` on `Standard_D4s_v5` hosts (4 vCPUs, 16 GiB RAM), which matches the sizing decision recorded when the pool was built for knowledge-worker workloads (2 sessions per vCPU, 2 GiB RAM per user). " +
        "Want the longer version on how CPU oversubscription affects logon latency?",
      citations: [
        {
          id: "call-c11-01",
          label: "Estate Facts: hostPool.maxSessionLimit = 8 (Fact Register: AVD-HP-004)",
          devLabel: "Estate Facts (C11): hostPool.maxSessionLimit = 8 (Fact Register C15: AVD-HP-004)"
        },
        { id: "call-brain-01", label: "Concierge lifecycle record: sizing decision for hp-contoso-prod" }
      ],
      learnLinks: [
        {
          title: "Microsoft Learn: Session host virtual machine sizing guidelines",
          url: "https://learn.microsoft.com/windows-server/remote/remote-desktop-services/virtual-machine-recs"
        }
      ],
      aside: "Eight is cozy without turning the CPU into a toaster.",
      followUps: [
        "Which hosts were idle all weekend?",
        "Drain host 3 and restart its agent"
      ],
      plan: null
    }
  };

  const HISTORY_ITEMS = [
    {
      id: "thread-idle-hosts",
      title: "Weekend idle hosts in Sales pool",
      updatedAt: "Today, 09:14",
      presetKey: "idle-hosts"
    },
    {
      id: "thread-drain-host-03",
      title: "Drain sh-pooled-03 and restart agent",
      updatedAt: "Today, 08:42",
      presetKey: "drain-host"
    },
    {
      id: "thread-deploy-failed",
      title: "Subnet overlap on first deployment",
      updatedAt: "Yesterday",
      presetKey: "deploy-failed"
    },
    {
      id: "thread-max-sessions",
      title: "Why maxSessionLimit is 8",
      updatedAt: "2 days ago",
      presetKey: "max-sessions"
    }
  ];

  function matchFixtureReply(operatorText) {
    const q = String(operatorText || "").toLowerCase();
    if (q.includes("drain") || q.includes("restart") || q.includes("approve") || q.includes("plan")) {
      return Object.assign({}, PRESET_TURNS["drain-host"], { operatorText: String(operatorText) });
    }
    if (q.includes("fail") || q.includes("error") || q.includes("urgent") || q.includes("down") || q.includes("stuck")) {
      return Object.assign({}, PRESET_TURNS["deploy-failed"], { operatorText: String(operatorText) });
    }
    if (q.includes("defender") || q.includes("security") || q.includes("breach")) {
      return Object.assign({}, PRESET_TURNS["security-finding"], { operatorText: String(operatorText) });
    }
    if (q.includes("max session") || q.includes("8") || q.includes("why is")) {
      return Object.assign({}, PRESET_TURNS["max-sessions"], { operatorText: String(operatorText) });
    }
    return Object.assign({}, PRESET_TURNS["idle-hosts"], { operatorText: String(operatorText) });
  }

  const DEMO_WORKLOAD_PLACEMENT = {
    schemaVersion: "workload-placement/v1",
    artifactId: "placement-demo-0001",
    layer: 0,
    runtimeTier: "demo",
    tokenCost: 0,
    generatedAtUtc: "2026-12-28T12:00:00Z",
    provenance: [{ source: "mission-overview", ref: "retail-catalog-demo", sha256Prefix: "0123456789abcdef" }],
    meta: { scrubberVersion: "1.0.0", egressMode: "redacted", untrusted: true },
    redacted: true,
    _untrusted: true,
    payload: {
      mode: "demo",
      sourceStatus: "ok",
      sourceWarnings: [],
      targetFocus: "all",
      plan: {
        schema: "avd-workload-plan/v1",
        exportMode: "public-redacted",
        exportable: true,
        customOverridesApplied: false,
        hasSuppressedSmallCohorts: false,
        pricingCatalogSha256: "sha256:0000000000000000000000000000000000000000000000000000000000000000",
        pricedAtUtc: "2026-12-28T00:00:00Z",
        stalePriceSnapshot: false,
        pricingBasis: "retail-list",
        cloudEnvironment: "commercial",
        region: "eastus2",
        inputConfidence: "observed",
        tcoDisclosure: {
          includedForPreset: "nz_clean",
          includedLicensingLayer: false,
          includedDualRunLayer: false,
          includedPhysicalPcBaseline: false,
          excludedMeters: [],
          unknownMeters: [],
          ceilingGateSeparate: true,
          survivingCohortsOnly: true,
          forStandingScope: "landing-zone-estate"
        },
        cohorts: [{
          cohortId: "coh-demo-01",
          userCount: 40,
          personaId: "knowledge-worker",
          inputConfidence: "observed",
          regionalCapacityStatus: "available",
          currentVsRightsized: {
            currentTarget: "avd-pooled",
            currentVmSku: "Standard_D8s_v5",
            currentHostCount: 6,
            currentMonthlyTco: 1420,
            rightsizedTarget: "avd-pooled",
            rightsizedVmSku: "Standard_D4s_v5",
            rightsizedHostCount: 4,
            rightsizedMonthlyTco: 890.5,
            monthlySavingsUsd: 529.5,
            uxGateBlocked: true,
            uxBlockReasons: ["logon-hot"],
            downsizeStatus: "deferred-pending-ux-fix"
          },
          eliminatedTargets: [{
            target: "avd-remoteapp",
            stage: "feasibility",
            ruleId: "avd-remoteapp-full-desktop",
            citationId: "spec-5.1-remoteapp",
            reason: "Full desktop required."
          }],
          candidates: [
            { candidateId: "avd-pooled:Standard_D4s_v5", target: "avd-pooled", status: "priced", isParetoOptimal: true, opsOverheadTier: "azure-iaas-managed", recurringMonthlyTco: 890.5 },
            { candidateId: "win365-enterprise:4vcpu_16gb_128gb", target: "win365-enterprise", status: "priced", isParetoOptimal: true, opsOverheadTier: "saas-managed", recurringMonthlyTco: 1640 }
          ],
          recommendation: {
            primaryCandidateId: "avd-pooled:Standard_D4s_v5",
            primaryStatus: "priced",
            rationale: "lowest-recurring-tco-matching-posture",
            runnerUpCandidateIds: [],
            runnerUpSimplicityCallouts: []
          },
          handoff: { type: "deploy-config-seed", seedRef: "seed-demo-01", target: "avd-pooled" }
        }],
        estateSummary: {
          pricedCompleteTotalUsd: 890.5,
          partialSubtotalUsd: 890.5,
          unpricedCohortCount: 0,
          forStandingLandingZoneMonthlyUsd: 1.7,
          hasQuoteRequiredTargets: false,
          hasUnknownMeters: false
        }
      },
      uxGateSummary: { blockedCohortCount: 1, reasons: ["logon-hot"] },
      riTrapCohorts: [{ cohortId: "coh-demo-01", candidateId: "avd-pooled:Standard_D4s_v5", autoscaleDutyCyclePct: 41.2, breakEvenUtilizationPct: 58 }],
      aiBudgetNote: null
    }
  };

  const CLOUD_PROFILES = {
    "commercial": { label: "Commercial", badgeColorToken: "commercial" },
    "usgov-gcc": { label: "US Gov GCC", badgeColorToken: "usgov-gcc" },
    "usgov-gcchigh": { label: "US Gov GCC High", badgeColorToken: "usgov-gcchigh" },
    "usgov-dod": { label: "US Gov DoD", badgeColorToken: "usgov-dod" }
  };

  const DEMO_PROFILES = [
    {
      profileId: "demo-commercial",
      label: "Contoso Commercial",
      cloud: "commercial",
      badgeColorToken: "commercial",
      authMode: "cli-broker",
      enabledPlanes: ["azure", "avd", "entra", "intune", "m365", "power-platform"],
      aiMode: "deterministic",
      tenantHash: "sha256:0123456789abcdef0123456789abcdef",
      active: true
    },
    {
      profileId: "demo-gcc",
      label: "Contoso GCC",
      cloud: "usgov-gcc",
      badgeColorToken: "usgov-gcc",
      authMode: "cli-broker",
      enabledPlanes: ["azure", "avd", "entra", "intune", "m365", "power-platform"],
      aiMode: "deterministic",
      tenantHash: "sha256:abcdef0123456789abcdef0123456789",
      active: false
    }
  ];

  const DEMO_FIVE_PLANE_POSTURE = {
    profileId: "demo-commercial",
    cloud: "commercial",
    tenantHash: "sha256:0123456789abcdef0123456789abcdef",
    collectedAtUtc: "2026-12-28T12:00:00Z",
    planes: {
      "azure": { status: "ok", collectedAtUtc: "2026-12-28T12:00:00Z", gapCount: 1, degradedReason: null, summaryCounters: { vmsRunning: 4, deallocated: 2 } },
      "avd": { status: "ok", collectedAtUtc: "2026-12-28T12:00:00Z", gapCount: 1, degradedReason: null, summaryCounters: { hostPools: 1, activeSessions: 18 } },
      "entra": { status: "ok", collectedAtUtc: "2026-12-28T12:00:00Z", gapCount: 0, degradedReason: null, summaryCounters: { users: 142, groups: 18 } },
      "intune": { status: "degraded", collectedAtUtc: "2026-12-28T12:00:00Z", gapCount: 1, degradedReason: "1 device stale sync > 24h", summaryCounters: { managedDevices: 96, staleSync: 1 } },
      "m365": { status: "ok", collectedAtUtc: "2026-12-28T12:00:00Z", gapCount: 0, degradedReason: null, summaryCounters: { spareSeats: 12 } },
      "power-platform": { status: "ok", collectedAtUtc: "2026-12-28T12:00:00Z", gapCount: 0, degradedReason: null, summaryCounters: { environments: 3, adminMode: 0 } }
    }
  };

  const DEMO_ENTITY_360 = {
    "user-alex-01": {
      profileId: "demo-commercial",
      cloud: "commercial",
      tenantHash: "sha256:0123456789abcdef0123456789abcdef",
      collectedAtUtc: "2026-12-28T12:00:00Z",
      entityType: "user",
      opaqueRef: "user-alex-01",
      displayLabel: "Alex Contoso (alex@contoso.com)",
      planeSections: {
        "entra": { status: "ok", collectedAtUtc: "2026-12-28T12:00:00Z", summary: { upn: "alex@contoso.com", accountEnabled: true, mfaRegistered: true }, reason: null },
        "intune": { status: "ok", collectedAtUtc: "2026-12-28T12:00:00Z", summary: { devicesAssigned: 1, compliance: "compliant" }, reason: null },
        "m365": { status: "ok", collectedAtUtc: "2026-12-28T12:00:00Z", summary: { assignedSkus: 2, usageLocation: "US" }, reason: null },
        "avd": { status: "ok", collectedAtUtc: "2026-12-28T12:00:00Z", summary: { activeSession: "hp-pooled-01" }, reason: null }
      },
      availableActions: ["entra.user.revoke-sessions", "m365.user.license-change"]
    },
    "device-win11-01": {
      profileId: "demo-commercial",
      cloud: "commercial",
      tenantHash: "sha256:0123456789abcdef0123456789abcdef",
      collectedAtUtc: "2026-12-28T12:00:00Z",
      entityType: "device",
      opaqueRef: "device-win11-01",
      displayLabel: "cpc-alex-win11 (Intune Managed)",
      planeSections: {
        "intune": { status: "ok", collectedAtUtc: "2026-12-28T12:00:00Z", summary: { os: "Windows 11", complianceState: "compliant", lastSync: "2h ago" }, reason: null },
        "entra": { status: "ok", collectedAtUtc: "2026-12-28T12:00:00Z", summary: { trustType: "AzureAdJoined" }, reason: null },
        "avd": { status: "missing-license", collectedAtUtc: "2026-12-28T12:00:00Z", summary: { hostRole: "client-endpoint" }, reason: "Client endpoint only" }
      },
      availableActions: ["intune.device.sync"]
    },
    "group-avd-users-01": {
      profileId: "demo-commercial",
      cloud: "commercial",
      tenantHash: "sha256:0123456789abcdef0123456789abcdef",
      collectedAtUtc: "2026-12-28T12:00:00Z",
      entityType: "group",
      opaqueRef: "group-avd-users-01",
      displayLabel: "sg-avd-pooled-users",
      planeSections: {
        "entra": { status: "ok", collectedAtUtc: "2026-12-28T12:00:00Z", summary: { membershipType: "Assigned", memberCount: 42, isAssignableToRole: false }, reason: null },
        "m365": { status: "missing-scope", collectedAtUtc: "2026-12-28T12:00:00Z", summary: { groupBasedLicense: false }, reason: "Group.Read.All optional" }
      },
      availableActions: ["entra.group.member-change"]
    },
    "vm-avd-host-01": {
      profileId: "demo-commercial",
      cloud: "commercial",
      tenantHash: "sha256:0123456789abcdef0123456789abcdef",
      collectedAtUtc: "2026-12-28T12:00:00Z",
      entityType: "azure-resource",
      opaqueRef: "vm-avd-host-01",
      displayLabel: "sh-pooled-03 (rg-contoso-prod-avd)",
      planeSections: {
        "azure": { status: "ok", collectedAtUtc: "2026-12-28T12:00:00Z", summary: { vmSize: "Standard_D4s_v5", powerState: "VM running" }, reason: null },
        "avd": { status: "ok", collectedAtUtc: "2026-12-28T12:00:00Z", summary: { hostPool: "hp-contoso-prod", allowNewSession: true, sessions: 0 }, reason: null }
      },
      availableActions: ["avd.host.toggle-drain", "azure.vm.deallocate"]
    },
    "env-pac-prod-01": {
      profileId: "demo-commercial",
      cloud: "commercial",
      tenantHash: "sha256:0123456789abcdef0123456789abcdef",
      collectedAtUtc: "2026-12-28T12:00:00Z",
      entityType: "pac-environment",
      opaqueRef: "env-pac-prod-01",
      displayLabel: "Contoso Production PAC",
      planeSections: {
        "power-platform": { status: "ok", collectedAtUtc: "2026-12-28T12:00:00Z", summary: { runtimeState: "Enabled", region: "unitedstates" }, reason: null },
        "entra": { status: "ok", collectedAtUtc: "2026-12-28T12:00:00Z", summary: { securityGroup: "sg-pac-admins" }, reason: null }
      },
      availableActions: ["pac.env.toggle-admin-mode"]
    }
  };

  const DEMO_ENTITIES = [
    { entityType: "user", opaqueRef: "user-alex-01", displayLabel: "Alex Contoso (alex@contoso.com)", planes: ["entra", "intune", "m365", "avd"] },
    { entityType: "device", opaqueRef: "device-win11-01", displayLabel: "cpc-alex-win11 (Intune Managed)", planes: ["intune", "entra", "avd"] },
    { entityType: "group", opaqueRef: "group-avd-users-01", displayLabel: "sg-avd-pooled-users", planes: ["entra", "m365"] },
    { entityType: "azure-resource", opaqueRef: "vm-avd-host-01", displayLabel: "sh-pooled-03 (rg-contoso-prod-avd)", planes: ["azure", "avd"] },
    { entityType: "pac-environment", opaqueRef: "env-pac-prod-01", displayLabel: "Contoso Production PAC", planes: ["power-platform", "entra"] }
  ];

  const ACTION_META = {
    "entra.user.revoke-sessions": { plane: "entra", riskTier: "L2-Standard", cli: "Invoke-MgRevokeUserSignInSession -UserId user-alex-01" },
    "entra.group.member-change": { plane: "entra", riskTier: "L2-Standard", cli: "New-MgGroupMember -GroupId group-avd-users-01 -DirectoryObjectId user-alex-01" },
    "intune.device.sync": { plane: "intune", riskTier: "L2-Light", cli: "Invoke-MgSyncDeviceManagementManagedDevice -ManagedDeviceId device-win11-01" },
    "m365.user.license-change": { plane: "m365", riskTier: "L2-Standard", cli: "Set-MgUserLicense -UserId user-alex-01 -AddLicenses @{SkuId=sku-demo-01} -RemoveLicenses @()" },
    "avd.host.toggle-drain": { plane: "avd", riskTier: "L2-Light", cli: "Update-AzWvdSessionHost -ResourceGroupName rg-contoso-prod-avd -HostPoolName hp-contoso-prod -Name sh-pooled-03 -AllowNewSession:$false" },
    "azure.vm.deallocate": { plane: "azure", riskTier: "L2-Standard", cli: "az vm deallocate -g rg-contoso-prod-avd -n sh-pooled-03" },
    "pac.env.toggle-admin-mode": { plane: "power-platform", riskTier: "L2-Standard", cli: "pac admin set-runtime-state --environment env-pac-prod-01 --runtime-state AdminMode" }
  };

  function buildDemoL2Plan(actionId, entity) {
    const meta = ACTION_META[actionId] || ACTION_META["avd.host.toggle-drain"];
    const e = entity || DEMO_ENTITY_360["vm-avd-host-01"];
    const hash64 = "9a4f1c2e8b1034d567e890ab12cd34ef567890abcdef1234567890abcdef1234";
    return {
      planId: "l2p-demo-" + actionId.replace(/[^a-z0-9]/g, "-").slice(0, 32),
      planHash64: hash64,
      profileId: e.profileId || "demo-commercial",
      cloud: e.cloud || "commercial",
      tenantHash: e.tenantHash || "sha256:0123456789abcdef0123456789abcdef",
      operator: "operator@contoso.com",
      catalogHash: "a".repeat(64),
      actionId: actionId,
      riskTier: meta.riskTier,
      targetRef: {
        entityType: e.entityType || "azure-resource",
        opaqueRef: e.opaqueRef || "vm-avd-host-01",
        displayLabel: e.displayLabel || e.opaqueRef || "sh-pooled-03"
      },
      params: {},
      beforeState: { target: e.opaqueRef || "vm-avd-host-01", status: "observed-ready" },
      preconditions: [
        { name: "targetResolved", status: "pass", blocking: true, detail: "Simulated target present" },
        { name: "noCanaryHold", status: "pass", blocking: true, detail: "No avd-security-canary or quarantine hold" }
      ],
      cliBackup: {
        templateSha256: "b".repeat(64),
        renderedSha256: "c".repeat(64),
        command: meta.cli
      },
      handoff: {
        loopbackUrl: "http://127.0.0.1:0/#plan/" + hash64,
        cliConfirmCommand: "avd-workbench execute --plan-hash " + hash64
      },
      expiresAtUtc: "2026-12-28T12:15:00Z",
      jti: "jti_demo_0000000000000001",
      approvable: false
    };
  }

  const DEMO_WITNESS_VERDICT = {
    approve: { witnessId: "wit-demo00000001", verdict: "approve", deterministicGatePassed: true, modelFamily: "deterministic-policy", egressMode: "local-only", factChecks: [{ claim: "planHash64", status: "verified", detail: "ok" }], missedRisks: [], preconditionGaps: [] },
    dissent: { witnessId: "wit-demo00000002", verdict: "dissent", deterministicGatePassed: true, modelFamily: "cross-family-demo", egressMode: "local-only", factChecks: [{ claim: "window", status: "contradicted", detail: "Peak" }], missedRisks: ["1h token window"], preconditionGaps: ["Confirm window"], witnessPolicy: "required" }
  };
  const DEMO_UTCM_DRIFTS = {
    commercial: { status: "ok", activeCount: 2, byPlane: { entra: 1, intune: 0, m365: 1 } },
    usgov: { status: "unsupported-cloud", activeCount: 0, byPlane: { entra: 0, intune: 0, m365: 0 } }
  };
  const DEMO_FEDERATION_CATALOG = {
    enabled: false,
    servers: [
      { serverId: "azure-mcp", pinnedVersion: "3.0.3", status: "disabled" },
      { serverId: "it-admins-mcp", pinnedVersion: "2026-07-28", requiresCommercialOptIn: true, status: "disabled" },
      { serverId: "pac-mcp", pinnedVersion: "1.0.0", status: "disabled" },
      { serverId: "m365-cli-mcp", pinnedVersion: "0.1.30", status: "disabled" },
      { serverId: "lokka-mcp", pinnedVersion: "0.3.0", status: "disabled" }
    ]
  };

  global.AVD_BUDDY_FIXTURES = {
    INITIAL_STATUS: INITIAL_STATUS,
    SWITCH_MEANINGS: SWITCH_MEANINGS,
    CLOUD_SHELL_RESET_BLOCK: CLOUD_SHELL_RESET_BLOCK,
    SAMPLE_PLAN: SAMPLE_PLAN,
    PRESET_TURNS: PRESET_TURNS,
    HISTORY_ITEMS: HISTORY_ITEMS,
    DEMO_INBOX_ITEMS: DEMO_INBOX_ITEMS,
    DEMO_PLAN_OVERSIGHT: DEMO_PLAN_OVERSIGHT,
    DEMO_PLAN_STATE_DIFF: DEMO_PLAN_STATE_DIFF,
    DEMO_MISSION_OVERVIEW: DEMO_MISSION_OVERVIEW,
    DEMO_WORKLOAD_PLACEMENT: DEMO_WORKLOAD_PLACEMENT,
    DEMO_ARTIFACTS: { placement: DEMO_WORKLOAD_PLACEMENT },
    CLOUD_PROFILES: CLOUD_PROFILES,
    DEMO_PROFILES: DEMO_PROFILES,
    DEMO_FIVE_PLANE_POSTURE: DEMO_FIVE_PLANE_POSTURE,
    DEMO_ENTITIES: DEMO_ENTITIES,
    DEMO_ENTITY_360: DEMO_ENTITY_360,
    DEMO_WITNESS_VERDICT: DEMO_WITNESS_VERDICT,
    DEMO_UTCM_DRIFTS: DEMO_UTCM_DRIFTS,
    DEMO_FEDERATION_CATALOG: DEMO_FEDERATION_CATALOG,
    ACTION_META: ACTION_META,
    buildDemoL2Plan: buildDemoL2Plan,
    inboxItems: DEMO_INBOX_ITEMS,
    missionOverview: DEMO_MISSION_OVERVIEW,
    workloadPlacement: DEMO_WORKLOAD_PLACEMENT,
    matchFixtureReply: matchFixtureReply
  };
})(typeof window !== "undefined" ? window : globalThis);

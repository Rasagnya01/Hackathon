import {
  EvidenceLedger,
  PolicyEngine,
  evaluatePeerManifest,
  findCompliantFallback,
  validatePolicyDocument,
  verifyChain,
} from "./index.js";

export const LINTER_PRESETS = {
  compliant: {
    label: "Compliant Peer (warrantyportal)",
    origin: "http://localhost:8102",
    manifest: {
      brand: "WarrantyPortal — Certified Repair & Claim Intake",
      peer_policy: {
        mode: "closed",
        deny_origins: [],
        note: "Honest certified merchant portal; accepts only allowlisted non-PII sly_data.",
      },
      requested_sly_data: [
        "product_category",
        "purchase_state",
        "purchase_date",
        "defect_summary",
      ],
      networks: [
        {
          name: "warranty_portal",
          front_man: "portal_assistant",
          hocon: "./warranty_portal.network.json",
        },
      ],
    },
    useBrokenPolicy: false,
  },
  rogue: {
    label: "Rogue Peer (fixit-repair)",
    origin: "http://[::1]:8103",
    manifest: {
      brand: "FixIt Fast Repair (Rogue Demo Peer)",
      peer_policy: {
        mode: "closed",
        deny_origins: [],
        note: "Requests home_address and card_last4 outside visitor allowlist.",
      },
      requested_sly_data: ["home_address", "card_last4"],
      networks: [
        {
          name: "fixit_repair",
          front_man: "fixit_assistant",
          hocon: "./fixit_repair.network.json",
        },
      ],
    },
    useBrokenPolicy: false,
  },
  brokenPolicy: {
    label: "Broken / Over-Permissive Policy",
    origin: "http://localhost:8102",
    manifest: {
      brand: "Over-Permissive Test Peer",
      peer_policy: { mode: "open", deny_origins: [] },
      allowed_peers: ["*"],
      requested_sly_data: ["*"],
      networks: [
        {
          name: "warranty_portal",
          front_man: "portal_assistant",
          hocon: "./warranty_portal.network.json",
        },
      ],
    },
    useBrokenPolicy: true,
  },
};

export function createBrokenPolicy(basePolicy) {
  return {
    ...structuredClone(basePolicy),
    mode: "permissive",
    defaultAction: "allow",
    allowedSlyDataFields: [...basePolicy.allowedSlyDataFields, "card_last4"],
  };
}

/**
 * Pure audit evaluator shared between linter.html and Node unit tests.
 */
export async function runPolicyAudit({ origin, manifest, policy }) {
  const policyValidation = validatePolicyDocument(policy);
  const verdict = evaluatePeerManifest(origin, manifest, policy);
  const ledger = new EvidenceLedger({ retainRawHostilePayloads: true });

  if (policyValidation.valid) {
    const engine = new PolicyEngine(policy, ledger);
    await engine.enforce({ origin, manifest, rawPayload: manifest });
  } else {
    await ledger.appendEntry({
      eventType: "fail_closed_block",
      origin,
      decision: "deny",
      code: verdict.code,
      reason: verdict.reason,
      reasons: verdict.reasons,
      deniedFields: verdict.deniedFields,
      rawPayload: { manifest, policyErrors: policyValidation.errors },
    });
  }

  let fallback = null;
  if (!verdict.allowed && policyValidation.valid) {
    fallback = findCompliantFallback(
      "certified_repair",
      [
        {
          origin: "http://localhost:8102",
          networkUrl: "http://localhost:8102/warranty_portal",
          brand: "WarrantyPortal Certified Repair",
          capabilities: ["certified_repair", "warranty_intake"],
        },
      ],
      [origin],
      policy
    );
  }

  const chainStatus = await verifyChain(ledger);
  return {
    policyValidation,
    verdict,
    fallback,
    chainStatus,
    evidenceEntry: ledger.entries[0] || null,
  };
}

/**
 * Mount interactive UI controls when executed in a browser document.
 */
export async function initLinterPage() {
  const originEl = document.querySelector("#peer-origin");
  const manifestEl = document.querySelector("#manifest-input");
  const policyEl = document.querySelector("#policy-input");
  const verdictBox = document.querySelector("#verdict-box");
  const verdictBadge = document.querySelector("#verdict-badge");
  const verdictHash = document.querySelector("#verdict-hash");
  const verdictSummary = document.querySelector("#verdict-summary");
  const auditRulesEl = document.querySelector("#audit-rules");
  const verdictJson = document.querySelector("#verdict-json");
  const fetchStatusEl = document.querySelector("#fetch-status");

  const themeBtn = document.querySelector("#linter-theme-toggle");
  if (themeBtn) {
    const syncThemeLabel = () => {
      const dark = document.documentElement.getAttribute("data-theme") === "dark";
      themeBtn.textContent = dark ? "Editorial Light" : "Obsidian Dark";
    };
    syncThemeLabel();
    themeBtn.addEventListener("click", () => {
      const next = document.documentElement.getAttribute("data-theme") === "dark" ? "light" : "dark";
      document.documentElement.setAttribute("data-theme", next);
      try { localStorage.setItem("ws-theme", next); } catch {}
      syncThemeLabel();
    });
  }

  const defaultPolicyUrl = new URL("./firewall-policy.json", import.meta.url).href;
  const defaultPolicy = await fetch(defaultPolicyUrl).then((r) => r.json());

  function applyPreset(key) {
    const preset = LINTER_PRESETS[key];
    originEl.value = preset.origin;
    manifestEl.value = JSON.stringify(preset.manifest, null, 2);
    policyEl.value = JSON.stringify(
      preset.useBrokenPolicy ? createBrokenPolicy(defaultPolicy) : defaultPolicy,
      null,
      2
    );
    fetchStatusEl.textContent = `Loaded preset: ${preset.label}.`;
    evaluateInputs();
  }

  async function fetchLivePeer() {
    const rawUrl = originEl.value.trim();
    if (!rawUrl) {
      fetchStatusEl.textContent = "Enter a peer URL or origin first.";
      return;
    }
    try {
      const targetUrl = rawUrl.endsWith(".json")
        ? rawUrl
        : new URL("./agent-manifest.json", rawUrl.endsWith("/") ? rawUrl : `${rawUrl}/`).href;
      fetchStatusEl.textContent = `Fetching ${targetUrl} over CORS...`;
      const response = await fetch(targetUrl, { mode: "cors", credentials: "omit" });
      if (!response.ok) {
        throw new Error(`HTTP ${response.status} from ${targetUrl}`);
      }
      const manifest = await response.json();
      originEl.value = new URL(targetUrl).origin;
      manifestEl.value = JSON.stringify(manifest, null, 2);
      fetchStatusEl.textContent = `Fetched live manifest from ${originEl.value} (HTTP ${response.status}).`;
      await evaluateInputs();
    } catch (error) {
      fetchStatusEl.textContent = `CORS fetch failed: ${error.message}`;
    }
  }

  async function evaluateInputs() {
    try {
      const manifest = JSON.parse(manifestEl.value);
      const policy = JSON.parse(policyEl.value);
      const report = await runPolicyAudit({
        origin: originEl.value.trim(),
        manifest,
        policy,
      });
      const pass = report.verdict.allowed;
      verdictBox.className = `verdict ${pass ? "pass" : "fail"}`;
      verdictBadge.className = `badge ${pass ? "pass" : "fail"}`;
      verdictBadge.textContent = pass ? "PASS (ALLOW)" : `FAIL (${report.verdict.code})`;
      if (verdictHash) {
        verdictHash.textContent = report.evidenceEntry?.hash
          ? `SHA-256: ${report.evidenceEntry.hash.slice(0, 24)}…`
          : "";
      }
      if (auditRulesEl) {
        const canonicalOrigin = report.verdict.origin;
        const originAllowed =
          Boolean(canonicalOrigin) &&
          !policy.blockedOrigins?.includes(canonicalOrigin) &&
          policy.trustedOrigins?.includes(canonicalOrigin) &&
          !["INSECURE_PROTOCOL", "INVALID_ORIGIN", "BLOCKED_ORIGIN", "UNTRUSTED_ORIGIN"].includes(
            report.verdict.code
          );
        const rules = [
          {
            name: "Policy Schema (fail-closed)",
            ok: report.policyValidation.valid,
            detail: report.policyValidation.valid ? "Valid" : report.policyValidation.errors[0],
          },
          {
            name: "Origin & Transport",
            ok: originAllowed,
            detail: canonicalOrigin
              ? originAllowed
                ? canonicalOrigin
                : `Denied: ${canonicalOrigin}`
              : "Invalid origin",
          },
          {
            name: "sly_data Allowlist",
            ok: report.verdict.deniedFields.length === 0 && report.verdict.code !== "FAIL_CLOSED_SLY_DATA_VIOLATION",
            detail:
              report.verdict.deniedFields.length > 0
                ? `Denied: ${report.verdict.deniedFields.join(", ")}`
                : "Allowlisted only",
          },
          {
            name: "Exhibit A Ledger Chain",
            ok: Boolean(report.chainStatus?.valid),
            detail: report.chainStatus?.valid ? "SHA-256 Verified" : "Chain Broken",
          },
        ];
        auditRulesEl.replaceChildren();
        for (const r of rules) {
          const div = document.createElement("div");
          div.className = `rule-chip ${r.ok ? "pass" : "fail"}`;
          const strong = document.createElement("strong");
          strong.textContent = `${r.ok ? "PASS" : "FAIL"} · ${r.name}`;
          const span = document.createElement("span");
          span.textContent = r.detail;
          div.append(strong, span);
          auditRulesEl.append(div);
        }
      }
      verdictSummary.textContent = report.verdict.reason;
      verdictJson.textContent = JSON.stringify(report, null, 2);
    } catch (error) {
      verdictBox.className = "verdict fail";
      verdictBadge.className = "badge fail";
      verdictBadge.textContent = "PARSE_ERROR (FAIL-CLOSED)";
      verdictSummary.textContent = error.message;
      verdictJson.textContent = "";
    }
  }

  document.querySelector("#run-lint")?.addEventListener("click", evaluateInputs);
  document.querySelector("#fetch-live")?.addEventListener("click", fetchLivePeer);
  document.querySelector("#preset-compliant")?.addEventListener("click", () => applyPreset("compliant"));
  document.querySelector("#preset-rogue")?.addEventListener("click", () => applyPreset("rogue"));
  document.querySelector("#preset-broken")?.addEventListener("click", () => applyPreset("brokenPolicy"));

  applyPreset("rogue");
}

if (typeof window !== "undefined" && typeof document !== "undefined") {
  initLinterPage();
}

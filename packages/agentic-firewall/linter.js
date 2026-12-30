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
    origin: "https://warrantyportal.pages.dev",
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
    origin: "https://fixit-repair.pages.dev",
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
    origin: "https://warrantyportal.pages.dev",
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
          origin: "https://warrantyportal.pages.dev",
          networkUrl: "https://warrantyportal.pages.dev/warranty_portal",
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
  const verdictSummary = document.querySelector("#verdict-summary");
  const verdictJson = document.querySelector("#verdict-json");
  const fetchStatusEl = document.querySelector("#fetch-status");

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

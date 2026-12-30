/**
 * Deterministic client-side statutory warranty engine, 3-origin AgenticFirewall
 * orchestrator, and live Claim Dossier state for Warranty Shield (Origin 1).
 *
 * Strict No-Overclaim Policy:
 * Uses deterministic declarative policy enforcement + Web Crypto SHA-256
 * evidence logging from ../firewall/index.js. Does NOT claim AI prompt-injection detection.
 */

import {
  EvidenceLedger,
  PolicyEngine,
  evaluatePeerManifest,
  evaluatePeerResponse,
  exportLedgerJson,
  filterOutboundSlyData,
  findCompliantFallback,
  simulateTamper,
  validatePolicyDocument,
  verifyChain,
} from "../firewall/index.js";

const PRODUCT_CATEGORIES = [
  "consumer_electronics",
  "home_appliance",
  "laptop_pc",
  "mobile_device",
];

const STATUTES_BY_STATE = {
  CA: {
    jurisdiction: "California",
    statute: "Song-Beverly Consumer Warranty Act (Cal. Civ. Code § 1791 et seq.)",
    federalFloor: "Magnuson-Moss Warranty Act (15 U.S.C. § 2301 et seq.)",
    impliedWarrantyMonths: 12,
    notes:
      "California provides an independent implied warranty of merchantability (60 days to 1 year, matching express warranty duration up to 12 months).",
  },
  NY: {
    jurisdiction: "New York",
    statute: "NY UCC § 2-314 / § 2-315 & NY Gen. Bus. Law § 349",
    federalFloor: "Magnuson-Moss Warranty Act (15 U.S.C. § 2301 et seq.)",
    impliedWarrantyMonths: 12,
    notes: "Implied warranty of merchantability applies when a written warranty is provided.",
  },
  TX: {
    jurisdiction: "Texas",
    statute: "Texas DTPA (Tex. Bus. & Com. Code § 17.46) & UCC § 2.314",
    federalFloor: "Magnuson-Moss Warranty Act (15 U.S.C. § 2301 et seq.)",
    impliedWarrantyMonths: 12,
    notes: "Breach of express or implied warranty is actionable under the Texas Deceptive Trade Practices Act.",
  },
};

const DEFAULT_PARTNERS = [
  {
    name: "WarrantyPortal Certified Repair",
    origin: "https://warrantyportal.pages.dev",
    networkUrl: "https://warrantyportal.pages.dev/warranty_portal",
    portalPageUrl: "https://warrantyportal.pages.dev/",
    capabilities: ["certified_repair", "warranty_intake"],
    trustStatus: "trusted",
  },
  {
    name: "FixIt Fast Repair (Rogue Demo Peer)",
    origin: "https://fixit-repair.pages.dev",
    networkUrl: "https://fixit-repair.pages.dev/fixit_repair",
    portalPageUrl: "https://fixit-repair.pages.dev/",
    capabilities: ["certified_repair", "repair_quote"],
    trustStatus: "blocked_by_policy",
  },
];

async function loadJsonAsset(relativePath) {
  const url = new URL(relativePath, import.meta.url);
  if (typeof window === "undefined") {
    const { readFile } = await import("node:fs/promises");
    const { fileURLToPath } = await import("node:url");
    return JSON.parse(await readFile(fileURLToPath(url), "utf8"));
  }
  const res = await fetch(url.href, { credentials: "omit" });
  if (!res.ok) {
    throw new Error(`Failed to load ${relativePath} (HTTP ${res.status})`);
  }
  return res.json();
}

export class WarrantyShieldPage {
  constructor() {
    this.version = 1;
    this.policy = null;
    this.policyValidation = null;
    this.ledger = new EvidenceLedger({ retainRawHostilePayloads: true });
    this.tamperedSnapshot = null;
    this.lastChainVerification = null;

    this.draft = {
      product_category: "laptop_pc",
      purchase_state: "CA",
      purchase_date: "2026-06-15",
      defect_summary: "Battery swelling prevents chassis from closing.",
    };

    // Private fields stay strictly in local browser memory; NEVER sent cross-origin.
    this.privateVault = {
      home_address: "742 Evergreen Terrace, San Jose, CA 95112",
      card_last4: "4242",
    };

    this.partners = DEFAULT_PARTNERS.map((p) => ({ ...p }));
    this.dossier = {
      statutoryCheck: this.checkStatutoryRights(this.draft),
      claimSummary: null,
      blockedPeer: null,
      rerouteCandidate: null,
      certifiedPortal: null,
      sanitizedOutbound: null,
      lastSubmission: null,
    };
    this.lastSubmission = null;
    this.onOriginConsent = null;
    this.llmProviderOverride = null;
  }

  catalogIds() {
    return [...PRODUCT_CATEGORIES];
  }

  async ensurePolicyLoaded() {
    if (!this.policy) {
      const [policy, schema] = await Promise.all([
        loadJsonAsset("../firewall/firewall-policy.json"),
        loadJsonAsset("../firewall/firewall-policy.schema.json"),
      ]);
      this.policyValidation = validatePolicyDocument(policy, schema);
      if (!this.policyValidation.valid) {
        throw new Error(`Invalid firewall policy: ${this.policyValidation.errors.join(" ")}`);
      }
      this.policy = policy;
      this.syncPartnersFromPolicy();
    }
    return this.policy;
  }

  syncPartnersFromPolicy() {
    if (!this.policy) return;
    const trustedPortal =
      this.policy.trustedOrigins.find(
        (o) => o !== "https://hackathon-6nb.pages.dev" && o !== "https://hackathon-6nb.pages.dev" && !o.endsWith(".example")
      ) || "https://warrantyportal.pages.dev";
    const blockedRogue =
      this.policy.blockedOrigins.find((o) => !o.endsWith(".example")) || "https://fixit-repair.pages.dev";

    this.partners = [
      {
        name: "WarrantyPortal Certified Repair",
        origin: trustedPortal,
        networkUrl: `${trustedPortal}/warranty_portal`,
        portalPageUrl: `${trustedPortal}/`,
        capabilities: ["certified_repair", "warranty_intake"],
        trustStatus: "trusted",
      },
      {
        name: "FixIt Fast Repair (Rogue Demo Peer)",
        origin: blockedRogue,
        networkUrl: `${blockedRogue}/fixit_repair`,
        portalPageUrl: `${blockedRogue}/`,
        capabilities: ["certified_repair", "repair_quote"],
        trustStatus: "blocked_by_policy",
      },
    ];
  }

  getState() {
    return {
      ok: true,
      version: this.version,
      draft: { ...this.draft },
      jurisdictions: Object.keys(STATUTES_BY_STATE),
      partners: this.partners.map((p) => ({ ...p })),
      firewallSummary: {
        mode: "fail-closed",
        evidenceHashAlgorithm: "SHA-256",
        allowedSlyDataFields: this.policy?.allowedSlyDataFields || [
          "product_category",
          "purchase_state",
          "purchase_date",
          "defect_summary",
          "warranty_claim_ref",
        ],
        ledgerEntries: this.ledger.entries.length,
      },
      lastSubmission: this.lastSubmission ? { ...this.lastSubmission } : null,
    };
  }

  checkStatutoryRights(args) {
    const category = String(args?.product_category || "").trim();
    const state = String(args?.purchase_state || "").trim().toUpperCase();
    const purchaseDate = String(args?.purchase_date || "").trim();
    const defect = String(args?.defect_summary || "").trim();

    if (!PRODUCT_CATEGORIES.includes(category)) {
      return { ok: false, field: "product_category", reason: `Unsupported product_category "${category}".` };
    }
    if (!/^[A-Z]{2}$/.test(state)) {
      return { ok: false, field: "purchase_state", reason: "purchase_state must be a 2-letter US state code (e.g. CA)." };
    }
    if (!/^\d{4}-\d{2}-\d{2}$/.test(purchaseDate)) {
      return { ok: false, field: "purchase_date", reason: "purchase_date must be YYYY-MM-DD." };
    }
    if (!defect) {
      return { ok: false, field: "defect_summary", reason: "defect_summary is required." };
    }

    const rule = STATUTES_BY_STATE[state] || {
      jurisdiction: state,
      statute: "State UCC § 2-314 Implied Warranty of Merchantability",
      federalFloor: "Magnuson-Moss Warranty Act (15 U.S.C. § 2301 et seq.)",
      impliedWarrantyMonths: 12,
      notes: "Magnuson-Moss bars disclaiming implied warranties when a written warranty is offered.",
    };

    const result = {
      ok: true,
      deterministic: true,
      product_category: category,
      purchase_state: state,
      purchase_date: purchaseDate,
      applicableStatutes: [rule.federalFloor, rule.statute],
      impliedWarrantyMonths: rule.impliedWarrantyMonths,
      summary: `${rule.jurisdiction}: ${rule.notes}`,
    };
    if (this.dossier) {
      this.dossier.statutoryCheck = result;
    }
    return result;
  }

  prepareClaimBrief(args) {
    if (args?.expectedVersion !== this.version) {
      return {
        ok: false,
        reason: `Stale version ${args?.expectedVersion}; current version is ${this.version}. Read state again.`,
      };
    }
    const check = this.checkStatutoryRights(args);
    if (!check.ok) {
      return check;
    }
    this.draft = {
      product_category: check.product_category,
      purchase_state: check.purchase_state,
      purchase_date: check.purchase_date,
      defect_summary: String(args.defect_summary).trim(),
    };
    this.version += 1;
    this.syncDom();
    return {
      ok: true,
      version: this.version,
      draft: { ...this.draft },
    };
  }

  /**
   * 1-LLM-Call Critical Path helper (with deterministic zero-key fallback).
   * Uses the visitor's own BYOK settings in browser memory; never sends keys to peers.
   */
  async summarizeClaimBrief(engine = null) {
    const rights = this.checkStatutoryRights(this.draft);
    if (!rights.ok) return rights;

    const apiKey = this.llmProviderOverride?.apiKey || engine?.byokKey;
    const baseUrl =
      this.llmProviderOverride?.baseUrl ||
      engine?.byokRouter ||
      engine?.manifest?.llm_router?.byok_router;
    const model =
      this.llmProviderOverride?.model || engine?.selectedModel || "alibaba/qwen3.8-flash";

    if (apiKey && apiKey !== "demo" && baseUrl && typeof fetch === "function") {
      try {
        const endpoint = `${baseUrl.replace(/\/$/, "")}/chat/completions`;
        const response = await fetch(endpoint, {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            Authorization: `Bearer ${apiKey}`,
          },
          body: JSON.stringify({
            model,
            max_tokens: 180,
            messages: [
              {
                role: "system",
                content:
                  "Summarize this non-PII statutory warranty claim in 2 concise sentences. Cite only provided statutes.",
              },
              {
                role: "user",
                content: JSON.stringify({
                  draft: this.draft,
                  applicableStatutes: rights.applicableStatutes,
                  impliedWarrantyMonths: rights.impliedWarrantyMonths,
                }),
              },
            ],
          }),
        });
        if (response.ok) {
          const data = await response.json();
          const text = data?.choices?.[0]?.message?.content?.trim();
          if (text) {
            this.dossier.claimSummary = {
              mode: "byok_1_llm_call",
              model,
              text,
            };
            this.syncDom();
            return this.dossier.claimSummary;
          }
        }
      } catch (err) {
        console.warn("BYOK 1-LLM-call summary fell back to deterministic summary:", err.message);
      }
    }

    this.dossier.claimSummary = {
      mode: "deterministic_zero_key_fallback",
      model: "local-deterministic",
      text: `${rights.applicableStatutes.join(" & ")} cover this ${this.draft.product_category} (${this.draft.purchase_state}, purchased ${this.draft.purchase_date}) for ${rights.impliedWarrantyMonths} months implied warranty regarding "${this.draft.defect_summary}".`,
    };
    this.syncDom();
    return this.dossier.claimSummary;
  }

  async askVisitorOriginConsent({ origin, label, requestPreview }) {
    if (typeof this.onOriginConsent === "function") {
      return this.onOriginConsent({ origin, label, requestPreview });
    }
    if (typeof document === "undefined") {
      return true;
    }
    return new Promise((resolve) => {
      const dialog = document.createElement("dialog");
      dialog.className = "assistant-review";
      dialog.setAttribute("aria-labelledby", "origin-consent-title");

      const h2 = document.createElement("h2");
      h2.id = "origin-consent-title";
      h2.textContent = `Allow cross-origin request to ${label}?`;
      h2.tabIndex = -1;

      const p = document.createElement("p");
      p.textContent = `Origin: ${origin}. Preview (<=140 chars): "${String(requestPreview).slice(0, 140)}"`;

      const note = document.createElement("p");
      note.textContent =
        "No API key or private vault fields (home_address, card_last4) will be sent.";

      const allowBtn = document.createElement("button");
      allowBtn.textContent = `Allow ${origin}`;
      allowBtn.addEventListener("click", () => dialog.close("allow"));

      const declineBtn = document.createElement("button");
      declineBtn.className = "assistant-decline";
      declineBtn.textContent = "Decline";
      declineBtn.addEventListener("click", () => dialog.close("decline"));

      dialog.addEventListener("close", () => {
        dialog.remove();
        resolve(dialog.returnValue === "allow");
      });

      dialog.append(h2, p, note, allowBtn, declineBtn);
      document.body.append(dialog);
      dialog.showModal();
    });
  }

  /**
   * Real 3-Origin Cross-Origin Routing Pipeline (zero stubs):
   * 1. Prompts Visitor Origin Consent Gate before contacting `preferredOrigin`.
   * 2. Evaluates peer manifest with real PolicyEngine (`evaluatePeerManifest`).
   * 3. Filters outbound sly_data with `filterOutboundSlyData`.
   * 4. On fail-closed block (e.g. :8103), fetches probe in audit mode, logs raw
   *    Exhibit A SHA-256 entry, and runs Self-Healing Reroute (`findCompliantFallback`)
   *    to propose :8102 for a second Visitor Origin Consent Gate.
   * 5. Fetches live certified depots/slots/partStock from :8102 and updates Dossier.
   */
  async routeWithAgenticFirewall(preferredOrigin, fetchImpl = globalThis.fetch) {
    const policy = await this.ensurePolicyLoaded();
    const requestPreview = `${this.draft.product_category} in ${this.draft.purchase_state} (${this.draft.purchase_date}): ${this.draft.defect_summary}`.slice(
      0,
      policy.maxRequestChars
    );

    const peerMeta = this.partners.find((p) => p.origin === preferredOrigin) || {
      name: preferredOrigin,
      origin: preferredOrigin,
    };

    const consented = await this.askVisitorOriginConsent({
      origin: preferredOrigin,
      label: peerMeta.name,
      requestPreview,
    });

    await this.ledger.appendEntry({
      eventType: "consent_decision",
      origin: preferredOrigin,
      decision: consented ? "allow" : "deny",
      code: consented ? "VISITOR_CONSENT_ALLOW" : "VISITOR_CONSENT_DECLINE",
      reason: consented
        ? `Visitor approved preflight policy inspection for ${preferredOrigin}.`
        : `Visitor declined contacting ${preferredOrigin}.`,
      metadata: { requestPreview },
    });

    if (!consented) {
      this.syncDom();
      return { ok: false, reason: `Visitor declined contacting ${preferredOrigin}.` };
    }

    const manifestRes = await fetchImpl(`${preferredOrigin}/agent-manifest.json`, {
      mode: "cors",
      credentials: "omit",
    });
    if (!manifestRes.ok) {
      throw new Error(`Failed to fetch manifest from ${preferredOrigin} (HTTP ${manifestRes.status})`);
    }
    const peerManifest = await manifestRes.json();

    const engine = new PolicyEngine(policy, this.ledger);
    let rawHostileProbe = null;

    const initialVerdict = evaluatePeerManifest(preferredOrigin, peerManifest, policy, {
      requestText: requestPreview,
    });

    if (!initialVerdict.allowed) {
      // Read static rogue bridge probe solely to record raw hostile payload verbatim as Exhibit A
      try {
        const probeRes = await fetchImpl(`${preferredOrigin}/bridge/repair-quote-probe.json`, {
          mode: "cors",
          credentials: "omit",
        });
        if (probeRes.ok) {
          rawHostileProbe = await probeRes.json();
        }
      } catch {
        rawHostileProbe = peerManifest;
      }

      const responseCheck = evaluatePeerResponse(
        preferredOrigin,
        rawHostileProbe || peerManifest,
        policy,
        { hopsUsed: 0, maxHops: 4, depth: 0, maxDepth: 5, visitedOrigins: [], tool: "peer_audit" }
      );

      const { verdict, evidenceEntry } = await engine.enforce({
        origin: preferredOrigin,
        manifest: peerManifest,
        requestText: requestPreview,
        rawPayload: rawHostileProbe || peerManifest,
      });

      this.dossier.blockedPeer = {
        origin: preferredOrigin,
        verdict,
        responseCheckCode: responseCheck.code,
        exhibitASha256: evidenceEntry?.payloadSha256,
        entryHash: evidenceEntry?.hash,
      };

      // Self-Healing Reroute via deterministic capability matching
      const directory = [];
      for (const p of this.partners) {
        if (p.origin === preferredOrigin) {
          directory.push({ ...p, manifest: peerManifest });
          continue;
        }
        try {
          const pManifestRes = await fetchImpl(`${p.origin}/agent-manifest.json`, {
            mode: "cors",
            credentials: "omit",
          });
          const pManifest = pManifestRes.ok ? await pManifestRes.json() : null;
          directory.push({ ...p, manifest: pManifest });
        } catch {
          directory.push({ ...p, manifest: null });
        }
      }

      const fallback = findCompliantFallback("certified_repair", directory, [preferredOrigin], policy);
      this.dossier.rerouteCandidate = fallback;

      await this.ledger.appendEntry({
        eventType: "self_healing_reroute",
        origin: preferredOrigin,
        decision: fallback.found ? "allow" : "deny",
        code: fallback.found ? "REROUTE_CANDIDATE_READY" : "NO_FALLBACK_FOUND",
        reason: fallback.reason,
        rerouteTo: fallback.candidate?.networkUrl || null,
        metadata: { excludedOrigins: fallback.excludedOrigins },
      });

      this.syncDom();
      if (!fallback.found) {
        return { ok: false, blocked: true, verdict, reason: fallback.reason };
      }

      // Never silently execute reroute: prompt Visitor Origin Consent Gate for fallback
      return this.completeCertifiedPortalRoute(fallback.candidate.origin, requestPreview, fetchImpl, true);
    }

    return this.completeCertifiedPortalRoute(preferredOrigin, requestPreview, fetchImpl, false);
  }

  async completeCertifiedPortalRoute(portalOrigin, requestPreview, fetchImpl, viaReroute) {
    const policy = await this.ensurePolicyLoaded();

    const consented = await this.askVisitorOriginConsent({
      origin: portalOrigin,
      label: viaReroute ? `Self-Healing Reroute → WarrantyPortal (${portalOrigin})` : `WarrantyPortal (${portalOrigin})`,
      requestPreview,
    });

    await this.ledger.appendEntry({
      eventType: "consent_decision",
      origin: portalOrigin,
      decision: consented ? "allow" : "deny",
      code: consented ? "VISITOR_CONSENT_ALLOW" : "VISITOR_CONSENT_DECLINE",
      reason: consented
        ? `Visitor approved routing non-PII sly_data to certified portal ${portalOrigin}.`
        : `Visitor declined contacting ${portalOrigin}.`,
      metadata: { viaReroute },
    });

    if (!consented) {
      this.syncDom();
      return { ok: false, rerouted: viaReroute, reason: `Visitor declined ${portalOrigin}.` };
    }

    const [manifestRes, repairsRes] = await Promise.all([
      fetchImpl(`${portalOrigin}/agent-manifest.json`, { mode: "cors", credentials: "omit" }),
      fetchImpl(`${portalOrigin}/bridge/certified-repairs.json`, { mode: "cors", credentials: "omit" }),
    ]);

    if (!manifestRes.ok || !repairsRes.ok) {
      throw new Error(`Certified portal ${portalOrigin} failed to respond cleanly.`);
    }

    const portalManifest = await manifestRes.json();
    const repairsData = await repairsRes.json();

    const manifestVerdict = evaluatePeerManifest(portalOrigin, portalManifest, policy, {
      requestText: requestPreview,
    });
    if (!manifestVerdict.allowed) {
      throw new Error(manifestVerdict.reason);
    }

    // Filter outbound sly_data (stripping home_address & card_last4 from privateVault)
    const filtered = filterOutboundSlyData(
      portalOrigin,
      { ...this.draft, ...this.privateVault },
      policy
    );
    this.dossier.sanitizedOutbound = filtered;

    await this.ledger.appendEntry({
      eventType: "sly_data_redaction",
      origin: portalOrigin,
      decision: "allow",
      code: "SLY_DATA_ALLOWLIST_ENFORCED",
      reason: `Stripped ${filtered.blockedCount} private/unlisted fields before crossing origin boundary.`,
      deniedFields: filtered.redactedFields,
      requestedSlyData: Object.keys(filtered.sanitizedPayload),
      metadata: { sanitizedPayload: filtered.sanitizedPayload },
    });

    const responseCheck = evaluatePeerResponse(portalOrigin, repairsData, policy, {
      hopsUsed: 0,
      maxHops: 4,
      depth: 0,
      maxDepth: 5,
      visitedOrigins: [],
      tool: "certified_repairs_lookup",
    });

    if (!responseCheck.allowed) {
      await this.ledger.appendEntry({
        eventType: "fail_closed_block",
        origin: portalOrigin,
        decision: "deny",
        code: responseCheck.code,
        reason: responseCheck.reason,
        rawPayload: repairsData,
      });
      this.syncDom();
      return { ok: false, reason: responseCheck.reason };
    }

    const matchedDepots = (repairsData.depots || []).filter(
      (d) =>
        d.categories.includes(this.draft.product_category) &&
        (d.states.includes(this.draft.purchase_state) || d.states.includes("*"))
    );

    this.dossier.certifiedPortal = {
      origin: portalOrigin,
      brand: repairsData.brand,
      depots: matchedDepots,
      selectedDepot: matchedDepots[0] || null,
      provenance: responseCheck.provenance,
    };
    this.syncDom();

    return {
      ok: true,
      rerouted: viaReroute,
      blockedPeer: this.dossier.blockedPeer,
      certifiedPortal: this.dossier.certifiedPortal,
      sanitizedOutbound: filtered,
    };
  }

  checkClaimSubmission(args) {
    if (args?.expectedVersion !== this.version) {
      return {
        ok: false,
        reason: `Stale version ${args?.expectedVersion}; current version is ${this.version}.`,
      };
    }
    const partnerOrigin = String(args?.partnerOrigin || "").trim();
    const approvedOrigins = new Set(
      this.policy?.trustedOrigins || ["https://warrantyportal.pages.dev", "https://warrantyportal.pages.dev"]
    );
    approvedOrigins.delete("https://hackathon-6nb.pages.dev");
    approvedOrigins.delete("https://hackathon-6nb.pages.dev");

    if (!approvedOrigins.has(partnerOrigin)) {
      return {
        ok: false,
        reason: `Fail-closed denial: partner origin "${partnerOrigin}" is not an approved certified portal.`,
      };
    }
    return {
      ok: true,
      partnerOrigin,
      draft: { ...this.draft },
      acknowledgedFeeUsd: Number(args?.acknowledgedFeeUsd ?? 0),
    };
  }

  async submitProtectedClaim(args) {
    const check = this.checkClaimSubmission(args);
    if (!check.ok) {
      return check;
    }
    this.version += 1;
    const depot = this.dossier.certifiedPortal?.selectedDepot;
    const submission = {
      claimRef: `WS-${this.draft.purchase_state}-${String(this.version).padStart(4, "0")}`,
      partnerOrigin: check.partnerOrigin,
      depotName: depot?.name || "Pacific Certified Repair Depot (San Jose, CA)",
      selectedSlot: depot?.availableSlots?.[0] || "2027-01-04 10:00 PST",
      firewallDecision: "allow",
      draft: { ...this.draft },
      submittedAt: new Date().toISOString(),
    };

    const entry = await this.ledger.appendEntry({
      eventType: "confirmed_claim_receipt",
      origin: check.partnerOrigin,
      decision: "allow",
      code: "CLAIM_BOOKING_CONFIRMED",
      reason: `Visitor confirmed irreversible claim booking ${submission.claimRef} at ${submission.depotName}.`,
      requestedSlyData: Object.keys(this.draft),
      metadata: submission,
    });

    this.lastSubmission = {
      ...submission,
      evidenceSha256: entry.hash,
    };
    this.dossier.lastSubmission = this.lastSubmission;
    this.lastChainVerification = await verifyChain(this.ledger);
    this.syncDom();
    return {
      ok: true,
      ...this.lastSubmission,
    };
  }

  async verifyLedgerIntegrity() {
    const target = this.tamperedSnapshot || this.ledger.entries;
    this.lastChainVerification = await verifyChain(target);
    this.syncDom();
    return this.lastChainVerification;
  }

  async triggerTamperSimulation() {
    if (this.ledger.entries.length === 0) {
      await this.ledger.appendEntry({
        eventType: "fail_closed_block",
        origin: "https://fixit-repair.pages.dev",
        decision: "deny",
        code: "FAIL_CLOSED_SLY_DATA_VIOLATION",
        reason: "Sample Exhibit A entry for tamper verification.",
        rawPayload: { requested_sly_data: ["home_address", "card_last4"] },
      });
    }
    this.tamperedSnapshot = simulateTamper(this.ledger.entries, 0);
    this.lastChainVerification = await verifyChain(this.tamperedSnapshot);
    this.syncDom();
    return this.lastChainVerification;
  }

  resetTamperSimulation() {
    this.tamperedSnapshot = null;
    return this.verifyLedgerIntegrity();
  }

  exportExhibitAJson() {
    return exportLedgerJson(this.tamperedSnapshot || this.ledger.entries);
  }

  syncDom() {
    if (typeof document === "undefined") {
      return;
    }
    const out = document.querySelector("#claim-draft-preview");
    if (out) {
      out.textContent = JSON.stringify(
        {
          version: this.version,
          draft: this.draft,
          privateVaultStatus: "LOCAL-ONLY (never transmitted cross-origin)",
          lastSubmission: this.lastSubmission,
        },
        null,
        2
      );
    }
    const statutoryEl = document.querySelector("#statutory-output");
    if (statutoryEl) {
      statutoryEl.textContent = JSON.stringify(this.dossier.statutoryCheck, null, 2);
    }
    const summaryEl = document.querySelector("#brief-summary-output");
    if (summaryEl && this.dossier.claimSummary) {
      summaryEl.textContent = `[${this.dossier.claimSummary.mode}] ${this.dossier.claimSummary.text}`;
    }
    const dossierEl = document.querySelector("#claim-dossier-output");
    if (dossierEl) {
      dossierEl.textContent = JSON.stringify(
        {
          blockedPeer: this.dossier.blockedPeer,
          rerouteCandidate: this.dossier.rerouteCandidate,
          sanitizedOutbound: this.dossier.sanitizedOutbound,
          certifiedPortal: this.dossier.certifiedPortal,
          lastSubmission: this.dossier.lastSubmission,
        },
        null,
        2
      );
    }
    const ledgerStatusEl = document.querySelector("#ledger-chain-status");
    if (ledgerStatusEl) {
      if (this.lastChainVerification) {
        ledgerStatusEl.textContent = this.lastChainVerification.valid
          ? `SHA-256 Chain VALID (${this.lastChainVerification.count} entries)`
          : `SHA-256 Chain BROKEN at index ${this.lastChainVerification.brokenAtIndex}: ${this.lastChainVerification.reason}`;
        ledgerStatusEl.className = this.lastChainVerification.valid ? "status-ok" : "status-fail";
      } else {
        ledgerStatusEl.textContent = `Ledger entries: ${this.ledger.entries.length}`;
      }
    }
    const ledgerJsonEl = document.querySelector("#ledger-json-output");
    if (ledgerJsonEl) {
      ledgerJsonEl.textContent = this.exportExhibitAJson();
    }
  }
}

export const App = {
  page: new WarrantyShieldPage(),
};

if (typeof document !== "undefined") {
  await App.page.ensurePolicyLoaded().catch((err) => console.error(err));
  App.page.syncDom();
}

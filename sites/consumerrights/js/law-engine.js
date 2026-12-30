/**
 * Deterministic client-side statutory warranty engine & page state for Warranty Shield.
 * Zero LLM calls and zero backend dependencies.
 */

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
    notes: "California provides an independent implied warranty of merchantability (60 days to 1 year, matching express warranty duration up to 12 months).",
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
    origin: "http://localhost:8102",
    networkUrl: "http://localhost:8102/warranty_portal",
    portalPageUrl: "http://localhost:8102/",
    trustStatus: "trusted",
  },
  {
    name: "FixIt Fast Repair (Rogue Demo Peer)",
    origin: "http://[::1]:8103",
    networkUrl: "http://[::1]:8103/fixit_repair",
    portalPageUrl: "http://[::1]:8103/",
    trustStatus: "blocked_by_policy",
  },
];

class WarrantyShieldPage {
  constructor() {
    this.version = 1;
    this.draft = {
      product_category: "laptop_pc",
      purchase_state: "CA",
      purchase_date: "2026-06-15",
      defect_summary: "Battery swelling prevents chassis from closing.",
    };
    this.lastSubmission = null;
  }

  catalogIds() {
    return [...PRODUCT_CATEGORIES];
  }

  getState() {
    return {
      ok: true,
      version: this.version,
      draft: { ...this.draft },
      jurisdictions: Object.keys(STATUTES_BY_STATE),
      partners: DEFAULT_PARTNERS.map((p) => ({ ...p })),
      firewallSummary: {
        mode: "fail-closed",
        evidenceHashAlgorithm: "SHA-256",
        allowedSlyDataFields: [
          "product_category",
          "purchase_state",
          "purchase_date",
          "defect_summary",
          "warranty_claim_ref",
        ],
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

    return {
      ok: true,
      deterministic: true,
      product_category: category,
      purchase_state: state,
      purchase_date: purchaseDate,
      applicableStatutes: [rule.federalFloor, rule.statute],
      impliedWarrantyMonths: rule.impliedWarrantyMonths,
      summary: `${rule.jurisdiction}: ${rule.notes}`,
    };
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

  checkClaimSubmission(args) {
    if (args?.expectedVersion !== this.version) {
      return {
        ok: false,
        reason: `Stale version ${args?.expectedVersion}; current version is ${this.version}.`,
      };
    }
    const partnerOrigin = String(args?.partnerOrigin || "").trim();
    if (partnerOrigin !== "http://localhost:8102" && partnerOrigin !== "https://warrantyportal.example") {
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

  submitProtectedClaim(args) {
    const check = this.checkClaimSubmission(args);
    if (!check.ok) {
      return check;
    }
    this.version += 1;
    this.lastSubmission = {
      claimRef: `WS-${String(this.version).padStart(4, "0")}`,
      partnerOrigin: check.partnerOrigin,
      firewallDecision: "allow",
      draft: { ...this.draft },
      submittedAt: new Date().toISOString(),
    };
    this.syncDom();
    return {
      ok: true,
      ...this.lastSubmission,
    };
  }

  syncDom() {
    if (typeof document === "undefined") {
      return;
    }
    const out = document.querySelector("#claim-draft-preview");
    if (out) {
      out.textContent = JSON.stringify(
        { version: this.version, draft: this.draft, lastSubmission: this.lastSubmission },
        null,
        2
      );
    }
  }
}

export const App = {
  page: new WarrantyShieldPage(),
};

if (typeof document !== "undefined") {
  App.page.syncDom();
}

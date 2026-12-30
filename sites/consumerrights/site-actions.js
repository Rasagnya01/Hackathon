import { App } from "./js/law-engine.js";

/**
 * Registers Warranty Shield's local website_* tools with the agent runtime.
 */
class SiteActions {
  static registerActions(actions) {
    actions.register(SiteActions.getShieldStateAction());
    actions.register(SiteActions.checkStatutoryRightsAction());
    actions.register(SiteActions.prepareClaimBriefAction());
    actions.register(SiteActions.submitProtectedClaimAction());
  }

  static getShieldStateAction() {
    return {
      name: "get_shield_state",
      description:
        "Read the current claim worksheet draft, state version, supported jurisdictions, partner links, and AgenticFirewall allowlist summary. Call before preparing or submitting a claim.",
      effect: "read",
      inputSchema: {
        type: "object",
        properties: {},
        additionalProperties: false,
      },
      execute: () => App.page.getState(),
    };
  }

  static checkStatutoryRightsAction() {
    return {
      name: "check_statutory_rights",
      description:
        "Deterministically compute applicable Magnuson-Moss and state implied warranty protections for a non-PII product claim.",
      effect: "read",
      inputSchema: {
        type: "object",
        additionalProperties: false,
        required: ["product_category", "purchase_state", "purchase_date", "defect_summary"],
        properties: {
          product_category: {
            type: "string",
            enum: App.page.catalogIds(),
            description: "Product category.",
          },
          purchase_state: {
            type: "string",
            minLength: 2,
            maxLength: 2,
            description: "Two-letter US state code, e.g. CA.",
          },
          purchase_date: {
            type: "string",
            description: "ISO date YYYY-MM-DD.",
          },
          defect_summary: {
            type: "string",
            minLength: 3,
            maxLength: 200,
            description: "Non-PII defect description.",
          },
        },
      },
      execute: (args) => App.page.checkStatutoryRights(args),
    };
  }

  static prepareClaimBriefAction() {
    return {
      name: "prepare_claim_brief",
      description:
        "Call only when the visitor asks, after reading website_get_shield_state. Updates the visible non-PII claim brief on the page.",
      effect: "write",
      inputSchema: {
        type: "object",
        additionalProperties: false,
        required: ["product_category", "purchase_state", "purchase_date", "defect_summary", "expectedVersion"],
        properties: {
          product_category: { type: "string", enum: App.page.catalogIds() },
          purchase_state: { type: "string", minLength: 2, maxLength: 2 },
          purchase_date: { type: "string" },
          defect_summary: { type: "string", minLength: 3, maxLength: 200 },
          expectedVersion: { type: "integer", minimum: 1 },
        },
      },
      execute: (args) => App.page.prepareClaimBrief(args),
    };
  }

  static submitProtectedClaimAction() {
    return {
      name: "submit_protected_claim",
      description:
        "Record a protected claim submission to a policy-approved certified portal. Read website_get_shield_state first for expectedVersion. The browser asks the visitor to confirm.",
      effect: "irreversible",
      inputSchema: {
        type: "object",
        additionalProperties: false,
        required: ["partnerOrigin", "expectedVersion", "acknowledgedFeeUsd"],
        properties: {
          partnerOrigin: {
            type: "string",
            description: "Approved certified partner origin URL.",
          },
          expectedVersion: {
            type: "integer",
            minimum: 1,
          },
          acknowledgedFeeUsd: {
            type: "number",
            minimum: 0,
          },
        },
      },
      execute: (args) => App.page.submitProtectedClaim(args),
    };
  }
}

export const registerActions = SiteActions.registerActions;

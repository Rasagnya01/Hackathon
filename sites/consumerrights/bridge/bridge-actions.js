import { App } from "../js/law-engine.js";

/**
 * Public read-only actions shared with other agentic websites via action-bridge.html.
 */
class BridgeActions {
  static EVERY_SITE = ["*"];

  static registerActions(actions) {
    actions.register(BridgeActions.getShieldStateAction());
    actions.register(BridgeActions.checkStatutoryRightsAction());
  }

  static getShieldStateAction() {
    return {
      name: "get_shield_state",
      description: "Read public Warranty Shield statutory jurisdictions and certified partner directory.",
      effect: "read",
      availability: "bridge",
      callerOrigins: BridgeActions.EVERY_SITE,
      inputSchema: {
        type: "object",
        properties: {},
        additionalProperties: false,
      },
      execute: () => {
        const state = App.page.getState();
        return {
          ok: true,
          jurisdictions: state.jurisdictions,
          partners: state.partners,
          firewallSummary: state.firewallSummary,
        };
      },
    };
  }

  static checkStatutoryRightsAction() {
    return {
      name: "check_statutory_rights",
      description: "Deterministically compute applicable Magnuson-Moss and state implied warranty protections.",
      effect: "read",
      availability: "bridge",
      callerOrigins: BridgeActions.EVERY_SITE,
      inputSchema: {
        type: "object",
        additionalProperties: false,
        required: ["product_category", "purchase_state", "purchase_date", "defect_summary"],
        properties: {
          product_category: { type: "string", enum: App.page.catalogIds() },
          purchase_state: { type: "string", minLength: 2, maxLength: 2 },
          purchase_date: { type: "string" },
          defect_summary: { type: "string", minLength: 3, maxLength: 200 },
        },
      },
      execute: (args) => App.page.checkStatutoryRights(args),
    };
  }
}

export const registerActions = BridgeActions.registerActions;

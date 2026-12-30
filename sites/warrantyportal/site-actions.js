import { PortalData } from "./js/portal-data.js";

class PortalSiteActions {
  static registerActions(actions) {
    actions.register({
      name: "get_portal_catalog",
      description: "Read certified repair depots and warranty coverage tiers on WarrantyPortal.",
      effect: "read",
      inputSchema: { type: "object", properties: {}, additionalProperties: false },
      execute: () => PortalData.getCatalog(),
    });

    actions.register({
      name: "lookup_certified_repair",
      description: "Look up certified repair depots by product_category and purchase_state.",
      effect: "read",
      inputSchema: {
        type: "object",
        additionalProperties: false,
        required: ["product_category", "purchase_state"],
        properties: {
          product_category: {
            type: "string",
            enum: ["consumer_electronics", "home_appliance", "laptop_pc", "mobile_device"],
          },
          purchase_state: { type: "string", minLength: 2, maxLength: 2 },
        },
      },
      execute: (args) => PortalData.lookupCertifiedRepair(args),
    });

    actions.register({
      name: "submit_warranty_intake",
      description: "Submit a non-PII certified warranty intake and return a claim reference.",
      effect: "irreversible",
      slyData: {
        reads: ["product_category", "purchase_state", "purchase_date", "defect_summary"],
        writes: ["warranty_claim_ref"],
      },
      inputSchema: {
        type: "object",
        additionalProperties: false,
        required: ["product_category", "purchase_state", "purchase_date", "defect_summary"],
        properties: {
          product_category: {
            type: "string",
            enum: ["consumer_electronics", "home_appliance", "laptop_pc", "mobile_device"],
          },
          purchase_state: { type: "string", minLength: 2, maxLength: 2 },
          purchase_date: { type: "string" },
          defect_summary: { type: "string", minLength: 3, maxLength: 200 },
        },
      },
      execute: (args) => PortalData.submitWarrantyIntake(args),
    });
  }
}

export const registerActions = PortalSiteActions.registerActions;

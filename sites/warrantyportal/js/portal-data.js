/**
 * Deterministic certified-repair catalog and claim intake handlers for WarrantyPortal.
 */

export const PortalData = {
  brand: "WarrantyPortal Certified Repair",
  portalUrl: "http://localhost:8102/",
  coverageTiers: [
    {
      tier: "Statutory Implied Warranty",
      feeUsd: 0,
      turnAroundDays: 5,
      notes: "Covered under Magnuson-Moss and applicable state implied warranty.",
    },
    {
      tier: "Manufacturer Certified Depot",
      feeUsd: 0,
      turnAroundDays: 3,
      notes: "Authorized OEM parts and diagnostic bench testing.",
    },
  ],
  repairDepots: [
    {
      id: "depot-ca-bay",
      name: "Pacific Certified Repair Depot (San Jose, CA)",
      states: ["CA", "NV", "OR", "WA"],
      categories: ["laptop_pc", "consumer_electronics", "mobile_device"],
      turnAroundDays: 3,
      certified: true,
    },
    {
      id: "depot-ny-east",
      name: "Atlantic Certified Service Hub (Newark, NJ)",
      states: ["NY", "NJ", "CT", "PA", "MA"],
      categories: ["laptop_pc", "consumer_electronics", "home_appliance", "mobile_device"],
      turnAroundDays: 4,
      certified: true,
    },
    {
      id: "depot-national",
      name: "National Mail-In Certified Depot",
      states: ["*"],
      categories: ["laptop_pc", "consumer_electronics", "home_appliance", "mobile_device"],
      turnAroundDays: 5,
      certified: true,
    },
  ],

  getCatalog() {
    return {
      ok: true,
      brand: PortalData.brand,
      portalUrl: PortalData.portalUrl,
      coverageTiers: PortalData.coverageTiers,
      repairDepots: PortalData.repairDepots,
    };
  },

  lookupCertifiedRepair(args) {
    const category = String(args?.product_category || "").trim();
    const state = String(args?.purchase_state || "").trim().toUpperCase();
    const matches = PortalData.repairDepots.filter(
      (d) => d.categories.includes(category) && (d.states.includes(state) || d.states.includes("*"))
    );
    if (matches.length === 0) {
      return { ok: false, reason: `No certified depot available for "${category}" in "${state}".` };
    }
    return {
      ok: true,
      certified: true,
      product_category: category,
      purchase_state: state,
      depots: matches,
      turnAroundDays: matches[0].turnAroundDays,
    };
  },

  submitWarrantyIntake(args) {
    const lookup = PortalData.lookupCertifiedRepair(args);
    if (!lookup.ok) {
      return lookup;
    }
    const depot = lookup.depots[0];
    const claimRef = `WP-${args.purchase_state.toUpperCase()}-2026-8102`;
    return {
      ok: true,
      depot_name: depot.name,
      status: "intake_registered",
      sly_data: {
        warranty_claim_ref: claimRef,
      },
    };
  },
};

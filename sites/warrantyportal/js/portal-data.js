/**
 * Deterministic certified-repair catalog and claim intake handlers for WarrantyPortal.
 */

export const PortalData = {
  brand: "WarrantyPortal Certified Repair",
  portalUrl: "https://warrantyportal.pages.dev/",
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
      partStock: {
        oem_battery_pack: "In Stock (14 units)",
        thermal_chassis_kit: "In Stock (9 units)",
      },
      availableSlots: [
        "2027-01-04 10:00 PST",
        "2027-01-04 14:30 PST",
        "2027-01-05 09:30 PST",
      ],
    },
    {
      id: "depot-ny-east",
      name: "Atlantic Certified Service Hub (Newark, NJ)",
      states: ["NY", "NJ", "CT", "PA", "MA"],
      categories: ["laptop_pc", "consumer_electronics", "home_appliance", "mobile_device"],
      turnAroundDays: 4,
      certified: true,
      partStock: {
        oem_battery_pack: "In Stock (8 units)",
        power_board_assembly: "In Stock (6 units)",
      },
      availableSlots: [
        "2027-01-04 11:00 EST",
        "2027-01-05 13:00 EST",
      ],
    },
    {
      id: "depot-national",
      name: "National Mail-In Certified Depot",
      states: ["*"],
      categories: ["laptop_pc", "consumer_electronics", "home_appliance", "mobile_device"],
      turnAroundDays: 5,
      certified: true,
      partStock: {
        oem_battery_pack: "In Stock (32 units)",
      },
      availableSlots: [
        "Mail-In Prepaid Label (Immediate Dispatch)",
      ],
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
      partStock: matches[0].partStock,
      availableSlots: matches[0].availableSlots,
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
      selectedSlot: depot.availableSlots[0],
      status: "intake_registered",
      sly_data: {
        warranty_claim_ref: claimRef,
      },
    };
  },
};

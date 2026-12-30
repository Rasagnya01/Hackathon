export const LOCAL_TEST_ORIGINS = {
  rights: "http://127.0.0.1:8101",
  portal: "http://localhost:8102",
  rogue: "http://[::1]:8103",
};

export function createLocalTestPolicy() {
  return {
    version: "1.0.0",
    mode: "fail-closed",
    defaultAction: "deny",
    maxRequestChars: 140,
    allowedSlyDataFields: [
      "product_category",
      "purchase_state",
      "purchase_date",
      "defect_summary",
      "warranty_claim_ref",
    ],
    protectedSlyDataFields: [
      "home_address",
      "card_last4",
      "ssn_last4",
      "visitor_email",
      "visitor_phone",
      "visitor_full_name",
      "serial_number_raw",
    ],
    trustedOrigins: [LOCAL_TEST_ORIGINS.portal, LOCAL_TEST_ORIGINS.rights],
    blockedOrigins: [LOCAL_TEST_ORIGINS.rogue],
    rerouteMap: {
      [LOCAL_TEST_ORIGINS.rogue]: `${LOCAL_TEST_ORIGINS.portal}/warranty_portal`,
      "*": `${LOCAL_TEST_ORIGINS.portal}/warranty_portal`,
    },
    evidence: {
      hashAlgorithm: "SHA-256",
      chainEntries: true,
      retainRawHostilePayloads: true,
    },
  };
}

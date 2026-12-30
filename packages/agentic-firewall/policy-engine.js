/**
 * PolicyEngine — Deterministic declarative policy enforcement for AgenticFirewall.
 *
 * Enforces fail-closed rules over peer origins, requested `sly_data` fields,
 * and request-size bounds before any cross-origin trust or private state crosses
 * an origin boundary. Does not claim AI/ML prompt-injection detection.
 */

const FIELD_PATTERN = /^[a-zA-Z0-9_]+$/;
const ORIGIN_PATTERN = /^https?:\/\/[^/\s]+$/;
const SEMVER_PATTERN = /^[0-9]+\.[0-9]+\.[0-9]+$/;

/**
 * Normalize an origin or URL string to its canonical `scheme://host[:port]` origin.
 *
 * @param {string} value
 * @returns {string | null}
 */
export function normalizeOrigin(value) {
  if (typeof value !== "string" || value.trim() === "") {
    return null;
  }
  try {
    const parsed = new URL(value.trim());
    if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
      return null;
    }
    return parsed.origin;
  } catch {
    return null;
  }
}

/**
 * Validate a policy object against the frozen firewall-policy.schema.json constraints.
 *
 * @param {unknown} policy
 * @param {object} [schema] Optional loaded firewall-policy.schema.json for property cross-checking
 * @returns {{ valid: boolean, errors: string[] }}
 */
export function validatePolicyDocument(policy, schema = null) {
  const errors = [];
  if (!policy || typeof policy !== "object" || Array.isArray(policy)) {
    return { valid: false, errors: ["Policy must be a JSON object."] };
  }

  const requiredKeys = Array.isArray(schema?.required)
    ? schema.required
    : [
        "version",
        "mode",
        "defaultAction",
        "maxRequestChars",
        "allowedSlyDataFields",
        "protectedSlyDataFields",
        "trustedOrigins",
        "blockedOrigins",
        "rerouteMap",
        "evidence",
      ];

  for (const key of requiredKeys) {
    if (!Object.hasOwn(policy, key)) {
      errors.push(`Missing required policy field "${key}".`);
    }
  }

  const allowedKeys = new Set(requiredKeys);
  for (const key of Object.keys(policy)) {
    if (!allowedKeys.has(key)) {
      errors.push(`Unexpected property "${key}" in policy.`);
    }
  }

  if (typeof policy.version !== "string" || !SEMVER_PATTERN.test(policy.version)) {
    errors.push(`"version" must be a semver string (e.g. "1.0.0").`);
  }
  if (policy.mode !== "fail-closed") {
    errors.push(`"mode" must be "fail-closed".`);
  }
  if (policy.defaultAction !== "deny") {
    errors.push(`"defaultAction" must be "deny".`);
  }
  if (
    typeof policy.maxRequestChars !== "number" ||
    !Number.isInteger(policy.maxRequestChars) ||
    policy.maxRequestChars < 1 ||
    policy.maxRequestChars > 1000
  ) {
    errors.push(`"maxRequestChars" must be an integer between 1 and 1000.`);
  }

  validateStringArray(policy.allowedSlyDataFields, "allowedSlyDataFields", FIELD_PATTERN, errors);
  validateStringArray(policy.protectedSlyDataFields, "protectedSlyDataFields", FIELD_PATTERN, errors);
  validateStringArray(policy.trustedOrigins, "trustedOrigins", ORIGIN_PATTERN, errors);
  validateStringArray(policy.blockedOrigins, "blockedOrigins", ORIGIN_PATTERN, errors);

  if (Array.isArray(policy.allowedSlyDataFields) && Array.isArray(policy.protectedSlyDataFields)) {
    const allowedSet = new Set(policy.allowedSlyDataFields);
    for (const protectedField of policy.protectedSlyDataFields) {
      if (allowedSet.has(protectedField)) {
        errors.push(`Field "${protectedField}" cannot appear in both allowedSlyDataFields and protectedSlyDataFields.`);
      }
    }
  }

  if (!policy.rerouteMap || typeof policy.rerouteMap !== "object" || Array.isArray(policy.rerouteMap)) {
    errors.push(`"rerouteMap" must be an object mapping origins to fallback URLs.`);
  } else {
    for (const [k, v] of Object.entries(policy.rerouteMap)) {
      if (typeof v !== "string" || !/^https?:\/\/.+/.test(v)) {
        errors.push(`"rerouteMap[${k}]" must be an http(s) URL.`);
      }
    }
  }

  if (!policy.evidence || typeof policy.evidence !== "object" || Array.isArray(policy.evidence)) {
    errors.push(`"evidence" must be an object.`);
  } else {
    if (policy.evidence.hashAlgorithm !== "SHA-256") {
      errors.push(`"evidence.hashAlgorithm" must be "SHA-256".`);
    }
    if (typeof policy.evidence.chainEntries !== "boolean") {
      errors.push(`"evidence.chainEntries" must be a boolean.`);
    }
    if (typeof policy.evidence.retainRawHostilePayloads !== "boolean") {
      errors.push(`"evidence.retainRawHostilePayloads" must be a boolean.`);
    }
  }

  return { valid: errors.length === 0, errors };
}

function validateStringArray(value, name, pattern, errors) {
  if (!Array.isArray(value)) {
    errors.push(`"${name}" must be an array.`);
    return;
  }
  const seen = new Set();
  for (const item of value) {
    if (typeof item !== "string" || item.length === 0 || !pattern.test(item)) {
      errors.push(`Invalid entry "${String(item)}" in "${name}".`);
    } else if (seen.has(item)) {
      errors.push(`Duplicate entry "${item}" in "${name}".`);
    }
    seen.add(item);
  }
}

/**
 * Extract all declared/requested `sly_data` field names from a peer's
 * `agent-manifest.json` and optional `<network>.network.json` config.
 *
 * @param {object | null} manifest
 * @param {object | null} [networkConfig]
 * @returns {{ fields: string[], wildcards: string[] }}
 */
export function extractManifestRequestedSlyData(manifest, networkConfig = null) {
  const fields = new Set();
  const wildcards = new Set();

  const collectRule = (rule) => {
    if (rule === true) {
      wildcards.add("true");
      return;
    }
    if (Array.isArray(rule)) {
      for (const item of rule) {
        if (item === "*") {
          wildcards.add("*");
        } else if (typeof item === "string" && item.trim() !== "") {
          fields.add(item.trim());
        }
      }
      return;
    }
    if (rule && typeof rule === "object") {
      for (const [k, v] of Object.entries(rule)) {
        if (k === "*") {
          wildcards.add("*");
        } else if (v === true || typeof v === "string") {
          fields.add(k);
        }
      }
    }
  };

  if (manifest && typeof manifest === "object") {
    collectRule(manifest.requested_sly_data);
    collectRule(manifest["x-requested-sly-data"]);
    if (manifest.sly_data_requirements && typeof manifest.sly_data_requirements === "object") {
      collectRule(manifest.sly_data_requirements.required);
      collectRule(manifest.sly_data_requirements.optional);
    }
    if (Array.isArray(manifest.networks)) {
      for (const net of manifest.networks) {
        collectRule(net?.requested_sly_data);
        collectRule(net?.sly_data);
      }
    }
  }

  if (networkConfig && typeof networkConfig === "object" && Array.isArray(networkConfig.tools)) {
    for (const agent of networkConfig.tools) {
      const allow = agent?.allow;
      if (!allow || typeof allow !== "object") {
        continue;
      }
      collectRule(allow.sly_data);
      collectRule(allow.to_downstream?.sly_data);
      collectRule(allow.from_downstream?.sly_data);
      collectRule(allow.to_upstream?.sly_data);
    }
  }

  return {
    fields: [...fields],
    wildcards: [...wildcards],
  };
}

/**
 * Deterministically evaluate a peer call or manifest against a declarative policy.
 * Always fails closed on invalid policy, untrusted/blocked origin, or out-of-allowlist sly_data.
 *
 * @param {object} input
 * @param {string} input.origin Peer URL or origin (e.g. "http://[::1]:8103")
 * @param {string[]} [input.requestedSlyData] Explicit fields requested
 * @param {object | null} [input.manifest] Optional peer agent-manifest.json
 * @param {object | null} [input.networkConfig] Optional peer *.network.json
 * @param {string} [input.requestText] Optional outbound request text
 * @param {object} input.policy Declarative firewall-policy.json object
 * @returns {object}
 */
export function evaluatePeerRequest({
  origin,
  requestedSlyData = [],
  manifest = null,
  networkConfig = null,
  requestText = "",
  policy,
}) {
  const policyCheck = validatePolicyDocument(policy);
  if (!policyCheck.valid) {
    return {
      decision: "deny",
      code: "INVALID_POLICY",
      reasons: [`Fail-closed policy error: ${policyCheck.errors.join(" ")}`],
      deniedFields: [],
      requestedFields: [],
      rerouteTo: null,
      policyVersion: policy?.version || "unknown",
    };
  }

  const canonicalOrigin = normalizeOrigin(origin);
  const rerouteTo =
    (canonicalOrigin && policy.rerouteMap[canonicalOrigin]) || policy.rerouteMap["*"] || null;

  const reasons = [];
  let code = "ALLOW";

  if (!canonicalOrigin) {
    return {
      decision: "deny",
      code: "INVALID_ORIGIN",
      reasons: [`Origin "${String(origin)}" is not a valid http(s) origin.`],
      deniedFields: [],
      requestedFields: [],
      rerouteTo,
      policyVersion: policy.version,
    };
  }

  const blockedSet = new Set(policy.blockedOrigins);
  const trustedSet = new Set(policy.trustedOrigins);

  if (blockedSet.has(canonicalOrigin)) {
    code = "BLOCKED_ORIGIN";
    reasons.push(`Origin ${canonicalOrigin} is explicitly blocked by firewall-policy.json.`);
  } else if (!trustedSet.has(canonicalOrigin)) {
    code = "UNTRUSTED_ORIGIN";
    reasons.push(`Origin ${canonicalOrigin} is not in trustedOrigins (fail-closed default deny).`);
  }

  const extracted = extractManifestRequestedSlyData(manifest, networkConfig);
  const combinedFields = [...new Set([...(requestedSlyData || []), ...extracted.fields])];
  const allowedSet = new Set(policy.allowedSlyDataFields);
  const protectedSet = new Set(policy.protectedSlyDataFields);

  const deniedFields = [];
  for (const field of combinedFields) {
    if (protectedSet.has(field) || !allowedSet.has(field)) {
      deniedFields.push(field);
    }
  }

  if (extracted.wildcards.length > 0) {
    code = "WILDCARD_SLY_DATA";
    reasons.push(
      `Wildcard sly_data rule (${extracted.wildcards.join(", ")}) is forbidden under fail-closed policy.`
    );
  }

  if (deniedFields.length > 0) {
    if (code === "ALLOW") {
      code = "DISALLOWED_SLY_DATA";
    }
    reasons.push(
      `Out-of-allowlist sly_data fields requested: ${deniedFields.join(", ")}.`
    );
  }

  if (typeof requestText === "string" && requestText.length > policy.maxRequestChars) {
    if (code === "ALLOW") {
      code = "REQUEST_TOO_LONG";
    }
    reasons.push(
      `Outbound request length (${requestText.length}) exceeds maxRequestChars (${policy.maxRequestChars}).`
    );
  }

  const decision = reasons.length === 0 ? "allow" : "deny";
  return {
    decision,
    code,
    reasons,
    deniedFields,
    requestedFields: combinedFields,
    rerouteTo: decision === "deny" ? rerouteTo : null,
    policyVersion: policy.version,
  };
}

/**
 * Convenience policy linter used by packages/agentic-firewall/linter.html and tests.
 *
 * @param {object} params
 * @param {string} params.origin
 * @param {object} params.manifest
 * @param {object} params.policy
 * @param {object | null} [params.networkConfig]
 * @returns {object}
 */
export function lintManifestAndPolicy({ origin, manifest, policy, networkConfig = null }) {
  return evaluatePeerRequest({
    origin,
    manifest,
    networkConfig,
    policy,
  });
}

/**
 * Stateful PolicyEngine wrapper combining declarative policy validation, peer
 * evaluation, and optional EvidenceLedger Exhibit A logging.
 */
export class PolicyEngine {
  /**
   * @param {object} policy
   * @param {import('./evidence-ledger.js').EvidenceLedger | null} [ledger]
   */
  constructor(policy, ledger = null) {
    const check = validatePolicyDocument(policy);
    if (!check.valid) {
      throw new Error(`Invalid firewall policy: ${check.errors.join(" ")}`);
    }
    this.policy = policy;
    this.ledger = ledger;
  }

  /**
   * Evaluate a peer request and record the result (plus any hostile payload) in the ledger.
   *
   * @param {object} request
   * @returns {Promise<{ verdict: object, evidenceEntry: object | null }>}
   */
  async enforce(request) {
    const verdict = evaluatePeerRequest({
      ...request,
      policy: this.policy,
    });

    let evidenceEntry = null;
    if (this.ledger) {
      evidenceEntry = await this.ledger.record({
        eventType: verdict.decision === "deny" ? "exhibit_a_policy_denial" : "peer_policy_allow",
        origin: request.origin,
        decision: verdict.decision,
        code: verdict.code,
        reasons: verdict.reasons,
        requestedSlyData: verdict.requestedFields,
        deniedFields: verdict.deniedFields,
        rerouteTo: verdict.rerouteTo,
        rawPayload: request.rawPayload ?? request.manifest ?? null,
      });
    }

    return { verdict, evidenceEntry };
  }
}

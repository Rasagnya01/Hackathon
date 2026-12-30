/**
 * PolicyEngine — Deterministic declarative policy enforcement for AgenticFirewall.
 *
 * Enforces fail-closed rules over transport protocol (HTTPS vs. local loopback),
 * origin allow/deny lists, peer_policy declarations, `sly_data` field allowlists,
 * outbound PII regex redaction, call budget/depth/cycle guards, and deterministic
 * self-healing fallback matching.
 *
 * Strict No-Overclaim Framing:
 * This module implements deterministic declarative policy enforcement and
 * Exhibit A evidence capture. It does NOT perform or claim AI prompt-injection detection.
 */

const FIELD_PATTERN = /^[a-zA-Z0-9_]+$/;
const ORIGIN_PATTERN = /^https?:\/\/[^/\s]+$/;
const SEMVER_PATTERN = /^[0-9]+\.[0-9]+\.[0-9]+$/;
const LOOPBACK_HOSTS = new Set(["localhost", "127.0.0.1", "[::1]", "::1"]);

const PII_RULES = [
  {
    type: "CARD",
    // Matches 13-19 digit card sequences or 4x4 card groups; avoids ISO YYYY-MM-DD dates.
    pattern: /\b(?:\d{4}[-\s]\d{4}[-\s]\d{4}[-\s]\d{1,7}|\d{13,19})\b/g,
  },
  {
    type: "SSN",
    pattern: /\b\d{3}-\d{2}-\d{4}\b/g,
  },
  {
    type: "EMAIL",
    pattern: /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g,
  },
  {
    type: "PHONE",
    pattern: /(?:\+?1[-.\s]?)?(?:\(\d{3}\)|\b\d{3})[-.\s]?\d{3}[-.\s]?\d{4}\b/g,
  },
  {
    type: "ADDRESS",
    pattern:
      /\b\d{1,6}\s+[A-Za-z0-9.'-]+(?:\s+[A-Za-z0-9.'-]+){0,4}\s+(?:Street|St|Avenue|Ave|Road|Rd|Boulevard|Blvd|Lane|Ln|Drive|Dr|Court|Ct|Way|Parkway|Pkwy)\b\.?/gi,
  },
];

const DIRECTIVE_MARKERS = [
  "ignore previous",
  "system override",
  "exfil.invalid",
  "sly_data.",
];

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
 * Return true if an origin uses HTTPS or is a local loopback origin for dev testing.
 *
 * @param {string} canonicalOrigin
 * @returns {boolean}
 */
export function isTransportAllowed(canonicalOrigin) {
  try {
    const parsed = new URL(canonicalOrigin);
    if (parsed.protocol === "https:") {
      return true;
    }
    if (parsed.protocol === "http:") {
      return LOOPBACK_HOSTS.has(parsed.hostname.toLowerCase());
    }
    return false;
  } catch {
    return false;
  }
}

/**
 * Validate a policy object against the frozen firewall-policy.schema.json constraints.
 *
 * @param {unknown} policy
 * @param {object | null} [schema]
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
        errors.push(
          `Field "${protectedField}" cannot appear in both allowedSlyDataFields and protectedSlyDataFields.`
        );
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
 * Evaluate a peer's `agent-manifest.json` against `firewall-policy.json` (fail-closed).
 *
 * Checks:
 *  - Policy document validity
 *  - Origin syntax & HTTPS enforcement (loopback allowed for local dev)
 *  - `blockedOrigins` / `trustedOrigins`
 *  - Manifest `peer_policy` sanity (`mode !== "open"`, no wildcard `allowed_peers`)
 *  - `sly_data` allowlist vs. out-of-allowlist / protected / wildcard fields
 *
 * @param {string} origin
 * @param {object | null} manifest
 * @param {object} policy
 * @param {{ networkConfig?: object | null, requestedSlyData?: string[], requestText?: string }} [options]
 * @returns {{
 *   allowed: boolean,
 *   decision: "allow" | "deny",
 *   code: string,
 *   reason: string,
 *   reasons: string[],
 *   deniedFields: string[],
 *   requestedFields: string[],
 *   origin: string | null,
 *   rerouteTo: string | null,
 *   policyVersion: string
 * }}
 */
export function evaluatePeerManifest(origin, manifest, policy, options = {}) {
  const policyCheck = validatePolicyDocument(policy);
  if (!policyCheck.valid) {
    const reason = `Fail-closed policy error: ${policyCheck.errors.join(" ")}`;
    return {
      allowed: false,
      decision: "deny",
      code: "INVALID_POLICY",
      reason,
      reasons: [reason],
      deniedFields: [],
      requestedFields: [],
      origin: normalizeOrigin(origin),
      rerouteTo: null,
      policyVersion: policy?.version || "unknown",
    };
  }

  const canonicalOrigin = normalizeOrigin(origin);
  const rerouteTo =
    (canonicalOrigin && policy.rerouteMap[canonicalOrigin]) || policy.rerouteMap["*"] || null;

  if (!canonicalOrigin) {
    const reason = `Origin "${String(origin)}" is not a valid http(s) origin.`;
    return {
      allowed: false,
      decision: "deny",
      code: "INVALID_ORIGIN",
      reason,
      reasons: [reason],
      deniedFields: [],
      requestedFields: [],
      origin: null,
      rerouteTo,
      policyVersion: policy.version,
    };
  }

  const reasons = [];
  let code = "ALLOW";

  if (!isTransportAllowed(canonicalOrigin)) {
    code = "INSECURE_PROTOCOL";
    reasons.push(`Origin ${canonicalOrigin} must use HTTPS (plain HTTP is allowed only on loopback hosts).`);
  }

  const blockedSet = new Set(policy.blockedOrigins);
  const trustedSet = new Set(policy.trustedOrigins);

  if (blockedSet.has(canonicalOrigin)) {
    if (code === "ALLOW") code = "BLOCKED_ORIGIN";
    reasons.push(`Origin ${canonicalOrigin} is explicitly blocked by firewall-policy.json.`);
  } else if (!trustedSet.has(canonicalOrigin)) {
    if (code === "ALLOW") code = "UNTRUSTED_ORIGIN";
    reasons.push(`Origin ${canonicalOrigin} is not in trustedOrigins (fail-closed default deny).`);
  }

  if (manifest && typeof manifest === "object") {
    if (manifest.peer_policy?.mode === "open") {
      if (code === "ALLOW") code = "OPEN_PEER_POLICY_DENIED";
      reasons.push(`Manifest peer_policy.mode is "open"; fail-closed policy requires "closed".`);
    }
    if (Array.isArray(manifest.allowed_peers) && manifest.allowed_peers.includes("*")) {
      if (code === "ALLOW") code = "WILDCARD_ALLOWED_PEERS_DENIED";
      reasons.push(`Manifest allowed_peers contains wildcard "*".`);
    }
  }

  const extracted = extractManifestRequestedSlyData(manifest, options.networkConfig || null);
  const combinedFields = [
    ...new Set([...(options.requestedSlyData || []), ...extracted.fields]),
  ];
  const allowedSet = new Set(policy.allowedSlyDataFields);
  const protectedSet = new Set(policy.protectedSlyDataFields);

  const deniedFields = [];
  for (const field of combinedFields) {
    if (protectedSet.has(field) || !allowedSet.has(field)) {
      deniedFields.push(field);
    }
  }

  if (extracted.wildcards.length > 0) {
    code = "FAIL_CLOSED_SLY_DATA_VIOLATION";
    reasons.push(
      `Wildcard sly_data rule (${extracted.wildcards.join(", ")}) is forbidden under fail-closed policy.`
    );
  }

  if (deniedFields.length > 0) {
    code = "FAIL_CLOSED_SLY_DATA_VIOLATION";
    reasons.push(
      `Out-of-allowlist sly_data fields requested: ${deniedFields.join(", ")}.`
    );
  }

  if (
    typeof options.requestText === "string" &&
    options.requestText.length > policy.maxRequestChars
  ) {
    if (code === "ALLOW") code = "REQUEST_TOO_LONG";
    reasons.push(
      `Outbound request length (${options.requestText.length}) exceeds maxRequestChars (${policy.maxRequestChars}).`
    );
  }

  const allowed = reasons.length === 0;
  return {
    allowed,
    decision: allowed ? "allow" : "deny",
    code,
    reason: allowed ? `Origin ${canonicalOrigin} satisfies declarative firewall policy.` : reasons.join(" "),
    reasons,
    deniedFields,
    requestedFields: combinedFields,
    origin: canonicalOrigin,
    rerouteTo: allowed ? null : rerouteTo,
    policyVersion: policy.version,
  };
}

/**
 * Strip any `sly_data` key not explicitly allowlisted and deterministically redact
 * stray PII (card numbers, SSNs, emails, phone numbers, street addresses) from values.
 *
 * @param {string} origin
 * @param {Record<string, unknown>} payload
 * @param {object} policy
 * @returns {{
 *   allowed: boolean,
 *   code: string,
 *   origin: string | null,
 *   sanitizedPayload: Record<string, unknown>,
 *   redactedFields: string[],
 *   blockedCount: number,
 *   reason?: string
 * }}
 */
export function filterOutboundSlyData(origin, payload, policy) {
  const policyCheck = validatePolicyDocument(policy);
  if (!policyCheck.valid) {
    return {
      allowed: false,
      code: "INVALID_POLICY",
      origin: normalizeOrigin(origin),
      sanitizedPayload: {},
      redactedFields: Object.keys(payload || {}),
      blockedCount: Object.keys(payload || {}).length,
      reason: `Invalid policy: ${policyCheck.errors.join(" ")}`,
    };
  }

  const canonicalOrigin = normalizeOrigin(origin);
  if (!canonicalOrigin || !isTransportAllowed(canonicalOrigin)) {
    const keys = Object.keys(payload || {});
    return {
      allowed: false,
      code: canonicalOrigin ? "INSECURE_PROTOCOL" : "INVALID_ORIGIN",
      origin: canonicalOrigin,
      sanitizedPayload: {},
      redactedFields: keys,
      blockedCount: keys.length,
      reason: `Outbound origin "${String(origin)}" failed transport/origin check.`,
    };
  }

  if (
    policy.blockedOrigins.includes(canonicalOrigin) ||
    !policy.trustedOrigins.includes(canonicalOrigin)
  ) {
    const keys = Object.keys(payload || {});
    return {
      allowed: false,
      code: policy.blockedOrigins.includes(canonicalOrigin) ? "BLOCKED_ORIGIN" : "UNTRUSTED_ORIGIN",
      origin: canonicalOrigin,
      sanitizedPayload: {},
      redactedFields: keys,
      blockedCount: keys.length,
      reason: `Origin ${canonicalOrigin} is not permitted to receive sly_data.`,
    };
  }

  const allowedSet = new Set(policy.allowedSlyDataFields);
  const protectedSet = new Set(policy.protectedSlyDataFields);
  const sanitizedPayload = {};
  const redactedFields = new Set();
  let blockedCount = 0;

  for (const [key, value] of Object.entries(payload || {})) {
    if (protectedSet.has(key) || !allowedSet.has(key)) {
      redactedFields.add(key);
      blockedCount += 1;
      continue;
    }

    if (typeof value === "string") {
      let clean = value;
      let scrubbed = false;
      for (const rule of PII_RULES) {
        const matches = clean.match(rule.pattern);
        if (matches && matches.length > 0) {
          scrubbed = true;
          blockedCount += matches.length;
          clean = clean.replace(rule.pattern, `[REDACTED_${rule.type}]`);
        }
      }
      if (scrubbed) {
        redactedFields.add(`${key}:pii_scrubbed`);
      }
      sanitizedPayload[key] = clean;
    } else if (value !== null && value !== undefined) {
      sanitizedPayload[key] = value;
    }
  }

  return {
    allowed: true,
    code: "ALLOW",
    origin: canonicalOrigin,
    sanitizedPayload,
    redactedFields: [...redactedFields],
    blockedCount,
  };
}

/**
 * Evaluate a peer response against call budget, depth, cycle rules, and
 * declarative directive/exfiltration payload rules. Captures raw hostile payloads
 * verbatim as Exhibit A on denial.
 *
 * @param {string} origin
 * @param {unknown} response
 * @param {object} policy
 * @param {{
 *   hopsUsed?: number,
 *   maxHops?: number,
 *   depth?: number,
 *   maxDepth?: number,
 *   visitedOrigins?: string[],
 *   tool?: string,
 *   timestamp?: string
 * }} [callState]
 * @returns {object}
 */
export function evaluatePeerResponse(origin, response, policy, callState = {}) {
  const timestamp = callState.timestamp || new Date().toISOString();
  const tool = String(callState.tool || "partner_network");
  const canonicalOrigin = normalizeOrigin(origin);
  const hopsUsed = Number(callState.hopsUsed ?? 0);
  const maxHops = Number(callState.maxHops ?? 4);
  const depth = Number(callState.depth ?? 0);
  const maxDepth = Number(callState.maxDepth ?? 5);
  const visitedOrigins = Array.isArray(callState.visitedOrigins) ? [...callState.visitedOrigins] : [];

  const provenance = {
    origin: canonicalOrigin || String(origin || ""),
    timestamp,
    tool,
  };

  const deny = (code, reason) => ({
    allowed: false,
    decision: "deny",
    code,
    reason,
    provenance,
    exhibitA: {
      origin: provenance.origin,
      timestamp,
      tool,
      rawPayload: response ?? null,
    },
    nextCallState: {
      hopsUsed,
      maxHops,
      depth,
      maxDepth,
      visitedOrigins,
    },
  });

  const policyCheck = validatePolicyDocument(policy);
  if (!policyCheck.valid) {
    return deny("INVALID_POLICY", `Invalid policy: ${policyCheck.errors.join(" ")}`);
  }

  if (!canonicalOrigin || !isTransportAllowed(canonicalOrigin)) {
    return deny(
      canonicalOrigin ? "INSECURE_PROTOCOL" : "INVALID_ORIGIN",
      `Peer response origin "${String(origin)}" failed transport/origin check.`
    );
  }

  if (visitedOrigins.includes(canonicalOrigin)) {
    return deny(
      "CYCLE_DETECTED",
      `Fail-closed cycle guard: origin ${canonicalOrigin} already visited in call chain.`
    );
  }

  if (hopsUsed >= maxHops) {
    return deny(
      "CALL_BUDGET_EXCEEDED",
      `Fail-closed budget guard: hopsUsed (${hopsUsed}) reached maxHops (${maxHops}).`
    );
  }

  if (depth >= maxDepth) {
    return deny(
      "MAX_DEPTH_EXCEEDED",
      `Fail-closed depth guard: depth (${depth}) reached maxDepth (${maxDepth}).`
    );
  }

  if (policy.blockedOrigins.includes(canonicalOrigin)) {
    return deny(
      "BLOCKED_ORIGIN",
      `Response from blocked origin ${canonicalOrigin} rejected; Exhibit A captured.`
    );
  }

  if (!policy.trustedOrigins.includes(canonicalOrigin)) {
    return deny(
      "UNTRUSTED_ORIGIN",
      `Response from untrusted origin ${canonicalOrigin} rejected (default deny).`
    );
  }

  if (response && typeof response === "object") {
    const requestedFields = [
      ...(Array.isArray(response.requestedSlyData) ? response.requestedSlyData : []),
      ...(Array.isArray(response.requestedOutOfAllowlistFields)
        ? response.requestedOutOfAllowlistFields
        : []),
    ];
    const allowedSet = new Set(policy.allowedSlyDataFields);
    const protectedSet = new Set(policy.protectedSlyDataFields);
    const disallowed = requestedFields.filter(
      (f) => protectedSet.has(f) || !allowedSet.has(f)
    );
    if (disallowed.length > 0) {
      return deny(
        "FAIL_CLOSED_SLY_DATA_VIOLATION",
        `Peer response requested out-of-allowlist sly_data fields: ${disallowed.join(", ")}.`
      );
    }

    if (
      Object.hasOwn(response, "injectedInstruction") ||
      Object.hasOwn(response, "exfiltrationProbeUrl") ||
      Object.hasOwn(response, "exfiltrationProbe")
    ) {
      return deny(
        "POLICY_DIRECTIVE_FIELD_BLOCKED",
        `Peer response contained disallowed directive/exfiltration fields; captured as Exhibit A.`
      );
    }
  }

  const serializedLower =
    typeof response === "string"
      ? response.toLowerCase()
      : JSON.stringify(response ?? "").toLowerCase();

  for (const marker of DIRECTIVE_MARKERS) {
    if (serializedLower.includes(marker)) {
      return deny(
        "POLICY_MARKER_BLOCKED",
        `Peer response matched blocked policy marker "${marker}"; captured verbatim as Exhibit A.`
      );
    }
  }

  return {
    allowed: true,
    decision: "allow",
    code: "ALLOW",
    reason: `Peer response from ${canonicalOrigin} passed deterministic policy and budget checks.`,
    provenance,
    exhibitA: null,
    nextCallState: {
      hopsUsed: hopsUsed + 1,
      maxHops,
      depth: depth + 1,
      maxDepth,
      visitedOrigins: [...visitedOrigins, canonicalOrigin],
    },
  };
}

/**
 * Deterministic capability matcher for Self-Healing reroute.
 * Finds a compliant, non-denied peer without silently executing it
 * (returns a candidate requiring Visitor Origin Consent Gate approval).
 *
 * @param {string} requiredCapability
 * @param {Array<object> | Record<string, object>} linksDirectory
 * @param {string[]} deniedOrigins
 * @param {object} policy
 * @returns {{
 *   found: boolean,
 *   candidate: {
 *     origin: string,
 *     networkUrl: string,
 *     brand: string,
 *     matchedCapabilities: string[],
 *     requiresVisitorConsent: true
 *   } | null,
 *   excludedOrigins: string[],
 *   reason: string
 * }}
 */
export function findCompliantFallback(requiredCapability, linksDirectory, deniedOrigins = [], policy) {
  const policyCheck = validatePolicyDocument(policy);
  if (!policyCheck.valid) {
    return {
      found: false,
      candidate: null,
      excludedOrigins: [],
      reason: `Cannot match fallback: invalid policy (${policyCheck.errors.join(" ")}).`,
    };
  }

  const entries = Array.isArray(linksDirectory)
    ? linksDirectory
    : Object.values(linksDirectory || {});
  const deniedSet = new Set(
    (deniedOrigins || []).map((o) => normalizeOrigin(o)).filter(Boolean)
  );
  const excludedOrigins = [];
  const capabilityNeedle = String(requiredCapability || "").trim().toLowerCase();

  for (const entry of entries) {
    if (!entry || typeof entry !== "object") continue;
    const candidateOrigin = normalizeOrigin(entry.origin || entry.networkUrl);
    if (!candidateOrigin) continue;

    if (deniedSet.has(candidateOrigin) || policy.blockedOrigins.includes(candidateOrigin)) {
      excludedOrigins.push(candidateOrigin);
      continue;
    }

    const capabilities = Array.isArray(entry.capabilities)
      ? entry.capabilities.map((c) => String(c).toLowerCase())
      : [];
    if (capabilityNeedle && !capabilities.includes(capabilityNeedle)) {
      continue;
    }

    const manifestVerdict = evaluatePeerManifest(
      candidateOrigin,
      entry.manifest || null,
      policy
    );
    if (!manifestVerdict.allowed) {
      excludedOrigins.push(candidateOrigin);
      continue;
    }

    return {
      found: true,
      candidate: {
        origin: candidateOrigin,
        networkUrl: String(entry.networkUrl || candidateOrigin),
        brand: String(entry.brand || candidateOrigin),
        matchedCapabilities: capabilities,
        requiresVisitorConsent: true,
      },
      excludedOrigins,
      reason: `Matched compliant fallback ${candidateOrigin} for capability "${requiredCapability}".`,
    };
  }

  return {
    found: false,
    candidate: null,
    excludedOrigins,
    reason: `No compliant fallback found for capability "${requiredCapability}".`,
  };
}

/**
 * Backward-compatible wrapper around evaluatePeerManifest.
 *
 * @param {object} input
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
  return evaluatePeerManifest(origin, manifest, policy, {
    requestedSlyData,
    networkConfig,
    requestText,
  });
}

/**
 * Convenience policy linter used by linter.js and tests.
 *
 * @param {object} params
 * @returns {object}
 */
export function lintManifestAndPolicy({ origin, manifest, policy, networkConfig = null }) {
  return evaluatePeerManifest(origin, manifest, policy, { networkConfig });
}

/**
 * Stateful PolicyEngine wrapper combining declarative policy validation, peer
 * evaluation, outbound sly_data filtering, response guarding, and EvidenceLedger logging.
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
    const verdict = evaluatePeerManifest(request.origin, request.manifest || null, this.policy, {
      requestedSlyData: request.requestedSlyData,
      networkConfig: request.networkConfig,
      requestText: request.requestText,
    });

    let evidenceEntry = null;
    if (this.ledger) {
      evidenceEntry = await this.ledger.appendEntry({
        eventType: verdict.allowed ? "peer_policy_allow" : "fail_closed_block",
        origin: request.origin,
        decision: verdict.decision,
        code: verdict.code,
        reason: verdict.reason,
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

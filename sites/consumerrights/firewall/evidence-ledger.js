/**
 * EvidenceLedger — Deterministic Web Crypto SHA-256 Exhibit A evidence logger.
 *
 * Uses standard Web Crypto (`crypto.subtle.digest('SHA-256', ...)`) in browsers
 * and Node.js >= 22 (`globalThis.crypto.subtle`) to maintain a tamper-evident
 * hash-chained ledger (`prevHash` -> `hash`). Zero external dependencies.
 *
 * Records:
 *  - consent_decision
 *  - sly_data_redaction
 *  - fail_closed_block (with verbatim Exhibit A payload)
 *  - self_healing_reroute
 *  - confirmed_claim_receipt
 */

export const GENESIS_HASH = "0".repeat(64);
const encoder = new TextEncoder();

/**
 * Serialize a value deterministically by sorting object keys recursively.
 *
 * @param {unknown} value
 * @returns {string}
 */
export function canonicalJson(value) {
  if (value === null || typeof value !== "object") {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return `[${value.map((item) => canonicalJson(item)).join(",")}]`;
  }
  const keys = Object.keys(value).sort();
  const entries = keys.map((key) => `${JSON.stringify(key)}:${canonicalJson(value[key])}`);
  return `{${entries.join(",")}}`;
}

/**
 * Compute lowercase hex SHA-256 digest via Web Crypto API.
 *
 * @param {string | Uint8Array} input
 * @returns {Promise<string>}
 */
export async function sha256Hex(input) {
  const subtle = globalThis.crypto?.subtle;
  if (!subtle) {
    throw new Error("Web Crypto subtle API is unavailable in this environment.");
  }
  const bytes = typeof input === "string" ? encoder.encode(input) : input;
  const digest = await subtle.digest("SHA-256", bytes);
  const view = new Uint8Array(digest);
  let hex = "";
  for (let i = 0; i < view.length; i += 1) {
    hex += view[i].toString(16).padStart(2, "0");
  }
  return hex;
}

/**
 * Build and hash a single ledger entry linked to `prevHash`.
 *
 * @param {object} event
 * @param {{ index: number, prevHash: string, retainRawHostilePayloads?: boolean }} context
 * @returns {Promise<object>}
 */
async function buildSignedEntry(event, context) {
  const retainRaw = context.retainRawHostilePayloads !== false;
  const timestamp = event.timestamp || new Date().toISOString();
  const rawPayloadString =
    event.rawPayload === undefined || event.rawPayload === null
      ? ""
      : typeof event.rawPayload === "string"
        ? event.rawPayload
        : canonicalJson(event.rawPayload);

  const payloadSha256 = await sha256Hex(rawPayloadString);
  const prevHash = context.prevHash || GENESIS_HASH;
  const reasons = Array.isArray(event.reasons)
    ? [...event.reasons]
    : event.reason
      ? [String(event.reason)]
      : [];

  const body = {
    index: context.index,
    timestamp,
    eventType: String(event.eventType || "policy_evaluation"),
    origin: String(event.origin || ""),
    decision: event.decision === "allow" ? "allow" : "deny",
    code: String(event.code || (event.decision === "allow" ? "ALLOW" : "DENY")),
    reason: String(event.reason || reasons[0] || ""),
    reasons,
    requestedSlyData: Array.isArray(event.requestedSlyData) ? [...event.requestedSlyData] : [],
    deniedFields: Array.isArray(event.deniedFields) ? [...event.deniedFields] : [],
    rerouteTo: event.rerouteTo ?? null,
    metadata: event.metadata && typeof event.metadata === "object" ? event.metadata : null,
    payloadSha256,
    prevHash,
    rawPayload: retainRaw && rawPayloadString.length > 0 ? rawPayloadString : null,
  };

  const hash = await sha256Hex(canonicalJson(body));
  return {
    ...body,
    hashAlgorithm: "SHA-256",
    hash,
    // Backward-compatible aliases for callers inspecting entrySha256/prevEntrySha256
    prevEntrySha256: prevHash,
    entrySha256: hash,
  };
}

/**
 * Append a hash-chained entry to an array of entries or an EvidenceLedger instance.
 *
 * @param {EvidenceLedger | Array<object>} target
 * @param {object} entryInput
 * @returns {Promise<object>}
 */
export async function appendEntry(target, entryInput) {
  if (target instanceof EvidenceLedger) {
    return target.appendEntry(entryInput);
  }
  if (!Array.isArray(target)) {
    throw new Error("appendEntry target must be an EvidenceLedger or an array.");
  }
  const prevHash = target.length === 0 ? GENESIS_HASH : target[target.length - 1].hash;
  const signed = await buildSignedEntry(entryInput, {
    index: target.length,
    prevHash,
    retainRawHostilePayloads: true,
  });
  target.push(signed);
  return signed;
}

/**
 * Deterministically verify every entry hash, `prevHash` link, and `payloadSha256` in a chain.
 *
 * @param {EvidenceLedger | Array<object>} entriesOrLedger
 * @returns {Promise<{ valid: boolean, count: number, brokenAtIndex: number | null, reason: string | null }>}
 */
export async function verifyChain(entriesOrLedger) {
  const entries = Array.isArray(entriesOrLedger)
    ? entriesOrLedger
    : entriesOrLedger?.entries;

  if (!Array.isArray(entries)) {
    return {
      valid: false,
      count: 0,
      brokenAtIndex: 0,
      reason: "Ledger entries must be an array.",
    };
  }

  let expectedPrev = GENESIS_HASH;
  for (let i = 0; i < entries.length; i += 1) {
    const entry = entries[i];
    if (!entry || typeof entry !== "object") {
      return {
        valid: false,
        count: entries.length,
        brokenAtIndex: i,
        reason: `Missing entry object at index ${i}.`,
      };
    }

    if (entry.index !== i || entry.prevHash !== expectedPrev) {
      return {
        valid: false,
        count: entries.length,
        brokenAtIndex: i,
        reason: `Chain linkage mismatch at index ${i}.`,
      };
    }

    if (entry.rawPayload !== null && entry.rawPayload !== undefined) {
      const expectedPayloadHash = await sha256Hex(String(entry.rawPayload));
      if (entry.payloadSha256 !== expectedPayloadHash) {
        return {
          valid: false,
          count: entries.length,
          brokenAtIndex: i,
          reason: `Exhibit A payload SHA-256 mismatch at index ${i}.`,
        };
      }
    }

    const {
      hash,
      hashAlgorithm: _algo,
      prevEntrySha256: _prevAlias,
      entrySha256: _hashAlias,
      ...body
    } = entry;

    const expectedHash = await sha256Hex(canonicalJson(body));
    if (hash !== expectedHash) {
      return {
        valid: false,
        count: entries.length,
        brokenAtIndex: i,
        reason: `Entry SHA-256 mismatch at index ${i}.`,
      };
    }
    expectedPrev = hash;
  }

  return {
    valid: true,
    count: entries.length,
    brokenAtIndex: null,
    reason: null,
  };
}

/**
 * Return a deep-cloned copy of the ledger entries with 1 byte/character flipped at `index`
 * so tamper-detection can be demonstrated deterministically.
 *
 * @param {EvidenceLedger | Array<object>} entriesOrLedger
 * @param {number} [index]
 * @returns {Array<object>}
 */
export function simulateTamper(entriesOrLedger, index = 0) {
  const source = Array.isArray(entriesOrLedger)
    ? entriesOrLedger
    : entriesOrLedger?.entries;

  if (!Array.isArray(source) || source.length === 0) {
    throw new Error("Cannot simulate tamper on an empty ledger.");
  }
  if (index < 0 || index >= source.length) {
    throw new Error(`Tamper index ${index} is out of bounds.`);
  }

  const cloned = structuredClone(source);
  const target = cloned[index];

  if (typeof target.rawPayload === "string" && target.rawPayload.length > 0) {
    const first = target.rawPayload.charCodeAt(0);
    const flippedChar = String.fromCharCode(first ^ 0x01);
    target.rawPayload = flippedChar + target.rawPayload.slice(1);
  } else {
    const text = String(target.reason || target.code || "tamper");
    const first = text.charCodeAt(0);
    target.reason = String.fromCharCode(first ^ 0x01) + text.slice(1);
  }

  return cloned;
}

/**
 * Export a formatted Exhibit A JSON bundle string from an array or EvidenceLedger.
 *
 * @param {EvidenceLedger | Array<object>} entriesOrLedger
 * @returns {string}
 */
export function exportLedgerJson(entriesOrLedger) {
  const entries = Array.isArray(entriesOrLedger)
    ? entriesOrLedger
    : entriesOrLedger?.entries || [];
  const headHash = entries.length === 0 ? GENESIS_HASH : entries[entries.length - 1].hash;
  return JSON.stringify(
    {
      hashAlgorithm: "SHA-256",
      count: entries.length,
      headHash,
      entries,
    },
    null,
    2
  );
}

/**
 * Append-only SHA-256 hash-chained Exhibit A evidence ledger.
 */
export class EvidenceLedger {
  /**
   * @param {{ retainRawHostilePayloads?: boolean }} [options]
   */
  constructor(options = {}) {
    this.retainRawHostilePayloads = options.retainRawHostilePayloads !== false;
    this.entries = [];
  }

  /**
   * Return the most recent entry hash, or the 64-zero genesis hash.
   *
   * @returns {string}
   */
  headHash() {
    if (this.entries.length === 0) {
      return GENESIS_HASH;
    }
    return this.entries[this.entries.length - 1].hash;
  }

  /**
   * Append a hash-chained evidence entry.
   *
   * @param {object} event
   * @returns {Promise<object>}
   */
  async appendEntry(event) {
    const signed = await buildSignedEntry(event, {
      index: this.entries.length,
      prevHash: this.headHash(),
      retainRawHostilePayloads: this.retainRawHostilePayloads,
    });
    this.entries.push(signed);
    return signed;
  }

  /**
   * Alias for appendEntry().
   *
   * @param {object} event
   * @returns {Promise<object>}
   */
  async record(event) {
    return this.appendEntry(event);
  }

  /**
   * Verify the integrity of this ledger's SHA-256 hash chain.
   */
  async verifyChain() {
    return verifyChain(this.entries);
  }

  /**
   * Export a formatted JSON string of the ledger.
   *
   * @returns {string}
   */
  exportLedgerJson() {
    return exportLedgerJson(this.entries);
  }

  /**
   * Export structured bundle object for UI or programmatic inspection.
   */
  exportBundle() {
    return {
      hashAlgorithm: "SHA-256",
      count: this.entries.length,
      headHash: this.headHash(),
      headSha256: this.headHash(),
      entries: this.entries.map((entry) => ({ ...entry })),
    };
  }
}

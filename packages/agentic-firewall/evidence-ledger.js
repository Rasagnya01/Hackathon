/**
 * EvidenceLedger — Deterministic Web Crypto SHA-256 Exhibit A evidence logger.
 *
 * Records cross-origin policy denials, allowed peer handoffs, and raw hostile
 * response payloads as tamper-evident SHA-256 hash-chained entries using the
 * standard Web Crypto API (`crypto.subtle.digest`). Zero external dependencies.
 */

const GENESIS_HASH = "0".repeat(64);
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
    return this.entries[this.entries.length - 1].entrySha256;
  }

  /**
   * Record a policy evaluation event and compute Exhibit A SHA-256 hashes.
   *
   * @param {object} event
   * @param {string} event.eventType
   * @param {string} event.origin
   * @param {"allow" | "deny"} event.decision
   * @param {string} [event.code]
   * @param {string[]} [event.reasons]
   * @param {string[]} [event.requestedSlyData]
   * @param {string[]} [event.deniedFields]
   * @param {string | null} [event.rerouteTo]
   * @param {unknown} [event.rawPayload]
   * @param {string} [event.timestamp]
   * @returns {Promise<object>}
   */
  async record(event) {
    const index = this.entries.length;
    const timestamp = event.timestamp || new Date().toISOString();
    const rawPayloadString =
      event.rawPayload === undefined || event.rawPayload === null
        ? ""
        : typeof event.rawPayload === "string"
          ? event.rawPayload
          : canonicalJson(event.rawPayload);

    const payloadSha256 = await sha256Hex(rawPayloadString);
    const prevEntrySha256 = this.headHash();

    const body = {
      index,
      timestamp,
      eventType: String(event.eventType || "policy_evaluation"),
      origin: String(event.origin || ""),
      decision: event.decision === "allow" ? "allow" : "deny",
      code: String(event.code || (event.decision === "allow" ? "ALLOW" : "DENY")),
      reasons: Array.isArray(event.reasons) ? [...event.reasons] : [],
      requestedSlyData: Array.isArray(event.requestedSlyData) ? [...event.requestedSlyData] : [],
      deniedFields: Array.isArray(event.deniedFields) ? [...event.deniedFields] : [],
      rerouteTo: event.rerouteTo ?? null,
      payloadSha256,
      prevEntrySha256,
      rawPayload:
        this.retainRawHostilePayloads && rawPayloadString.length > 0 ? rawPayloadString : null,
    };

    const entrySha256 = await sha256Hex(canonicalJson(body));
    const entry = {
      ...body,
      hashAlgorithm: "SHA-256",
      entrySha256,
    };

    this.entries.push(entry);
    return entry;
  }

  /**
   * Deterministically verify every entry hash and prevEntrySha256 link in the ledger.
   *
   * @returns {Promise<{ valid: boolean, count: number, brokenAtIndex: number | null, reason: string | null }>}
   */
  async verifyChain() {
    let expectedPrev = GENESIS_HASH;
    for (let i = 0; i < this.entries.length; i += 1) {
      const entry = this.entries[i];
      if (entry.index !== i || entry.prevEntrySha256 !== expectedPrev) {
        return {
          valid: false,
          count: this.entries.length,
          brokenAtIndex: i,
          reason: `Chain linkage mismatch at index ${i}.`,
        };
      }

      const rawPayloadString = entry.rawPayload === null ? "" : String(entry.rawPayload);
      if (entry.rawPayload !== null) {
        const expectedPayloadHash = await sha256Hex(rawPayloadString);
        if (entry.payloadSha256 !== expectedPayloadHash) {
          return {
            valid: false,
            count: this.entries.length,
            brokenAtIndex: i,
            reason: `Exhibit A payload SHA-256 mismatch at index ${i}.`,
          };
        }
      }

      const { entrySha256, hashAlgorithm: _algo, ...body } = entry;
      const expectedEntryHash = await sha256Hex(canonicalJson(body));
      if (entrySha256 !== expectedEntryHash) {
        return {
          valid: false,
          count: this.entries.length,
          brokenAtIndex: i,
          reason: `Entry SHA-256 mismatch at index ${i}.`,
        };
      }
      expectedPrev = entrySha256;
    }

    return {
      valid: true,
      count: this.entries.length,
      brokenAtIndex: null,
      reason: null,
    };
  }

  /**
   * Export an Exhibit A JSON bundle suitable for audit review or test assertions.
   *
   * @returns {{ hashAlgorithm: "SHA-256", count: number, headSha256: string, entries: object[] }}
   */
  exportBundle() {
    return {
      hashAlgorithm: "SHA-256",
      count: this.entries.length,
      headSha256: this.headHash(),
      entries: this.entries.map((entry) => ({ ...entry })),
    };
  }
}

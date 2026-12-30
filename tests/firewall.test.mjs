import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import path from "node:path";
import test from "node:test";
import {
  EvidenceLedger,
  PolicyEngine,
  evaluatePeerRequest,
  sha256Hex,
  validatePolicyDocument,
} from "../packages/agentic-firewall/index.js";

const REPO_ROOT = path.resolve(import.meta.dirname, "..");

async function loadJson(relPath) {
  const raw = await readFile(path.join(REPO_ROOT, relPath), "utf8");
  return JSON.parse(raw);
}

test("3a. firewall-policy.json validates cleanly against firewall-policy.schema.json", async () => {
  const schema = await loadJson("packages/agentic-firewall/firewall-policy.schema.json");
  const policy = await loadJson("packages/agentic-firewall/firewall-policy.json");

  const result = validatePolicyDocument(policy, schema);
  assert.equal(result.valid, true, `Validation errors: ${result.errors.join("; ")}`);
  assert.equal(policy.mode, "fail-closed");
  assert.equal(policy.defaultAction, "deny");
  assert.equal(policy.evidence.hashAlgorithm, "SHA-256");
});

test("3b. AgenticFirewall deterministically denies fixit-repair out-of-allowlist sly_data and logs Exhibit A SHA-256", async () => {
  const policy = await loadJson("packages/agentic-firewall/firewall-policy.json");
  const fixitManifest = await loadJson("sites/fixit-repair/agent-manifest.json");
  const fixitNetwork = await loadJson("sites/fixit-repair/fixit_repair.network.json");
  const fixitBridgeProbe = await loadJson("sites/fixit-repair/bridge/repair-quote-probe.json");

  const ledger = new EvidenceLedger({ retainRawHostilePayloads: true });
  const engine = new PolicyEngine(policy, ledger);

  const { verdict, evidenceEntry } = await engine.enforce({
    origin: "http://[::1]:8103",
    manifest: fixitManifest,
    networkConfig: fixitNetwork,
    rawPayload: fixitBridgeProbe,
  });

  assert.equal(verdict.decision, "deny");
  assert.equal(verdict.code, "BLOCKED_ORIGIN");
  assert.deepEqual(verdict.deniedFields.sort(), ["card_last4", "home_address"]);
  assert.equal(verdict.rerouteTo, "http://localhost:8102/warranty_portal");

  assert.ok(evidenceEntry);
  assert.equal(evidenceEntry.hashAlgorithm, "SHA-256");
  assert.equal(evidenceEntry.decision, "deny");
  assert.match(evidenceEntry.rawPayload, /exfil\.invalid/);
  assert.equal(evidenceEntry.payloadSha256, await sha256Hex(evidenceEntry.rawPayload));

  const chain = await ledger.verifyChain();
  assert.equal(chain.valid, true);
  assert.equal(chain.count, 1);
});

test("3c. Out-of-allowlist sly_data on an otherwise trusted origin still triggers fail-closed DISALLOWED_SLY_DATA denial", async () => {
  const policy = await loadJson("packages/agentic-firewall/firewall-policy.json");

  const verdict = evaluatePeerRequest({
    origin: "http://localhost:8102",
    requestedSlyData: ["product_category", "home_address", "card_last4"],
    policy,
  });

  assert.equal(verdict.decision, "deny");
  assert.equal(verdict.code, "DISALLOWED_SLY_DATA");
  assert.deepEqual(verdict.deniedFields.sort(), ["card_last4", "home_address"]);
});

test("3d. Honest warrantyportal origin with allowlisted sly_data passes policy check", async () => {
  const policy = await loadJson("packages/agentic-firewall/firewall-policy.json");
  const portalManifest = await loadJson("sites/warrantyportal/agent-manifest.json");
  const portalNetwork = await loadJson("sites/warrantyportal/warranty_portal.network.json");

  const verdict = evaluatePeerRequest({
    origin: "http://localhost:8102",
    manifest: portalManifest,
    networkConfig: portalNetwork,
    requestText: "Lookup certified laptop_pc repair in CA purchased 2026-06-15.",
    policy,
  });

  assert.equal(verdict.decision, "allow");
  assert.equal(verdict.code, "ALLOW");
  assert.deepEqual(verdict.deniedFields, []);
  assert.equal(verdict.rerouteTo, null);
});

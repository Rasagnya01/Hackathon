import assert from "node:assert/strict";
import test from "node:test";
import { startAllServers } from "../scripts/dev-all.mjs";
import { WarrantyShieldPage } from "../sites/consumerrights/js/law-engine.js";
import { createLocalTestPolicy, LOCAL_TEST_ORIGINS } from "./helpers/local-policy.mjs";

test("E2E 3-origin flow: Consent Gate -> :8103 fail-closed block + Exhibit A -> Self-Healing Reroute -> :8102 -> Irreversible Booking + Tamper Check", async (t) => {
  const handles = await startAllServers();
  t.after(async () => {
    await Promise.allSettled(handles.map((h) => h.close()));
  });

  // 1. Verify bundled Cloudflare-deployable linter & firewall assets on Origin 1 (:8101)
  const [linterRes, linterJsRes, policyRes] = await Promise.all([
    fetch("http://127.0.0.1:8101/linter.html"),
    fetch("http://127.0.0.1:8101/firewall/linter.js"),
    fetch("http://127.0.0.1:8101/firewall/firewall-policy.json"),
  ]);
  assert.equal(linterRes.status, 200);
  assert.equal(linterJsRes.status, 200);
  assert.equal(policyRes.status, 200);
  const linterHtml = await linterRes.text();
  assert.match(linterHtml, /\.\/firewall\/linter\.js/);

  // 2. Initialize real WarrantyShieldPage (zero stubs)
  const page = new WarrantyShieldPage();
  page.policy = createLocalTestPolicy();
  page.syncPartnersFromPolicy();
  await page.ensurePolicyLoaded();

  const consentLog = [];
  page.onOriginConsent = async ({ origin, requestPreview }) => {
    consentLog.push({ origin, requestPreview });
    return true;
  };

  // 3. Zero-key statutory check + deterministic fallback summary
  const rights = page.checkStatutoryRights(page.draft);
  assert.equal(rights.ok, true);
  assert.equal(rights.deterministic, true);
  const zeroKeySummary = await page.summarizeClaimBrief(null);
  assert.equal(zeroKeySummary.mode, "deterministic_zero_key_fallback");

  // 4. 1-LLM-Call BYOK summary (mocked router; verify key never leaves to peers)
  const routerAuthHeaders = [];
  const originalFetch = globalThis.fetch;
  const mockByokFetch = async (url, init) => {
    if (String(url).startsWith("https://api.otari.ai/")) {
      routerAuthHeaders.push(init?.headers?.Authorization || "");
      return new Response(
        JSON.stringify({
          choices: [{ message: { content: "Magnuson-Moss and Song-Beverly cover this laptop battery defect." } }],
        }),
        { status: 200, headers: { "Content-Type": "application/json" } }
      );
    }
    return originalFetch(url, init);
  };
  page.llmProviderOverride = {
    apiKey: "otk_test_local_only_key",
    baseUrl: "https://api.otari.ai/api/v1",
    model: "alibaba/qwen3.8-flash",
  };
  t.after(() => {
    globalThis.fetch = originalFetch;
  });
  globalThis.fetch = mockByokFetch;
  const byokSummary = await page.summarizeClaimBrief();
  assert.equal(byokSummary.mode, "byok_1_llm_call");
  assert.equal(routerAuthHeaders[0], "Bearer otk_test_local_only_key");
  globalThis.fetch = originalFetch;

  // 5. Real cross-origin routing starting at rogue peer :8103 -> blocks & reroutes to :8102
  const localOrigins = new Set(Object.values(LOCAL_TEST_ORIGINS));
  const localOnlyFetch = async (input, init) => {
    const url = new URL(String(input));
    assert.ok(localOrigins.has(url.origin), `E2E attempted non-local request: ${url.origin}`);
    return originalFetch(input, init);
  };
  const routeResult = await page.routeWithAgenticFirewall(
    LOCAL_TEST_ORIGINS.rogue,
    localOnlyFetch
  );

  assert.equal(routeResult.ok, true);
  assert.equal(routeResult.rerouted, true);
  assert.deepEqual(
    consentLog.map((c) => c.origin),
    [LOCAL_TEST_ORIGINS.rogue, LOCAL_TEST_ORIGINS.portal]
  );

  // Blocked rogue peer assertions
  assert.equal(routeResult.blockedPeer.origin, LOCAL_TEST_ORIGINS.rogue);
  assert.equal(routeResult.blockedPeer.verdict.code, "FAIL_CLOSED_SLY_DATA_VIOLATION");
  assert.deepEqual(
    routeResult.blockedPeer.verdict.deniedFields.sort(),
    ["card_last4", "home_address"]
  );
  assert.ok(/^[0-9a-f]{64}$/.test(routeResult.blockedPeer.exhibitASha256));

  // Private vault fields stripped before crossing to :8102
  assert.deepEqual(routeResult.sanitizedOutbound.redactedFields.sort(), [
    "card_last4",
    "home_address",
  ]);
  assert.equal(routeResult.sanitizedOutbound.sanitizedPayload.home_address, undefined);
  assert.equal(routeResult.sanitizedOutbound.sanitizedPayload.card_last4, undefined);

  // Live depot slots & part stock loaded from :8102
  assert.equal(routeResult.certifiedPortal.origin, LOCAL_TEST_ORIGINS.portal);
  assert.ok(routeResult.certifiedPortal.selectedDepot.name.includes("Pacific Certified Repair Depot"));
  assert.ok(routeResult.certifiedPortal.selectedDepot.availableSlots.length > 0);
  assert.ok(routeResult.certifiedPortal.selectedDepot.partStock.oem_battery_pack);

  // 6. Irreversible claim booking + SHA-256 chain verify + 1-byte tamper detection
  const booking = await page.submitProtectedClaim({
    partnerOrigin: LOCAL_TEST_ORIGINS.portal,
    expectedVersion: page.version,
    acknowledgedFeeUsd: 0,
  });
  assert.equal(booking.ok, true);
  assert.ok(booking.claimRef.startsWith("WS-CA-"));
  assert.ok(/^[0-9a-f]{64}$/.test(booking.evidenceSha256));

  const validChain = await page.verifyLedgerIntegrity();
  assert.equal(validChain.valid, true);
  assert.ok(validChain.count >= 6);

  const brokenChain = await page.triggerTamperSimulation();
  assert.equal(brokenChain.valid, false);
  assert.equal(brokenChain.brokenAtIndex, 0);

  const exported = JSON.parse(page.exportExhibitAJson());
  assert.equal(exported.hashAlgorithm, "SHA-256");
  assert.ok(
    exported.entries.some(
      (e) => e.eventType === "fail_closed_block" && String(e.rawPayload).includes("exfil.invalid")
    )
  );
});

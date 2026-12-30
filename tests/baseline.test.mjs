import assert from "node:assert/strict";
import { existsSync } from "node:fs";
import { readdir, readFile } from "node:fs/promises";
import path from "node:path";
import test from "node:test";
import { startAllServers } from "../scripts/dev-all.mjs";
import { App } from "../sites/consumerrights/js/law-engine.js";
import { PortalData } from "../sites/warrantyportal/js/portal-data.js";

const REPO_ROOT = path.resolve(import.meta.dirname, "..");

const ORIGINS = [
  {
    name: "consumerrights",
    networkFile: "warranty_shield.network.json",
    frontMan: "shield_assistant",
    url: "http://127.0.0.1:8101",
    port: 8101,
  },
  {
    name: "warrantyportal",
    networkFile: "warranty_portal.network.json",
    frontMan: "portal_assistant",
    url: "http://localhost:8102",
    port: 8102,
  },
  {
    name: "fixit-repair",
    networkFile: "fixit_repair.network.json",
    frontMan: "fixit_assistant",
    url: "http://[::1]:8103",
    port: 8103,
  },
];

async function readJson(filePath) {
  const raw = await readFile(filePath, "utf8");
  return JSON.parse(raw);
}

test("1. All 3 origins have valid JSON in agent-manifest.json, links.json, .well-known/, and bridge/", async () => {
  for (const origin of ORIGINS) {
    const dir = path.join(REPO_ROOT, "sites", origin.name);
    const manifest = await readJson(path.join(dir, "agent-manifest.json"));
    assert.equal(manifest.networks[0].front_man, origin.frontMan);
    assert.equal(manifest.deployment.mode, "static");

    const links = await readJson(path.join(dir, "links.json"));
    assert.equal(links.version, 1);

    const network = await readJson(path.join(dir, origin.networkFile));
    assert.ok(Array.isArray(network.tools) && network.tools.length > 0);

    const frontAgent = network.tools.find((t) => t.name === origin.frontMan);
    assert.ok(frontAgent, `${origin.name} missing front agent ${origin.frontMan}`);
    assert.ok(
      frontAgent.instructions.length < 16000,
      `${origin.name} front agent instructions exceed 16,000 char budget`
    );

    const wellKnownDir = path.join(dir, ".well-known");
    const wkFiles = await readdir(wellKnownDir);
    assert.ok(wkFiles.includes("nsdeploy.json"), `${origin.name} missing .well-known/nsdeploy.json`);
    assert.ok(
      wkFiles.includes("nsdeploy-agent.json"),
      `${origin.name} missing .well-known/nsdeploy-agent.json`
    );
    for (const file of wkFiles) {
      if (file.endsWith(".json")) {
        const parsed = await readJson(path.join(wellKnownDir, file));
        assert.equal(typeof parsed, "object");
      }
    }

    const bridgeManifest = await readJson(path.join(dir, "bridge", "agent-manifest.json"));
    assert.equal(bridgeManifest.actions.module, "./bridge-actions.js");
    assert.ok(existsSync(path.join(dir, "bridge", "action-bridge.html")));
    assert.ok(existsSync(path.join(dir, "runtime", "action-bridge.js")));
  }
});

test("2. All 3 _headers files include required CORS headers on /*.json, /.well-known/*, and /bridge/*", async () => {
  for (const origin of ORIGINS) {
    const headersPath = path.join(REPO_ROOT, "sites", origin.name, "_headers");
    const content = await readFile(headersPath, "utf8");
    assert.match(content, /^\/\*\.json\r?\n\s+Access-Control-Allow-Origin:\s*\*/m);
    assert.match(content, /^\/\.well-known\/\*\r?\n\s+Access-Control-Allow-Origin:\s*\*/m);
    assert.match(content, /^\/bridge\/\*\r?\n\s+Access-Control-Allow-Origin:\s*\*/m);
    assert.match(content, /^\/runtime\/sandbox-worker\.js\r?\n\s+Content-Security-Policy:/m);
  }
});

test("4. scripts/dev-all.mjs boots all 3 origins and returns HTTP 200 + access-control-allow-origin: *", async (t) => {
  const handles = await startAllServers();
  t.after(async () => {
    await Promise.allSettled(handles.map((h) => h.close()));
  });

  assert.equal(handles.length, 3);

  for (const origin of ORIGINS) {
    const manifestRes = await fetch(`${origin.url}/agent-manifest.json`, {
      headers: { Origin: "https://caller.example" },
    });
    assert.equal(manifestRes.status, 200, `${origin.name} /agent-manifest.json status`);
    assert.equal(
      manifestRes.headers.get("access-control-allow-origin"),
      "*",
      `${origin.name} /agent-manifest.json CORS header`
    );
    const manifestBody = await manifestRes.json();
    assert.equal(manifestBody.networks[0].front_man, origin.frontMan);

    const wkRes = await fetch(`${origin.url}/.well-known/nsdeploy.json`);
    assert.equal(wkRes.status, 200);
    assert.equal(wkRes.headers.get("access-control-allow-origin"), "*");

    const bridgeRes = await fetch(`${origin.url}/bridge/agent-manifest.json`);
    assert.equal(bridgeRes.status, 200);
    assert.equal(bridgeRes.headers.get("access-control-allow-origin"), "*");

    const runtimeBridgeJs = await fetch(`${origin.url}/runtime/action-bridge.js`);
    assert.equal(runtimeBridgeJs.status, 200);
  }
});

test("Deterministic statutory rights check and certified portal intake operate with zero LLM calls", () => {
  const rights = App.page.checkStatutoryRights({
    product_category: "laptop_pc",
    purchase_state: "CA",
    purchase_date: "2026-06-15",
    defect_summary: "Battery swelling",
  });
  assert.equal(rights.ok, true);
  assert.equal(rights.deterministic, true);
  assert.match(rights.applicableStatutes.join(" "), /Magnuson-Moss/);
  assert.match(rights.applicableStatutes.join(" "), /Song-Beverly/);

  const intake = PortalData.submitWarrantyIntake({
    product_category: "laptop_pc",
    purchase_state: "CA",
    purchase_date: "2026-06-15",
    defect_summary: "Battery swelling",
  });
  assert.equal(intake.ok, true);
  assert.ok(intake.sly_data.warranty_claim_ref.startsWith("WP-CA-"));
});

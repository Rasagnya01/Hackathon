import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { cp, mkdir, mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import test from "node:test";

const REPO_ROOT = path.resolve(import.meta.dirname, "..");
const SAMPLE_ORIGINS = {
  rights: "https://rights.test",
  portal: "https://portal.test",
  rogue: "https://fixit.test",
};

const FIXTURE_FILES = [
  "scripts/configure-origins.mjs",
  "scripts/build-sites.mjs",
  "scripts/build-networks.mjs",
  "sites/consumerrights/agent-manifest.json",
  "sites/consumerrights/index.html",
  "sites/consumerrights/links.json",
  "sites/consumerrights/origins.json",
  "sites/consumerrights/site.js",
  "sites/consumerrights/warranty_shield.hocon",
  "sites/consumerrights/js/law-engine.js",
  "sites/warrantyportal/index.html",
  "sites/warrantyportal/js/portal-data.js",
  "sites/warrantyportal/bridge/bridge-actions.js",
  "sites/fixit-repair/bridge/repair-quote-probe.json",
];

async function makeFixture(t, { withBuilder = true } = {}) {
  const root = await mkdtemp(path.join(os.tmpdir(), "warranty-origin-config-"));
  t.after(() => rm(root, { recursive: true, force: true }));

  for (const file of FIXTURE_FILES) {
    const target = path.join(root, file);
    await mkdir(path.dirname(target), { recursive: true });
    await cp(path.join(REPO_ROOT, file), target);
  }

  await cp(
    path.join(REPO_ROOT, "packages", "agentic-firewall"),
    path.join(root, "packages", "agentic-firewall"),
    { recursive: true }
  );

  const firewallDir = path.join(root, "sites", "consumerrights", "firewall");
  const runtimeDir = path.join(root, "sites", "consumerrights", "runtime");
  const wellKnownDir = path.join(root, "sites", "consumerrights", ".well-known");
  const bridgeDir = path.join(root, "sites", "consumerrights", "bridge");
  await mkdir(firewallDir, { recursive: true });
  await mkdir(runtimeDir, { recursive: true });
  await mkdir(wellKnownDir, { recursive: true });
  await mkdir(bridgeDir, { recursive: true });
  await writeFile(path.join(firewallDir, "preserve-me.txt"), "existing bundle data\n");
  await writeFile(path.join(runtimeDir, "protected.txt"), "runtime must stay untouched\n");
  await writeFile(path.join(wellKnownDir, "preserve-me.txt"), "existing network data\n");
  await writeFile(path.join(bridgeDir, "preserve-me.txt"), "existing bridge data\n");

  if (withBuilder) {
    const builderPath = path.join(
      root,
      ".ref",
      "agentic-web",
      "skills",
      "agentify-website",
      "scripts",
      "build_network.mjs"
    );
    await mkdir(path.dirname(builderPath), { recursive: true });
    await writeFile(builderPath, "process.exit(0);\n");
  }

  return root;
}

function runConfigure(root, args) {
  return spawnSync(
    process.execPath,
    [path.join(root, "scripts", "configure-origins.mjs"), ...args],
    { cwd: root, encoding: "utf8" }
  );
}

async function readJson(root, relativePath) {
  return JSON.parse(await readFile(path.join(root, relativePath), "utf8"));
}

function productionArgs(origins = SAMPLE_ORIGINS) {
  return [
    "--rights",
    origins.rights,
    "--portal",
    origins.portal,
    "--rogue",
    origins.rogue,
  ];
}

test("production configuration requires the reference builder before writing", async (t) => {
  const root = await makeFixture(t, { withBuilder: false });
  const originalOrigins = await readFile(
    path.join(root, "sites", "consumerrights", "origins.json"),
    "utf8"
  );
  const originalPolicy = await readFile(
    path.join(root, "packages", "agentic-firewall", "firewall-policy.json"),
    "utf8"
  );

  const result = runConfigure(root, productionArgs());

  assert.notEqual(result.status, 0);
  assert.match(`${result.stdout}\n${result.stderr}`, /reference network builder/i);
  assert.equal(
    await readFile(path.join(root, "sites", "consumerrights", "origins.json"), "utf8"),
    originalOrigins
  );
  assert.equal(
    await readFile(path.join(root, "packages", "agentic-firewall", "firewall-policy.json"), "utf8"),
    originalPolicy
  );
});

test("production configuration updates all origin references and preserves security invariants", async (t) => {
  const root = await makeFixture(t);
  const result = runConfigure(root, productionArgs());

  assert.equal(result.status, 0, `${result.stdout}\n${result.stderr}`);
  assert.match(result.stdout, /=== Building network: consumerrights ===/);

  const origins = await readJson(root, "sites/consumerrights/origins.json");
  assert.deepEqual(origins, SAMPLE_ORIGINS);

  const policy = await readJson(root, "packages/agentic-firewall/firewall-policy.json");
  assert.equal(policy.defaultAction, "deny");
  assert.deepEqual(policy.trustedOrigins, [SAMPLE_ORIGINS.rights, SAMPLE_ORIGINS.portal]);
  assert.deepEqual(policy.blockedOrigins, [SAMPLE_ORIGINS.rogue]);
  assert.deepEqual(policy.rerouteMap, {
    [SAMPLE_ORIGINS.rogue]: `${SAMPLE_ORIGINS.portal}/warranty_portal`,
    "*": `${SAMPLE_ORIGINS.portal}/warranty_portal`,
  });
  assert.doesNotMatch(JSON.stringify(policy), /\.example\b/);

  const consumerManifest = await readJson(root, "sites/consumerrights/agent-manifest.json");
  assert.deepEqual(consumerManifest.allowed_peers, [SAMPLE_ORIGINS.portal]);
  assert.deepEqual(consumerManifest.peer_policy.deny_origins, [SAMPLE_ORIGINS.rogue]);

  const fileExpectations = [
    ["sites/consumerrights/warranty_shield.hocon", SAMPLE_ORIGINS.portal],
    ["sites/consumerrights/index.html", `${SAMPLE_ORIGINS.portal}/`],
    ["sites/consumerrights/site.js", SAMPLE_ORIGINS.rogue],
    ["sites/consumerrights/site.js", SAMPLE_ORIGINS.portal],
    ["sites/consumerrights/js/law-engine.js", SAMPLE_ORIGINS.rogue],
    ["sites/consumerrights/js/law-engine.js", SAMPLE_ORIGINS.portal],
    ["sites/warrantyportal/index.html", `${SAMPLE_ORIGINS.rights}/`],
    ["sites/warrantyportal/js/portal-data.js", `${SAMPLE_ORIGINS.portal}/`],
    ["sites/warrantyportal/bridge/bridge-actions.js", SAMPLE_ORIGINS.rights],
    ["sites/fixit-repair/bridge/repair-quote-probe.json", SAMPLE_ORIGINS.rogue],
    ["packages/agentic-firewall/linter.html", SAMPLE_ORIGINS.rogue],
    ["packages/agentic-firewall/linter.js", SAMPLE_ORIGINS.portal],
    ["packages/agentic-firewall/linter.js", SAMPLE_ORIGINS.rogue],
  ];
  for (const [file, expected] of fileExpectations) {
    assert.ok((await readFile(path.join(root, file), "utf8")).includes(expected), `${file} should include ${expected}`);
  }

  const schema = await readJson(root, "packages/agentic-firewall/firewall-policy.schema.json");
  assert.equal(
    schema.$id,
    `${SAMPLE_ORIGINS.rights}/firewall/firewall-policy.schema.json`
  );

  const bundledPolicy = await readJson(
    root,
    "sites/consumerrights/firewall/firewall-policy.json"
  );
  assert.deepEqual(bundledPolicy, policy);
  const bundledLinter = await readFile(
    path.join(root, "sites/consumerrights/firewall/linter.html"),
    "utf8"
  );
  assert.ok(bundledLinter.includes(SAMPLE_ORIGINS.rogue));
  const rootLinter = await readFile(
    path.join(root, "sites/consumerrights/linter.html"),
    "utf8"
  );
  assert.match(rootLinter, /src="\.\/firewall\/linter\.js"/);
  assert.ok(rootLinter.includes(SAMPLE_ORIGINS.rogue));

  assert.equal(
    await readFile(
      path.join(root, "sites", "consumerrights", "firewall", "preserve-me.txt"),
      "utf8"
    ),
    "existing bundle data\n"
  );
  assert.equal(
    await readFile(
      path.join(root, "sites", "consumerrights", "runtime", "protected.txt"),
      "utf8"
    ),
    "runtime must stay untouched\n"
  );
  assert.equal(
    await readFile(
      path.join(root, "sites", "consumerrights", ".well-known", "preserve-me.txt"),
      "utf8"
    ),
    "existing network data\n"
  );
  assert.equal(
    await readFile(
      path.join(root, "sites", "consumerrights", "bridge", "preserve-me.txt"),
      "utf8"
    ),
    "existing bridge data\n"
  );
});

test("production mode rejects HTTP or duplicate origins before writing", async (t) => {
  const cases = [
    {
      args: productionArgs({ ...SAMPLE_ORIGINS, rights: "http://rights.test" }),
      message: /https/i,
    },
    {
      args: productionArgs({ ...SAMPLE_ORIGINS, rogue: SAMPLE_ORIGINS.portal }),
      message: /distinct|unique/i,
    },
  ];

  for (const { args, message } of cases) {
    const root = await makeFixture(t);
    const before = await readFile(
      path.join(root, "sites", "consumerrights", "origins.json"),
      "utf8"
    );
    const result = runConfigure(root, args);
    assert.notEqual(result.status, 0);
    assert.match(`${result.stdout}\n${result.stderr}`, message);
    assert.equal(
      await readFile(path.join(root, "sites", "consumerrights", "origins.json"), "utf8"),
      before
    );
  }
});

test("production mode rejects path-bearing origins and mixed local arguments before writing", async (t) => {
  const cases = [
    {
      args: productionArgs({ ...SAMPLE_ORIGINS, rights: "https://rights.test/site" }),
      message: /origin/i,
    },
    {
      args: ["--local", ...productionArgs()],
      message: /cannot be combined/i,
    },
  ];

  for (const { args, message } of cases) {
    const root = await makeFixture(t);
    const before = await readFile(
      path.join(root, "sites", "consumerrights", "origins.json"),
      "utf8"
    );
    const result = runConfigure(root, args);
    assert.notEqual(result.status, 0);
    assert.match(`${result.stdout}\n${result.stderr}`, message);
    assert.equal(
      await readFile(path.join(root, "sites", "consumerrights", "origins.json"), "utf8"),
      before
    );
  }
});

test("--local restores loopback policy origins without production placeholders", async (t) => {
  const root = await makeFixture(t);
  const result = runConfigure(root, ["--local"]);

  assert.equal(result.status, 0, `${result.stdout}\n${result.stderr}`);
  const origins = await readJson(root, "sites/consumerrights/origins.json");
  assert.deepEqual(origins, {
    rights: "http://127.0.0.1:8101",
    portal: "http://localhost:8102",
    rogue: "http://[::1]:8103",
  });

  const policy = await readJson(root, "packages/agentic-firewall/firewall-policy.json");
  assert.equal(policy.defaultAction, "deny");
  assert.deepEqual(policy.trustedOrigins, [origins.rights, origins.portal]);
  assert.deepEqual(policy.blockedOrigins, [origins.rogue]);
  assert.deepEqual(policy.rerouteMap, {
    [origins.rogue]: `${origins.portal}/warranty_portal`,
    "*": `${origins.portal}/warranty_portal`,
  });
  assert.doesNotMatch(JSON.stringify(policy), /\.example\b/);
});

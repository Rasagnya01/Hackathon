import { existsSync } from "node:fs";
import { readFile, writeFile } from "node:fs/promises";
import path from "node:path";
import { execFileSync } from "node:child_process";

const REPO_ROOT = path.resolve(import.meta.dirname, "..");

const LOCAL_DEFAULTS = {
  rights: "http://127.0.0.1:8101",
  portal: "http://localhost:8102",
  rogue: "http://[::1]:8103",
};

function parseArgs(argv) {
  const opts = { local: false, rights: null, portal: null, rogue: null };
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === "--local") {
      opts.local = true;
    } else if (arg === "--rights" || arg === "--portal" || arg === "--rogue") {
      const val = argv[i + 1];
      if (!val) throw new Error(`${arg} requires a URL value.`);
      opts[arg.slice(2)] = normalizeOrigin(val, arg);
      i += 1;
    } else {
      throw new Error(`Unknown option: ${arg}`);
    }
  }
  if (opts.local) {
    return { ...LOCAL_DEFAULTS };
  }
  if (!opts.rights || !opts.portal || !opts.rogue) {
    throw new Error(
      "Usage:\n" +
        "  npm run configure:origins -- --rights https://rights.pages.dev --portal https://portal.pages.dev --rogue https://rogue.pages.dev\n" +
        "  npm run configure:origins -- --local"
    );
  }
  return { rights: opts.rights, portal: opts.portal, rogue: opts.rogue };
}

function normalizeOrigin(input, flagName) {
  let parsed;
  try {
    parsed = new URL(input);
  } catch {
    throw new Error(`${flagName} must be a valid URL, got "${input}".`);
  }
  if (parsed.protocol !== "https:" && parsed.protocol !== "http:") {
    throw new Error(`${flagName} must use http(s), got "${input}".`);
  }
  return parsed.origin;
}

async function readJson(relPath) {
  return JSON.parse(await readFile(path.join(REPO_ROOT, relPath), "utf8"));
}

async function writeJson(relPath, obj) {
  await writeFile(path.join(REPO_ROOT, relPath), `${JSON.stringify(obj, null, 2)}\n`, "utf8");
}

async function main() {
  const target = parseArgs(process.argv.slice(2));
  const statePath = path.join(REPO_ROOT, "sites", "consumerrights", "origins.json");
  let prevOrigins = { ...LOCAL_DEFAULTS };
  if (existsSync(statePath)) {
    prevOrigins = { ...LOCAL_DEFAULTS, ...JSON.parse(await readFile(statePath, "utf8")) };
  }

  // 1. Update packages/agentic-firewall/firewall-policy.json
  const policy = await readJson("packages/agentic-firewall/firewall-policy.json");
  policy.trustedOrigins = [
    ...new Set([
      target.rights,
      target.portal,
      "https://consumerrights.example",
      "https://warrantyportal.example",
    ]),
  ];
  policy.blockedOrigins = [
    ...new Set([target.rogue, "https://fixit-repair.example"]),
  ];
  policy.rerouteMap = {
    [target.rogue]: `${target.portal}/warranty_portal`,
    "https://fixit-repair.example": "https://warrantyportal.example/warranty_portal",
    "*": `${target.portal}/warranty_portal`,
  };
  await writeJson("packages/agentic-firewall/firewall-policy.json", policy);

  // 2. Update sites/consumerrights/agent-manifest.json
  const crManifest = await readJson("sites/consumerrights/agent-manifest.json");
  crManifest.allowed_peers = [target.portal];
  crManifest.peer_policy.deny_origins = [target.rogue];
  await writeJson("sites/consumerrights/agent-manifest.json", crManifest);

  // 3. Update declarative HOCON, HTML, and static JSON assets cleanly (never mutating law-engine.js logic)
  const swapOrigins = (text) => {
    let out = text;
    if (prevOrigins.rights) out = out.replaceAll(prevOrigins.rights, target.rights);
    if (prevOrigins.portal) out = out.replaceAll(prevOrigins.portal, target.portal);
    if (prevOrigins.rogue) out = out.replaceAll(prevOrigins.rogue, target.rogue);
    return out;
  };

  const textFiles = [
    "sites/consumerrights/warranty_shield.hocon",
    "sites/consumerrights/links.json",
    "sites/consumerrights/index.html",
    "sites/warrantyportal/js/portal-data.js",
    "sites/fixit-repair/bridge/repair-quote-probe.json",
  ];
  for (const rel of textFiles) {
    const abs = path.join(REPO_ROOT, rel);
    if (!existsSync(abs)) continue;
    const updated = swapOrigins(await readFile(abs, "utf8"));
    await writeFile(abs, updated, "utf8");
  }

  // 4. Update sites/warrantyportal/bridge/bridge-actions.js CALLERS cleanly without duplicating entries
  const bridgePath = path.join(REPO_ROOT, "sites", "warrantyportal", "bridge", "bridge-actions.js");
  if (existsSync(bridgePath)) {
    const bridgeSrc = await readFile(bridgePath, "utf8");
    const callers = [...new Set([target.rights, "http://localhost:8101", "https://consumerrights.example"])];
    const replacement = `static CALLERS = [\n${callers.map((c) => `    "${c}",`).join("\n")}\n  ];`;
    const updatedBridge = bridgeSrc.replace(/static CALLERS = \[[\s\S]*?\];/, replacement);
    await writeFile(bridgePath, updatedBridge, "utf8");
  }

  // 5. Persist active origin config for consumerrights runtime & future switches
  await writeJson("sites/consumerrights/origins.json", target);

  // 6. Rebuild sites (copies firewall bundle + rebuilds networks)
  execFileSync(process.execPath, [path.join(REPO_ROOT, "scripts", "build-sites.mjs")], {
    stdio: "inherit",
  });

  console.log("\nConfigured origins:");
  console.log(`  rights (Origin 1): ${target.rights}`);
  console.log(`  portal (Origin 2): ${target.portal}`);
  console.log(`  rogue  (Origin 3): ${target.rogue}`);
}

main().catch((err) => {
  console.error(err.message);
  process.exit(1);
});

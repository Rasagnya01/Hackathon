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

function replaceAllOriginsInText(text, target) {
  const knownRights = [LOCAL_DEFAULTS.rights, "http://localhost:8101", "https://consumerrights.example"];
  const knownPortal = [LOCAL_DEFAULTS.portal, "http://127.0.0.1:8102", "https://warrantyportal.example"];
  const knownRogue = [LOCAL_DEFAULTS.rogue, "http://127.0.0.1:8103", "http://localhost:8103", "https://fixit-repair.example"];

  // Also detect currently configured origins from consumerrights/origins.json if present
  let out = text;
  for (const old of knownRights) out = out.replaceAll(old, target.rights);
  for (const old of knownPortal) out = out.replaceAll(old, target.portal);
  for (const old of knownRogue) out = out.replaceAll(old, target.rogue);
  return out;
}

async function main() {
  const target = parseArgs(process.argv.slice(2));
  const statePath = path.join(REPO_ROOT, "sites", "consumerrights", "origins.json");
  let prevOrigins = null;
  if (existsSync(statePath)) {
    prevOrigins = JSON.parse(await readFile(statePath, "utf8"));
  }

  const swapPrev = (text) => {
    let out = replaceAllOriginsInText(text, target);
    if (prevOrigins) {
      if (prevOrigins.rights) out = out.replaceAll(prevOrigins.rights, target.rights);
      if (prevOrigins.portal) out = out.replaceAll(prevOrigins.portal, target.portal);
      if (prevOrigins.rogue) out = out.replaceAll(prevOrigins.rogue, target.rogue);
    }
    return out;
  };

  // 1. Update packages/agentic-firewall/firewall-policy.json
  const policy = await readJson("packages/agentic-firewall/firewall-policy.json");
  policy.trustedOrigins = [...new Set([target.rights, target.portal, "https://consumerrights.example", "https://warrantyportal.example"])];
  policy.blockedOrigins = [...new Set([target.rogue, "https://fixit-repair.example"])];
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

  // 3. Update HOCON, index.html, links.json, portal-data.js, bridge-actions.js, repair-quote-probe.json
  const textFiles = [
    "sites/consumerrights/warranty_shield.hocon",
    "sites/consumerrights/links.json",
    "sites/consumerrights/index.html",
    "sites/consumerrights/js/law-engine.js",
    "sites/warrantyportal/js/portal-data.js",
    "sites/warrantyportal/bridge/bridge-actions.js",
    "sites/fixit-repair/bridge/repair-quote-probe.json",
  ];
  for (const rel of textFiles) {
    const abs = path.join(REPO_ROOT, rel);
    if (!existsSync(abs)) continue;
    const updated = swapPrev(await readFile(abs, "utf8"));
    await writeFile(abs, updated, "utf8");
  }

  // 4. Persist active origin config for consumerrights runtime & future switches
  await writeJson("sites/consumerrights/origins.json", target);

  // 5. Rebuild sites (copies firewall bundle + rebuilds networks)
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

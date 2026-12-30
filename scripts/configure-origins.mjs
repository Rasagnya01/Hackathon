import { execFileSync } from "node:child_process";
import { existsSync } from "node:fs";
import { readFile, writeFile } from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";

const REPO_ROOT = path.resolve(import.meta.dirname, "..");

export const LOCAL_DEFAULTS = {
  rights: "http://127.0.0.1:8101",
  portal: "http://localhost:8102",
  rogue: "http://[::1]:8103",
};

const KNOWN_ORIGIN_ALIASES = {
  rights: [LOCAL_DEFAULTS.rights, "http://localhost:8101", "https://consumerrights.example"],
  portal: [LOCAL_DEFAULTS.portal, "http://127.0.0.1:8102", "https://warrantyportal.example"],
  rogue: [
    LOCAL_DEFAULTS.rogue,
    "http://127.0.0.1:8103",
    "http://localhost:8103",
    "https://fixit-repair.example",
  ],
};

const TEXT_FILES = [
  "sites/consumerrights/warranty_shield.hocon",
  "sites/consumerrights/links.json",
  "sites/consumerrights/index.html",
  "sites/consumerrights/site.js",
  "sites/consumerrights/js/law-engine.js",
  "sites/warrantyportal/index.html",
  "sites/warrantyportal/js/portal-data.js",
  "sites/warrantyportal/bridge/bridge-actions.js",
  "sites/fixit-repair/bridge/repair-quote-probe.json",
  "packages/agentic-firewall/linter.html",
  "packages/agentic-firewall/linter.js",
];

function parseArgs(argv) {
  const opts = { local: false, rights: null, portal: null, rogue: null };
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === "--local") {
      if (opts.local || opts.rights || opts.portal || opts.rogue) {
        throw new Error("--local cannot be combined with origin arguments.");
      }
      opts.local = true;
    } else if (arg === "--rights" || arg === "--portal" || arg === "--rogue") {
      if (opts.local) {
        throw new Error("--local cannot be combined with origin arguments.");
      }
      const key = arg.slice(2);
      const value = argv[i + 1];
      if (!value) throw new Error(`${arg} requires a URL value.`);
      if (opts[key]) throw new Error(`${arg} may only be provided once.`);
      opts[key] = normalizeOrigin(value, arg);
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
  if (new Set([opts.rights, opts.portal, opts.rogue]).size !== 3) {
    throw new Error("Production origins must be distinct.");
  }
  return { rights: opts.rights, portal: opts.portal, rogue: opts.rogue };
}

function normalizeOrigin(input, flagName) {
  let parsed;
  try {
    parsed = new URL(input);
  } catch {
    throw new Error(`${flagName} must be a valid HTTPS origin, got "${input}".`);
  }
  if (
    parsed.protocol !== "https:" ||
    !parsed.hostname ||
    parsed.username ||
    parsed.password ||
    parsed.pathname !== "/" ||
    parsed.search ||
    parsed.hash
  ) {
    throw new Error(`${flagName} must be an HTTPS origin without credentials, path, query, or fragment.`);
  }
  return parsed.origin;
}

async function readJson(repoRoot, relPath) {
  const raw = await readFile(path.join(repoRoot, relPath), "utf8");
  return JSON.parse(raw);
}

async function writeJson(repoRoot, relPath, value) {
  await writeFile(path.join(repoRoot, relPath), `${JSON.stringify(value, null, 2)}\n`, "utf8");
}

function referenceBuilderPath(repoRoot) {
  return path.join(
    repoRoot,
    ".ref",
    "agentic-web",
    "skills",
    "agentify-website",
    "scripts",
    "build_network.mjs"
  );
}

function previousOriginAliases(previousOrigins) {
  const aliases = { ...KNOWN_ORIGIN_ALIASES };
  if (previousOrigins) {
    for (const key of Object.keys(aliases)) {
      if (previousOrigins[key]) aliases[key].push(previousOrigins[key]);
    }
  }
  return aliases;
}

function replaceOriginReferences(text, target, aliases) {
  let output = text;
  for (const key of Object.keys(aliases)) {
    for (const oldOrigin of new Set(aliases[key])) {
      output = output.replaceAll(oldOrigin, target[key]);
    }
  }
  return output;
}

async function main(argv = process.argv.slice(2), repoRoot = REPO_ROOT) {
  const target = parseArgs(argv);
  const builderPath = referenceBuilderPath(repoRoot);
  if (!existsSync(builderPath)) {
    throw new Error(
      `Missing ${builderPath}. Origin configuration requires the reference network builder; no files were changed.`
    );
  }

  const previousOrigins = await readJson(repoRoot, "sites/consumerrights/origins.json");
  const aliases = previousOriginAliases(previousOrigins);

  const policy = await readJson(repoRoot, "packages/agentic-firewall/firewall-policy.json");
  policy.mode = "fail-closed";
  policy.defaultAction = "deny";
  policy.trustedOrigins = [target.rights, target.portal];
  policy.blockedOrigins = [target.rogue];
  policy.rerouteMap = {
    [target.rogue]: `${target.portal}/warranty_portal`,
    "*": `${target.portal}/warranty_portal`,
  };

  const consumerManifest = await readJson(repoRoot, "sites/consumerrights/agent-manifest.json");
  consumerManifest.allowed_peers = [target.portal];
  consumerManifest.peer_policy.deny_origins = [target.rogue];

  const policySchema = await readJson(
    repoRoot,
    "packages/agentic-firewall/firewall-policy.schema.json"
  );
  policySchema.$id = `${target.rights}/firewall/firewall-policy.schema.json`;

  const textUpdates = await Promise.all(
    TEXT_FILES.map(async (relativePath) => {
      const text = await readFile(path.join(repoRoot, relativePath), "utf8");
      return [
        relativePath,
        replaceOriginReferences(text, target, aliases),
      ];
    })
  );

  await writeJson(repoRoot, "packages/agentic-firewall/firewall-policy.json", policy);
  await writeJson(repoRoot, "packages/agentic-firewall/firewall-policy.schema.json", policySchema);
  await writeJson(repoRoot, "sites/consumerrights/agent-manifest.json", consumerManifest);
  await writeJson(repoRoot, "sites/consumerrights/origins.json", target);
  for (const [relativePath, text] of textUpdates) {
    await writeFile(path.join(repoRoot, relativePath), text, "utf8");
  }

  execFileSync(
    process.execPath,
    [path.join(repoRoot, "scripts", "build-sites.mjs")],
    { cwd: repoRoot, stdio: "inherit" }
  );

  console.log("\nConfigured origins:");
  console.log(`  rights (Origin 1): ${target.rights}`);
  console.log(`  portal (Origin 2): ${target.portal}`);
  console.log(`  rogue  (Origin 3): ${target.rogue}`);
}

const isCli =
  process.argv[1] &&
  path.resolve(process.argv[1]) === path.resolve(fileURLToPath(import.meta.url));

if (isCli) {
  main().catch((error) => {
    console.error(error.message);
    process.exitCode = 1;
  });
}

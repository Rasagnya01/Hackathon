import { execFileSync } from "node:child_process";
import { existsSync } from "node:fs";
import { cp, mkdir, readFile, writeFile } from "node:fs/promises";
import path from "node:path";

const REPO_ROOT = path.resolve(import.meta.dirname, "..");
const FW_SRC = path.join(REPO_ROOT, "packages", "agentic-firewall");
const FW_DEST = path.join(REPO_ROOT, "sites", "consumerrights", "firewall");
const LINTER_OUT = path.join(REPO_ROOT, "sites", "consumerrights", "linter.html");

const FIREWALL_FILES = [
  "package.json",
  "index.js",
  "policy-engine.js",
  "evidence-ledger.js",
  "linter.js",
  "linter.html",
  "firewall-policy.json",
  "firewall-policy.schema.json",
];

/**
 * Bundle packages/agentic-firewall into sites/consumerrights/firewall/ and
 * generate self-contained sites/consumerrights/linter.html for Cloudflare Pages.
 */
export async function buildSites() {
  await mkdir(FW_DEST, { recursive: true });

  for (const file of FIREWALL_FILES) {
    await cp(path.join(FW_SRC, file), path.join(FW_DEST, file));
  }

  // Create root-level sites/consumerrights/linter.html referencing ./firewall/linter.js
  const rawHtml = await readFile(path.join(FW_SRC, "linter.html"), "utf8");
  const bundledHtml = rawHtml.replace(
    '<script type="module" src="./linter.js"></script>',
    '<script type="module" src="./firewall/linter.js"></script>'
  );
  await writeFile(LINTER_OUT, bundledHtml, "utf8");

  console.log(`Bundled AgenticFirewall into ${FW_DEST}`);
  console.log(`Generated self-contained ${LINTER_OUT}`);

  // Rebuild HOCON networks if .ref/agentic-web is present
  const refBuilder = path.join(
    REPO_ROOT,
    ".ref",
    "agentic-web",
    "skills",
    "agentify-website",
    "scripts",
    "build_network.mjs"
  );
  if (existsSync(refBuilder)) {
    execFileSync(process.execPath, [path.join(REPO_ROOT, "scripts", "build-networks.mjs")], {
      stdio: "inherit",
    });
  } else {
    console.log("Skipping HOCON rebuild (.ref/agentic-web not present; run `npm run setup:ref` to rebuild networks).");
  }
}

const isCli =
  process.argv[1] && path.resolve(process.argv[1]) === path.resolve(import.meta.filename);

if (isCli) {
  await buildSites();
}

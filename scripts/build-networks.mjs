import { execFileSync } from "node:child_process";
import { existsSync } from "node:fs";
import path from "node:path";

const repoRoot = path.resolve(import.meta.dirname, "..");
const builderPath = path.join(
  repoRoot,
  ".ref",
  "agentic-web",
  "skills",
  "agentify-website",
  "scripts",
  "build_network.mjs"
);

if (!existsSync(builderPath)) {
  console.error(
    "Missing .ref/agentic-web. Run `npm run setup:ref` first to clone the official agentic-web reference repository."
  );
  process.exit(1);
}

const extraArgs = process.argv.slice(2);

const TARGETS = [
  {
    name: "consumerrights",
    hocon: path.join(repoRoot, "sites", "consumerrights", "warranty_shield.hocon"),
    manifest: path.join(repoRoot, "sites", "consumerrights", "agent-manifest.json"),
    runtime: path.join(repoRoot, "sites", "consumerrights", "runtime"),
  },
  {
    name: "warrantyportal",
    hocon: path.join(repoRoot, "sites", "warrantyportal", "warranty_portal.hocon"),
    manifest: path.join(repoRoot, "sites", "warrantyportal", "agent-manifest.json"),
    runtime: path.join(repoRoot, "sites", "warrantyportal", "runtime"),
  },
  {
    name: "fixit-repair",
    hocon: path.join(repoRoot, "sites", "fixit-repair", "fixit_repair.hocon"),
    manifest: path.join(repoRoot, "sites", "fixit-repair", "agent-manifest.json"),
    runtime: path.join(repoRoot, "sites", "fixit-repair", "runtime"),
  },
];

for (const target of TARGETS) {
  console.log(`\n=== Building network: ${target.name} ===`);
  execFileSync(
    process.execPath,
    [
      builderPath,
      target.hocon,
      "--manifest",
      target.manifest,
      "--runtime",
      target.runtime,
      ...extraArgs,
    ],
    { stdio: "inherit" }
  );
}

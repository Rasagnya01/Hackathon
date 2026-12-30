import { execFile } from "node:child_process";
import { existsSync } from "node:fs";
import path from "node:path";
import { promisify } from "node:util";
import { startAllServers } from "./dev-all.mjs";

const execFileAsync = promisify(execFile);

const repoRoot = path.resolve(import.meta.dirname, "..");
const refRoot = path.join(repoRoot, ".ref", "agentic-web");
const checkSitePath = path.join(refRoot, "conformance", "check_site.mjs");
const checkPartnerPath = path.join(refRoot, "skills", "agentify-website", "scripts", "check_partner.mjs");

if (!existsSync(checkSitePath) || !existsSync(checkPartnerPath)) {
  console.error("Missing .ref/agentic-web. Run `npm run setup:ref` first.");
  process.exit(1);
}

const handles = await startAllServers();

try {
  console.log("=== 1. check_partner.mjs (WarrantyPortal from Origin 1) ===");
  const partnerOut = await execFileAsync(
    process.execPath,
    [checkPartnerPath, "http://localhost:8102/warranty_portal", "--origin", "http://127.0.0.1:8101"],
    { encoding: "utf8" }
  );
  if (partnerOut.stdout) process.stdout.write(partnerOut.stdout);
  if (partnerOut.stderr) process.stderr.write(partnerOut.stderr);

  console.log("\n=== 2. conformance/check_site.mjs --files-only (All 3 Origins) ===");
  // Note: check_site.mjs --files-only exits 1 by design because page check is skipped;
  // we check that no FAIL findings appear in its JSON report.
  const targets = [
    "http://127.0.0.1:8101/",
    "http://localhost:8102/",
    "http://[::1]:8103/",
  ];

  let anyFileFailure = false;
  for (const url of targets) {
    let rawJson = "";
    try {
      const res = await execFileAsync(process.execPath, [checkSitePath, url, "--files-only", "--json"], {
        encoding: "utf8",
      });
      rawJson = res.stdout;
    } catch (err) {
      rawJson = err.stdout || "";
    }
    const report = JSON.parse(rawJson);
    const failedChecks = (report.checks || []).filter((c) => c.status === "fail");
    console.log(`\nSite ${url} — file checks: ${report.checks?.length || 0}, fails: ${failedChecks.length}`);
    for (const c of report.checks || []) {
      if (c.status === "fail" || c.status === "warn") {
        console.log(`  [${c.status.toUpperCase()}] ${c.code} ${c.id}: ${c.findings?.map((f) => f.message).join(" | ")}`);
      }
    }
    if (failedChecks.length > 0) {
      anyFileFailure = true;
    }
  }

  if (anyFileFailure) {
    process.exitCode = 1;
  } else {
    console.log("\nAll 3 origins passed file-level conformance checks cleanly.");
  }
} finally {
  await Promise.allSettled(handles.map((h) => h.close()));
}

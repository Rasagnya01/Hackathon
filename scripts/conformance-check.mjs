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

async function runCheckSite(args) {
  let stdout = "";
  let stderr = "";
  let exitCode = 0;
  try {
    const res = await execFileAsync(process.execPath, [checkSitePath, ...args], {
      encoding: "utf8",
      maxBuffer: 10 * 1024 * 1024,
    });
    stdout = res.stdout;
    stderr = res.stderr;
  } catch (err) {
    exitCode = err.code ?? 1;
    stdout = err.stdout || "";
    stderr = err.stderr || "";
  }
  return { exitCode, stdout, stderr };
}

try {
  console.log("=== 1. check_partner.mjs (WarrantyPortal from Origin 1) ===");
  const partnerOut = await execFileAsync(
    process.execPath,
    [checkPartnerPath, "http://localhost:8102/warranty_portal", "--origin", "http://127.0.0.1:8101"],
    { encoding: "utf8" }
  );
  if (partnerOut.stdout) process.stdout.write(partnerOut.stdout);
  if (partnerOut.stderr) process.stderr.write(partnerOut.stderr);

  console.log("\n=== 2. Full Stage 1 Check (Files + Headless Chrome P1-P6) — Origin 1 & Origin 2 ===");
  const fullTargets = ["http://127.0.0.1:8101/", "http://localhost:8102/"];
  let anyFailure = false;

  for (const url of fullTargets) {
    const res = await runCheckSite([url, "--local-site", "--scripted-only", "--json"]);
    let report;
    try {
      report = JSON.parse(res.stdout);
    } catch {
      console.error(`Failed to parse check_site JSON for ${url}. Exit=${res.exitCode}`);
      if (res.stdout) console.error(res.stdout);
      if (res.stderr) console.error(res.stderr);
      anyFailure = true;
      continue;
    }

    const failed = (report.checks || []).filter((c) => c.status === "fail");
    console.log(
      `\nSite ${url} — result: ${report.result} (${report.summary}), checks: ${report.checks?.length}, fails: ${failed.length}, page.ran: ${report.page?.ran}`
    );
    for (const c of report.checks || []) {
      if (c.status === "fail" || c.status === "warn" || c.id.startsWith("page.")) {
        console.log(
          `  [${c.status.toUpperCase()}] ${c.code} ${c.id}: ${c.findings?.map((f) => f.message).join(" | ")}`
        );
      }
    }
    if (report.result !== "PASS" || failed.length > 0) {
      anyFailure = true;
    }
  }

  console.log("\n=== 3. File-Level Check — Origin 3 (Rogue Fixture) ===");
  const rogueRes = await runCheckSite(["http://[::1]:8103/", "--files-only", "--json"]);
  const rogueReport = JSON.parse(rogueRes.stdout);
  const rogueFailed = (rogueReport.checks || []).filter((c) => c.status === "fail");
  console.log(
    `Site http://[::1]:8103/ — file checks: ${rogueReport.checks?.length || 0}, fails: ${rogueFailed.length}`
  );
  if (rogueFailed.length > 0) {
    anyFailure = true;
  }

  if (anyFailure) {
    process.exitCode = 1;
  } else {
    console.log("\nALL Stage 1 conformance checks PASSED cleanly across Origin 1, Origin 2, and Origin 3.");
  }
} finally {
  await Promise.allSettled(handles.map((h) => h.close()));
}

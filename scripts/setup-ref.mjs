import { execFileSync } from "node:child_process";
import { existsSync } from "node:fs";
import path from "node:path";

const repoRoot = path.resolve(import.meta.dirname, "..");
const refDir = path.join(repoRoot, ".ref", "agentic-web");

if (existsSync(refDir)) {
  console.log(`.ref/agentic-web already present at ${refDir}`);
} else {
  console.log("Cloning https://github.com/cognizant-ai-labs/agentic-web into .ref/agentic-web ...");
  execFileSync(
    "git",
    ["clone", "--depth", "1", "https://github.com/cognizant-ai-labs/agentic-web", refDir],
    { stdio: "inherit" }
  );
}

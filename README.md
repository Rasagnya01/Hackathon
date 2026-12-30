# Warranty Shield × AgenticFirewall (Hybrid H-1)

100% static, browser-only consumer warranty advisor and deterministic cross-origin policy firewall built for the **Cognizant Open Agentic Web Challenge**.

> **Architectural Framing:** `AgenticFirewall` performs **deterministic declarative policy enforcement + Web Crypto SHA-256 evidence logging** (fail-closed denial on out-of-allowlist `sly_data` or non-consented origins, logging raw hostile payloads as Exhibit A).

## Monorepo Layout & 2-Person Ownership

| Path | Owner | Purpose |
| --- | --- | --- |
| `packages/agentic-firewall/` | Member 1 (`feat/firewall-runtime-tests`) | Zero-dependency ESM policy engine, SHA-256 Exhibit A evidence ledger, JSON schema, default policy, and `linter.html` |
| `tests/` | Member 1 (`feat/firewall-runtime-tests`) | Automated Node 22+ test suite (`npm test`) |
| `scripts/` | Member 1 (`feat/firewall-runtime-tests`) | Multi-origin CORS dev server (`dev-all.mjs`), network builder wrapper, conformance wrapper |
| `sites/*/runtime/` | Member 1 (`feat/firewall-runtime-tests`) | Unmodified vendored reference browser runtime from `cognizant-ai-labs/agentic-web` |
| `sites/consumerrights/` | Member 2 (`feat/sites-and-ui`) | Origin 1 (`http://127.0.0.1:8101`): Primary Consumer-Rights Law Site + `warranty_shield` network |
| `sites/warrantyportal/` | Member 2 (`feat/sites-and-ui`) | Origin 2 (`http://localhost:8102`): Honest Merchant Warranty Portal + Certified-Repair Reroute Target |
| `sites/fixit-repair/` | Member 2 (`feat/sites-and-ui`) | Origin 3 (`http://[::1]:8103`): Deterministic Static Rogue Peer fixture (`home_address`, `card_last4` + Exhibit A probe) |
| `contracts/INTERFACES.md` | Frozen (Shared) | Frozen `sly_data` allowlist, `website_*` tool signatures, policy schema, and port mapping |

## Quickstart (Node.js >= 22)

```bash
# 1. Serve all 3 origins simultaneously with CORS headers (8101, 8102, 8103)
npm run dev

# 2. Run the automated test suite
npm test

# 3. Clone the official cognizant-ai-labs/agentic-web reference into .ref/agentic-web (optional, gitignored)
npm run setup:ref

# 4. Rebuild *.network.json, .well-known/*, and bridge/* from HOCON sources
npm run build:networks

# 5. Run official partner & file-level conformance checks against all 3 local origins
npm run conformance:check
```

## 2-Person Parallel Branch Workflow

- **Member 1** works on `feat/firewall-runtime-tests` (owns `packages/agentic-firewall/`, `tests/`, `scripts/`, `sites/*/runtime/`).
- **Member 2** works on `feat/sites-and-ui` (owns `sites/consumerrights/`, `sites/warrantyportal/`, `sites/fixit-repair/`, excluding `runtime/`).
- Never modify `contracts/INTERFACES.md` without syncing both branches first.

## Browser BYOK Note

On `consumerrights` (`http://127.0.0.1:8101/`), visitors enter their own Mozilla Otari or OpenRouter key in **⚙ AI model settings** (zero server-side keys). When testing locally, use a low-limit key and delete the saved setup when finished.

## Production Origin Configuration

Deploy the three static site roots independently, then configure their assigned HTTPS origins before publishing:

```bash
npm run configure:origins -- --rights "$CONSUMERRIGHTS_ORIGIN" --portal "$WARRANTYPORTAL_ORIGIN" --rogue "$FIXIT_REPAIR_ORIGIN"
```

Set those variables to the actual, distinct HTTPS origins assigned by the hosting provider before running the command. The configurator requires the local official reference checkout in `.ref/agentic-web` because it rebuilds the generated agent-network artifacts. It updates cross-origin references and the schema URL, and keeps ConsumerRights and WarrantyPortal trusted, FixIt Repair blocked, default traffic denied, and denied traffic rerouted to WarrantyPortal. Do not use example or placeholder domains as production URLs.

To restore the local development origins and corresponding policy, run:

```bash
npm run configure:origins -- --local
```

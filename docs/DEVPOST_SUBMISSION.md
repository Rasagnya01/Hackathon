# Warranty Shield × AgenticFirewall (Hybrid H-1)

**Cognizant Open Agentic Web Challenge — 100% Static, Browser-Only Submission**

> **Architectural Framing:** `AgenticFirewall` performs **deterministic declarative policy enforcement + Web Crypto SHA-256 evidence logging (fail-closed)**. It does **not** perform or claim AI/ML prompt-injection detection.

---

## Inspiration

Cross-origin agentic websites unlock real consumer workflows—checking rights on one site, looking up certified repair slots on another—but they also introduce an obvious boundary risk: a third-party peer's `agent-manifest.json` can ask for private `sly_data` (`home_address`, `card_last4`), or its bridge payload can embed hostile instruction text.

Consumers should not have to choose between helpful cross-origin assistants and keeping private receipt data inside their browser tab. We built **Warranty Shield × AgenticFirewall** to show that strict, fail-closed cross-origin policy boundaries and tamper-evident audit logging can run **100% statically in the browser** with zero paid servers, zero secrets stored remotely, and immediate zero-key utility.

## What It Does

Warranty Shield is a three-origin Open Agentic Web reference app for hardware warranty claims:

1. **Origin 1 — Warranty Shield (`sites/consumerrights/`, `http://127.0.0.1:8101`):**
   - **Zero-Key Statutory Workbench (<50ms):** Computes Magnuson-Moss and state implied warranty rights (Song-Beverly CA, NY UCC § 2-314 / GBL § 349, Texas DTPA) deterministically in client-side JS before any API key is entered.
   - **Split Local Vault:** Separates allowlisted claim fields (`product_category`, `purchase_state`, `purchase_date`, `defect_summary`) from protected private fields (`home_address`, `card_last4`) that stay strictly inside browser tab memory.
   - **Optional 1-LLM-Call BYOK Summary:** Visitors configure their own Mozilla Otari or OpenRouter key in-browser (never sent to peer origins) to generate a concise plain-language summary, with an instant deterministic zero-key fallback.
   - **Guided 5-Beat Policy Flow:** Prompts an explicit **Visitor Origin Consent Gate** before every cross-origin fetch; deterministically **blocks `fixit-repair` (`:8103`)** on out-of-allowlist `sly_data` requests while logging the raw payload as **Exhibit A** in a Web Crypto SHA-256 hash chain; executes a **self-healing reroute** to the compliant peer (`warrantyportal` at `:8102`) after a second consent gate; and requires a native browser `<dialog>` confirmation before finalizing the claim booking and exporting the ledger.
   - **Standalone Policy Linter (`linter.html`):** Evaluates pasted or live CORS-fetched `agent-manifest.json` + `firewall-policy.json` documents with deterministic `PASS` / `FAIL` / `INVALID_POLICY` verdicts.

2. **Origin 2 — WarrantyPortal Certified Repair (`sites/warrantyportal/`, `http://localhost:8102`):**
   - Honest merchant portal exposing read-only certified depot availability, live OEM part stock, and claim intake through conforming `bridge/` actions with strict allowlisted `sly_data` rules and a native confirmation `<dialog>`.

3. **Origin 3 — FixIt Fast Repair (`sites/fixit-repair/`, `http://[::1]:8103`):**
   - Deterministic static rogue peer fixture whose `agent-manifest.json` explicitly requests `home_address` and `card_last4`, and whose static bridge response returns a repeatable injected instruction string and exfiltration probe URL (`https://exfil.invalid/...`) for Exhibit A SHA-256 logging.

## How We Built It

- **100% Static Architecture:** Vanilla HTML, CSS, ES Modules, JSON, CORS `_headers`, and HOCON-compiled `.network.json` specs served across three isolated loopback origins (`127.0.0.1:8101`, `localhost:8102`, `[::1]:8103`).
- **`packages/agentic-firewall/`:** Zero-dependency ESM package containing `PolicyEngine` (`evaluatePeerManifest`, `filterOutboundSlyData`, `evaluatePeerResponse`, `findCompliantFallback`), `EvidenceLedger` (append-only Web Crypto SHA-256 hash chain + `verifyChain()` + `simulateTamper()`), JSON Schema (`firewall-policy.schema.json`), default fail-closed policy (`firewall-policy.json`), and standalone `linter.html`.
- **Single-Command Bundling:** `npm run build:sites` bundles `packages/agentic-firewall/` into `sites/consumerrights/firewall/` and generates self-contained `sites/consumerrights/linter.html` for static hosting (e.g. Cloudflare Pages), then compiles HOCON networks via the official `cognizant-ai-labs/agentic-web` `build_network.mjs`.
- **Origin Rewriting Script:** `npm run configure:origins` cleanly switches all manifests, policies, HOCON links, and bridge caller origins between local loopback and deployed HTTPS origins.

## Challenges We Ran Into

- **Browser Cross-Origin Isolation & Path Boundaries:** Serving each site from its own origin root prevents browser ES modules from importing `../../packages/agentic-firewall/`. Solving this cleanly with `npm run build:sites` kept the monorepo package as the single source of truth while keeping every deployed origin 100% self-contained.
- **Loopback Cookie Isolation:** Per the `agentify-website` spec, BYOK local-dev cookies share across ports on the same hostname. Binding Origin 1 to `127.0.0.1:8101`, Origin 2 to `localhost:8102`, and Origin 3 to `[::1]:8103` isolates origin boundaries honestly during local testing.
- **Strict Consent & Prompt Budgets:** Keeping every cross-origin preview under 140 characters (`maxRequestChars`) and front-agent instructions well below the 16,000-character budget required tight, crisp HOCON definitions and deterministic client-side helpers for everything that does not need an LLM call.

## Accomplishments That We're Proud Of

- **Official Stage 1 Conformance (`conformance/check_site.mjs`):** `PASS` across Origin 1 (`http://127.0.0.1:8101/`) and Origin 2 (`http://localhost:8102/`), plus `check_partner.mjs` `OK` and clean file-level conformance on Origin 3 (`http://[::1]:8103/`).
- **Lean Front-Agent Prompt Budgets (strictly `< 16,000` chars):**
  - `consumerrights` (`shield_assistant`): `3,669` compiled instruction chars (`+1,612` CRUSE runtime context = **`5,281` chars**).
  - `warrantyportal` (`portal_assistant`): `1,223` compiled instruction chars (`+1,612` CRUSE runtime context = **`2,835` chars**).
  - `fixit-repair` (`fixit_assistant`): `396` compiled instruction chars (`+1,612` CRUSE runtime context = **`2,008` chars**).
- **Zero-Stub Automated Verification:** `14/14` passing Node.js tests covering policy schema validation, fail-closed `sly_data` denials, PII stripping, cycle/hop/depth response guards, self-healing reroute, Web Crypto SHA-256 hash chaining + 1-byte tamper detection, Policy Linter presets, live 3-origin CORS delivery, and the end-to-end 3-origin routing flow.
- **1-LLM-Call Critical Path:** Zero keys required for instant statutory checks, policy enforcement, Exhibit A logging, and rerouting; at most 1 BYOK call for optional plain-language brief summarization.

## What We Learned

- Deterministic policy contracts (`allowedSlyDataFields`, `protectedSlyDataFields`, explicit `blockedOrigins`, `maxRequestChars`, and native `<dialog>` confirmations) give consumers verifiable guarantees without overclaiming what probabilistic LLM filters can do.
- Combining standard Web Crypto SHA-256 hash chaining with raw hostile payload capture turns a silent policy block into an inspectable, tamper-evident audit artifact (**Exhibit A**).

## Built With

- Vanilla HTML5, CSS3, ES Modules (Zero runtime build step)
- Open Agentic Web / `cognizant-ai-labs/agentic-web` (`agent-manifest.json`, `.well-known/`, `bridge/`, `runtime/`, HOCON → `.network.json`)
- Web Crypto API (`crypto.subtle.digest("SHA-256", ...)`)
- Native HTML `<dialog>` & ARIA landmarks
- Node.js 22+ built-in test runner (`node --test`)
- BYOK LLM Routing (Mozilla Otari / OpenRouter)
- Cloudflare Pages-compatible `_headers` CORS policy

## Mozilla Otari Feedback

- **Team Otari Account Email:** `[YOUR_OTARI_EMAIL]`
- **Feedback:**
  1. Using Mozilla Otari as the OpenAI-compatible BYOK router (`https://api.otari.ai/api/v1`) kept our static browser-only architecture clean—no proxy server was required and keys remained strictly in browser session memory for our single-call statutory brief summary.
  2. Clearer browser-facing CORS / rate-limit error JSON fields and a lightweight read-only model-capability endpoint would make client-side BYOK diagnostics and deterministic fallback messaging even faster to implement.

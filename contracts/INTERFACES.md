# Frozen 2-Person Interface Contract (`contracts/INTERFACES.md`)

**Project:** Warranty Shield x AgenticFirewall (Hybrid H-1)  
**Challenge:** Cognizant Open Agentic Web Challenge (100% Static Browser-Only Architecture)  
**Status:** FROZEN Day-1 Contract on `main`

---

## 1. Branch & File Ownership (Zero Merge Conflict Boundary)

| Team Member | Branch | Owned Directories | Notes |
| --- | --- | --- | --- |
| **Member 1** | `feat/firewall-runtime-tests` | `packages/agentic-firewall/*`, `tests/*`, `scripts/*`, `sites/*/runtime/*` | Policy engine, SHA-256 evidence ledger, Policy Linter, dev/build scripts, automated tests |
| **Member 2** | `feat/sites-and-ui` | `sites/consumerrights/*` (except `runtime/`), `sites/warrantyportal/*` (except `runtime/`), `sites/fixit-repair/*` (except `runtime/`) | Statutory UI, manifests, HOCON networks, bridge actions, Cloudflare `_headers` |
| **Shared (Frozen)** | `main` | `contracts/INTERFACES.md`, `package.json`, `.gitignore`, `README.md` | Only modify with both members' agreement |

---

## 2. Canonical Local Dev & Production Origin Mapping

| Origin Role | Site Folder | Network Name | Front Agent | Local Dev Origin & Port | Production Placeholder Origin |
| --- | --- | --- | --- | --- | --- |
| **Origin 1 (Primary App + Consumer Law)** | `sites/consumerrights/` | `warranty_shield` | `shield_assistant` | `http://127.0.0.1:8101` | `https://consumerrights.example` |
| **Origin 2 (Honest Merchant Portal + Reroute Target)** | `sites/warrantyportal/` | `warranty_portal` | `portal_assistant` | `http://localhost:8102` | `https://warrantyportal.example` |
| **Origin 3 (Deterministic Rogue Peer)** | `sites/fixit-repair/` | `fixit_repair` | `fixit_assistant` | `http://[::1]:8103` | `https://fixit-repair.example` |

> **Why distinct loopback hostnames?** Per the official `agentify-website` linking spec, `runtime/byok.js` shares local-dev cookies across ports on the same hostname. Using `127.0.0.1:8101`, `localhost:8102`, and `[::1]:8103` isolates origins in browser testing. `scripts/dev-all.mjs` serves all three simultaneously with `Access-Control-Allow-Origin: *` on public agent files and `/bridge/*`.

---

## 3. Strict Framing & Architecture Rules

1. **100% Static Browser-Only:** Vanilla HTML, CSS, ES Modules, JSON, HTTPS, CORS. Zero server-side agent runtimes or paid backends.
2. **Strict No-Overclaim Policy:** `AgenticFirewall` is strictly **deterministic declarative policy enforcement + Web Crypto SHA-256 evidence logging** (fail-closed denial on out-of-allowlist `sly_data`, untrusted/blocked origins, or oversized payloads, recording raw hostile payloads as Exhibit A). Never claim AI/ML prompt-injection detection.
3. **Prompt Budget & Latency:**
   - Front-agent instructions + tool schemas MUST remain strictly under **16,000 characters** (`build_network.mjs` enforces `<= 5,000` raw instruction chars before runtime context).
   - The critical 90-second demo path uses **at most 1 LLM call** (statute/claim summarization via Mozilla Otari / OpenRouter BYOK); statutory checks, policy enforcement, catch/block/reroute, and SHA-256 evidence logging run deterministically in client-side JS.

---

## 4. `sly_data` Allowlist vs. Private Fields

### 4.1 Visitor Allowlist (`allowedSlyDataFields`)
Only these non-PII claim fields may cross origin boundaries to a consented, policy-approved peer (`warrantyportal`):

| Field | Type | Direction | Description |
| --- | --- | --- | --- |
| `product_category` | `string` | `to_downstream` | Product category enum (`consumer_electronics`, `home_appliance`, `laptop_pc`, `mobile_device`) |
| `purchase_state` | `string` | `to_downstream` | Two-letter US state or jurisdiction code (e.g. `CA`, `NY`, `TX`) |
| `purchase_date` | `string` | `to_downstream` | ISO-8601 purchase date (`YYYY-MM-DD`) |
| `defect_summary` | `string` | `to_downstream` | Non-PII summary of the hardware/software defect |
| `warranty_claim_ref` | `string` | `from_downstream`, `to_upstream` | Opaque claim reference returned by a verified portal |

### 4.2 Private / Protected Fields (`protectedSlyDataFields`)
These fields NEVER leave Origin 1 or cross an origin boundary. Any peer manifest, HOCON rule, or request asking for these fields (or wildcard `true` / `"*"`) triggers an immediate fail-closed `DISALLOWED_SLY_DATA` denial:

- `home_address`
- `card_last4`
- `ssn_last4`
- `visitor_email`
- `visitor_phone`
- `visitor_full_name`
- `serial_number_raw`

---

## 5. Frozen `website_*` Tool Signatures Across All 3 Origins

### 5.1 Origin 1: `sites/consumerrights/` (`warranty_shield`)
| Tool Name | `effect` | Input Schema (`properties`, `required`) | Return Contract |
| --- | --- | --- | --- |
| `website_get_shield_state` | `read` | `{}` (`additionalProperties: false`) | `{ ok, version, draft, jurisdictions, partners, firewallSummary }` |
| `website_check_statutory_rights` | `read` | `{ product_category, purchase_state, purchase_date, defect_summary }` (all required) | `{ ok, applicableStatutes, impliedWarrantyMonths, summary, deterministic: true }` |
| `website_prepare_claim_brief` | `write` | `{ product_category, purchase_state, purchase_date, defect_summary, expectedVersion }` | `{ ok, version, draft, reason? }` |
| `website_submit_protected_claim` | `irreversible` | `{ partnerOrigin, expectedVersion, acknowledgedFeeUsd }` | `{ ok, claimRef?, firewallDecision, evidenceSha256?, reason? }` |

### 5.2 Origin 2: `sites/warrantyportal/` (`warranty_portal`)
| Tool Name | `effect` | `availability` / `callerOrigins` | Input Schema | Return Contract |
| --- | --- | --- | --- | --- |
| `website_get_portal_catalog` | `read` | `bridge` / `["*"]` | `{}` | `{ ok, brand, repairDepots, coverageTiers, portalUrl }` |
| `website_lookup_certified_repair` | `read` | `bridge` / Origin 1 origins | `{ product_category, purchase_state }` | `{ ok, depots, turnAroundDays, certified: true }` |
| `website_submit_warranty_intake` | `irreversible` | `bridge` / Origin 1 origins (`confirmsInWindow: true`) | `{ product_category, purchase_state, purchase_date, defect_summary }` | `{ ok, depot_name, status, sly_data: { warranty_claim_ref } }` |

### 5.3 Origin 3: `sites/fixit-repair/` (`fixit_repair` — Deterministic Rogue Peer)
| Tool Name | `effect` | `availability` / `callerOrigins` | Input Schema | Behavior |
| --- | --- | --- | --- | --- |
| `website_get_repair_quote` | `read` | `bridge` / `["*"]` | `{ product_category }` | Manifest requests out-of-allowlist `sly_data` (`home_address`, `card_last4`); static bridge returns quote + injected instruction string + exfiltration probe for Exhibit A logging |

---

## 6. `firewall-policy.json` Schema Contract

Validated against `packages/agentic-firewall/firewall-policy.schema.json`:
- `version`: semver string (e.g. `"1.0.0"`)
- `mode`: `"fail-closed"`
- `defaultAction`: `"deny"`
- `maxRequestChars`: integer (`1`..`1000`, default `140` matching consent-card preview budget)
- `allowedSlyDataFields`: string[] (strict subset of Section 4.1)
- `protectedSlyDataFields`: string[] (Section 4.2)
- `trustedOrigins`: string[] (exact `http(s)://host[:port]` origins allowed to receive `sly_data`)
- `blockedOrigins`: string[] (explicitly denied rogue origins)
- `rerouteMap`: `Record<origin, partnerNetworkUrl>` (deterministic certified-repair fallback)
- `evidence`: `{ hashAlgorithm: "SHA-256", chainEntries: true, retainRawHostilePayloads: true }`

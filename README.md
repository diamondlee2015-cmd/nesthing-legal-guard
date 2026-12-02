# nesthing-legal-guard

**Zero-dependency deterministic PII redaction, tamper-evident audit receipts, and a fail-closed Human-in-the-Loop (HITL) approval gate for Legal AI.**

Most law firms testing AI hit the same InfoSec wall: you cannot pass security review with a black box. `nesthing-legal-guard` is the open-source, auditable trust layer designed to run *inside* a firm's boundary before any text touches an LLM—and to cryptographically enforce lawyer sign-off before any AI-assisted work product is released.

- **Zero runtime dependencies** (pure TypeScript + Node.js `node:crypto`)
- **Auditable in under 5 minutes** (~450 lines of core logic)
- **Modular jurisdiction packs**: `us-uk` (US SSN/EIN, UK NINO, ISO 13616 Mod-97 IBAN, GDPR/CCPA) and `sg-my` (SG NRIC checksum, SG UEN, MY MyKad with leap-year & context hardening, PDPA/SIAC/AIAC)
- **Tamper-evident receipts**: canonical JSON hashing, policy hashing (zero plaintext party leakage), optional HMAC-SHA256 signing, and constant-time offline verification
- **Fail-closed HITL release gate**: downstream delivery stays blocked (`canRelease: false`) unless a named reviewer explicitly approves the exact `redacted_sha256` digest

---

## Quick Start

Requires Node.js `>=22.18` (runs natively without a build step or `npm install`).

```bash
npm test
```

### End-to-End Example

```ts
import {
  redactLegalText,
  rehydrateLegalText,
  verifyAuditReceipt,
  createApprovalReceipt,
  verifyReleaseEligibility,
} from 'nesthing-legal-guard';

const signingSecret = process.env.FIRM_KMS_HMAC_SECRET!;

// 1. Redact sensitive identifiers before sending text to an LLM
const rawClause =
  'ACME HOLDINGS LTD (EIN: 12-3456789) shall indemnify Client up to £1,250,000.00. Contact counsel@acme.co.uk.';

const redacted = redactLegalText(rawClause, {
  customParties: ['Acme Holdings Ltd'],
  jurisdictions: ['us-uk', 'sg-my'],
  redactAmounts: true,
  signingSecret,
});

// redacted.redacted_text:
// "[PARTY_1] (EIN: [US_EIN_1]) shall indemnify Client up to [AMOUNT_1]. Contact [EMAIL_1]."

// 2. Verify the audit receipt offline (constant-time SHA-256 & HMAC-SHA256)
const receiptCheck = verifyAuditReceipt(redacted.audit_receipt, {
  inputText: rawClause,
  redactedText: redacted.redacted_text,
  signingSecret,
});
if (!receiptCheck.valid) {
  throw new Error(`Audit verification failed: ${receiptCheck.errors.join('; ')}`);
}

// 3. Record mandatory lawyer sign-off bound to the exact redacted document digest
const approval = createApprovalReceipt(
  {
    request_id: 'matter-2026-042',
    redacted_sha256: redacted.audit_receipt.redacted_sha256,
    reviewer_id: 'partner.smith@lawfirm.co.uk',
    decision: 'approved',
    notes: 'Confirmed liability cap and GDPR SCC schedule.',
  },
  signingSecret
);

// 4. Fail-closed gate before releasing downstream work product
const gate = verifyReleaseEligibility(
  approval,
  redacted.audit_receipt.redacted_sha256,
  signingSecret
);

if (!gate.canRelease) {
  throw new Error(`Release blocked: ${gate.reasons.join('; ')}`);
}

// 5. Re-hydrate locally inside the firm's trust boundary (never log local_vault)
const restored = rehydrateLegalText(redacted.redacted_text, redacted.local_vault);
```

---

## Architecture & Audit Map

| File | Responsibility |
| :--- | :--- |
| `src/redact.ts` | Deterministic redaction (case-insensitive word-bounded `customParties`, multi-currency amounts, emails, risk-clause flagging) and safe `rehydrateLegalText` |
| `src/packs/us-uk.ts` | US SSN (SSA exclusions), US EIN (IRS prefixes + context), UK NINO (HMRC rules), IBAN (ISO 13616 Mod-97-10), US/UK phones, GDPR/CCPA & NY/England & Wales clauses |
| `src/packs/sg-my.ts` | SG NRIC/FIN weighted checksum, MY MyKad (leap-year calendar + JPN state codes + 12-digit context guard), SG UEN, `+65`/`+60` phones, PDPA & SIAC/AIAC clauses |
| `src/receipt.ts` | Canonical JSON serialization, `policy_hash` (never embeds plaintext party names), `createAuditReceipt`, and constant-time `verifyAuditReceipt` |
| `src/hitl-gate.ts` | Fail-closed `createApprovalReceipt` and `verifyReleaseEligibility` bound to `redacted_sha256` |
| `tests/redteam.test.ts` | Edge-case & adversarial suite (ALL-CAPS header leaks, word-boundary preservation, null-byte injection, regex metacharacters, `$&` rehydration injection, prototype pollution) |

---

## Security Boundaries & Non-Goals

To keep this library honest and auditable for InfoSec reviews:

1. **Deterministic only, not probabilistic NER**: This library catches structured identifiers, checksummed government/bank IDs, emails, amounts, and explicitly provided `customParties`. It does not attempt probabilistic named-entity recognition on arbitrary unstructured prose.
2. **Local vault handling is the caller's responsibility**: `local_vault` contains plaintext PII mappings and must remain in volatile memory or encrypted firm-controlled storage. Never write `local_vault` to application logs or telemetry.
3. **Production portal & enterprise infrastructure**: `nesthing-legal-guard` covers the verifiable text guardrail and approval contract. Managed PDF batch parsing, resumable TUS uploads, multi-tenant RLS isolation, workflow orchestration, and private VPC deployment are delivered separately via [Nesthing](https://nesthing.com).

---

## License

MIT — see [LICENSE](./LICENSE).

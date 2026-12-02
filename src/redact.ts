import { DEFAULT_JURISDICTIONS, resolveJurisdictionPacks } from './packs/index.ts';
import { computePolicyHash, createAuditReceipt, sha256Hex } from './receipt.ts';
import type { RedactOptions, RedactionResult, RiskClauseRule } from './types.ts';

const CORE_RISK_CLAUSES: readonly RiskClauseRule[] = [
  { id: 'indemnity', pattern: /\bindemnif(?:y|ication|ies)\b|\bhold harmless\b/i },
  { id: 'limitation_of_liability', pattern: /\blimitation of liability\b|\bconsequential damages\b|\bcap on liability\b/i },
  { id: 'non_compete', pattern: /\bnon-?compete\b|\brestraint of trade\b|\bnon-?solicitation\b/i },
  { id: 'liquidated_damages', pattern: /\bliquidated damages\b|\bpenalty clause\b/i },
  { id: 'governing_law', pattern: /\bgoverning law\b|\bjurisdiction\b|\barbitration\b/i },
];

const EMAIL_PATTERN = /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g;

const AMOUNT_PATTERN =
  /(?:(?:\b(?:USD|GBP|EUR|SGD|MYR|AUD|CAD|RM)\b|(?<![A-Za-z])(?:US|S|A|C)?\$|£|€)\s?(?:\d{1,3}(?:,\d{3})+|\d+)(?:\.\d{1,2})?(?:\s?(?:million|billion|thousand|mn|bn|[MBK]))?)\b/gi;

function escapeRegExp(value: string): string {
  return value.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

function buildPartyRegex(party: string): RegExp {
  // Collapse whitespace to \s+ so PDF line wraps ("Acme Holdings\nLtd") and NBSP (\u00A0) still match.
  const parts = party.split(/\s+/).filter(Boolean).map(escapeRegExp);
  const patternBody = parts.join('\\s+');
  const leading = /^[A-Za-z0-9_]/.test(party) ? '(?<![A-Za-z0-9_])' : '';
  const trailing = /[A-Za-z0-9_]$/.test(party) ? '(?![A-Za-z0-9_])' : '';
  return new RegExp(`${leading}${patternBody}${trailing}`, 'gi');
}

/**
 * Deterministically redacts PII, party names, and jurisdiction-specific identifiers
 * before text leaves a law firm's trust boundary for LLM processing.
 */
export function redactLegalText(inputText: string, options: RedactOptions = {}): RedactionResult {
  const raw = String(inputText ?? '');
  const clean = raw.replace(/\u0000/g, '');
  const jurisdictions = options.jurisdictions ?? DEFAULT_JURISDICTIONS;
  const redactAmounts = Boolean(options.redactAmounts);
  const strictMykadContext = options.strictMykadContext !== false;
  const packs = resolveJurisdictionPacks(jurisdictions, { strictMykadContext });

  const valueToToken = new Map<string, string>();
  const vault: Record<string, string> = Object.create(null);
  const counters: Record<string, number> = {};
  const stats: Record<string, number> = {};

  function tokenize(rawValue: string, category: string, caseInsensitiveKey = false): string {
    const normalizedKey = caseInsensitiveKey ? rawValue.toLowerCase() : rawValue;
    const mapKey = `${category}::${normalizedKey}`;
    const existing = valueToToken.get(mapKey);
    if (existing) return existing;

    counters[category] = (counters[category] || 0) + 1;
    let token = `[${category}_${counters[category]}]`;
    while (clean.includes(token)) {
      counters[category] += 1;
      token = `[${category}_${counters[category]}]`;
    }
    valueToToken.set(mapKey, token);
    vault[token] = rawValue;
    stats[category] = (stats[category] || 0) + 1;
    return token;
  }

  let out = clean;

  // 1. Custom party names / codenames (longest-first, case-insensitive, word-bounded)
  const parties = Array.from(
    new Set(
      (options.customParties || [])
        .map((s) => String(s || '').trim())
        .filter(Boolean)
    )
  ).sort((a, b) => b.length - a.length);

  for (const party of parties) {
    const regex = buildPartyRegex(party);
    out = out.replace(regex, (match) => tokenize(match, 'PARTY', true));
  }

  // 2. Jurisdiction-pack deterministic rules
  for (const pack of packs) {
    for (const rule of pack.redactionRules) {
      const regex = new RegExp(rule.pattern.source, rule.pattern.flags);
      out = out.replace(regex, (...args) => {
        const match = args[0] as string;
        const offset = args[args.length - 2] as number;
        const fullText = args[args.length - 1] as string;
        if (rule.validate && !rule.validate(match, fullText, offset)) {
          return match;
        }
        return tokenize(match, rule.category);
      });
    }
  }

  // 3. Universal email redaction
  out = out.replace(EMAIL_PATTERN, (match) => tokenize(match, 'EMAIL', true));

  // 4. Optional monetary amount redaction (USD, GBP, EUR, SGD, MYR, AUD, CAD + shorthand)
  if (redactAmounts) {
    out = out.replace(AMOUNT_PATTERN, (match) => tokenize(match, 'AMOUNT'));
  }

  // 5. Deterministic risk-clause flagging (core + active jurisdiction packs)
  const riskRules: RiskClauseRule[] = [...CORE_RISK_CLAUSES];
  for (const pack of packs) {
    riskRules.push(...pack.riskClauses);
  }
  const detectedRisks = Array.from(
    new Set(riskRules.filter((r) => r.pattern.test(clean)).map((r) => r.id))
  );

  const totalRedactions = Object.values(stats).reduce((acc, n) => acc + n, 0);
  const policyHash = computePolicyHash({
    jurisdictions,
    redactAmounts,
    strictMykadContext,
    customPartiesCount: parties.length,
  });

  const auditReceipt = createAuditReceipt(
    {
      timestamp: options.timestamp ?? new Date().toISOString(),
      jurisdictions,
      policy_hash: policyHash,
      input_sha256: sha256Hex(raw),
      redacted_sha256: sha256Hex(out),
      total_redactions: totalRedactions,
    },
    options.signingSecret
  );

  return {
    redacted_text: out,
    local_vault: { ...vault },
    stats,
    total_redactions: totalRedactions,
    detected_risk_clauses: detectedRisks,
    audit_receipt: auditReceipt,
  };
}

/**
 * Safely re-hydrates redacted tokens locally using the caller's vault.
 * Uses a callback replacer to prevent `$&` / `$1` replacement injection and
 * `Object.hasOwn` to prevent prototype-chain lookups.
 */
export function rehydrateLegalText(
  redactedText: string,
  localVault: Record<string, string>
): string {
  if (!redactedText || !localVault || typeof localVault !== 'object') {
    return String(redactedText ?? '');
  }
  return redactedText.replace(/\[[A-Z0-9_]+_\d+\]/g, (token) =>
    Object.prototype.hasOwnProperty.call(localVault, token) ? localVault[token] : token
  );
}

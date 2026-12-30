import type { CustomRule, FindingDecision, PiiPolicy, ScanPolicy, SecretCategory, Severity } from './types.ts'

export const HIGH_CONFIDENCE_THRESHOLD = 0.85

/**
 * Categories that are always treated as credentials/secrets for the send gate.
 * High-confidence findings in these categories can never be bypassed by a
 * client-supplied allowlist hash; they must be redacted.
 */
const CORE_SECRET_CATEGORIES: ReadonlySet<SecretCategory> = new Set([
  'credential',
  'token',
  'key',
  'cloud',
  'database',
  'cookie',
])

const ALLOWLISTABLE_PII_TYPES = new Set(['pii-email', 'pii-username', 'pii-ip', 'pii-hostname'])

export interface FindingLike {
  type: string
  category: SecretCategory
  severity: Severity
  confidence: number
}

/**
 * False-positive allowlisting is intended for heuristic/optional-PII/custom
 * findings. Core secret rules cannot be allowlisted away for model egress:
 * the server gate always requires them to be redacted.
 */
export function isAllowlistableFinding(finding: Pick<FindingLike, 'type' | 'category'>): boolean {
  if (finding.category === 'custom' || finding.category === 'entropy') return true
  return ALLOWLISTABLE_PII_TYPES.has(finding.type)
}

/**
 * Send-gate blocking predicate. This intentionally does not depend on a single
 * confidence cutoff: derived/encoded wrappers, cookies, OAuth codes and other
 * core secrets block even when their confidence is below 85%.
 */
export function isBlockingFinding(finding: FindingLike): boolean {
  if (CORE_SECRET_CATEGORIES.has(finding.category)) {
    return finding.severity === 'critical' || finding.severity === 'high' || finding.confidence >= 0.8
  }
  if (finding.severity === 'critical') return true
  return finding.confidence >= HIGH_CONFIDENCE_THRESHOLD
}

export function isResolvedForSend(finding: FindingLike, decision: FindingDecision): boolean {
  if (decision === 'redact') return true
  if (decision === 'false-positive' && isAllowlistableFinding(finding)) return true
  return !isBlockingFinding(finding)
}

const FLAG_ORDER = ['d', 'g', 'i', 'm', 's', 'u'] as const

export function normalizeRuleFlags(flags: string): string {
  const wanted = new Set(flags.replace(/[^dgimsuvy]/g, '').split(''))
  wanted.add('g')
  if (!wanted.has('d')) wanted.add('d')
  // Keep flags deterministic and reject stateful/unsafe flags.
  return FLAG_ORDER.filter((flag) => wanted.has(flag)).join('')
}

/**
 * Rejects obvious catastrophic-backtracking regexes before they reach the
 * browser worker or the server-side gate. This is defense in depth, not a
 * complete ReDoS proof.
 */
export function validateCustomPattern(pattern: string): string | null {
  if (!pattern || pattern.length > 300) return 'Pattern must be 1-300 characters.'
  if (/\\[1-9]/.test(pattern)) return 'Backreferences are not allowed in custom rules.'
  if (/\((?:[^()\\]|\\.)*[+*](?:[^()\\]|\\.)*\)\s*[+*{]/.test(pattern)) {
    return 'Nested quantifiers are not allowed in custom rules.'
  }
  if (/\[[^\]]*\]\s*[+*]\s*[+*]/.test(pattern)) return 'Doubled quantifiers are not allowed.'
  try {
    // Compile without global to avoid mutating lastIndex during validation.
    new RegExp(pattern, 'd')
  } catch {
    return 'Pattern is not a valid regular expression.'
  }
  return null
}

export function compileCustomRule(rule: CustomRule): { regex: RegExp | null; error: string | null } {
  if (!rule.enabled) return { regex: null, error: null }
  const problem = validateCustomPattern(rule.pattern)
  if (problem) return { regex: null, error: `${rule.name || 'Custom rule'}: ${problem}` }
  try {
    return { regex: new RegExp(rule.pattern, normalizeRuleFlags(rule.flags || 'i')), error: null }
  } catch {
    return { regex: null, error: `${rule.name || 'Custom rule'}: invalid regular expression.` }
  }
}

export function sanitizePlaceholderType(value: string, fallback = 'SECRET'): string {
  const cleaned = value
    .toUpperCase()
    .replace(/[^A-Z0-9_]+/g, '_')
    .replace(/^_+|_+$/g, '')
    .slice(0, 32)
  return cleaned || fallback
}

export function defaultCustomRule(overrides: Partial<CustomRule> = {}): CustomRule {
  return {
    id: overrides.id ?? `custom-${Date.now().toString(36)}`,
    name: overrides.name ?? 'Custom rule',
    pattern: overrides.pattern ?? '',
    flags: overrides.flags ?? 'i',
    severity: overrides.severity ?? 'high',
    placeholderType: sanitizePlaceholderType(overrides.placeholderType ?? 'CUSTOM_SECRET'),
    confidence: overrides.confidence ?? 0.9,
    enabled: overrides.enabled ?? true,
  }
}

export const PII_PRESETS: Record<'strict' | 'balanced' | 'internal', PiiPolicy> = {
  strict: { emails: true, usernames: true, ips: true, hostnames: true },
  balanced: { emails: true, usernames: false, ips: false, hostnames: false },
  internal: { emails: false, usernames: false, ips: false, hostnames: false },
}

export function defaultPolicy(profile: 'strict' | 'balanced' | 'internal' = 'balanced'): ScanPolicy {
  const entropyThreshold = profile === 'strict' ? 4.2 : profile === 'balanced' ? 4.5 : 4.8
  return {
    profile,
    pii: { ...PII_PRESETS[profile] },
    entropy: { enabled: true, threshold: entropyThreshold, minLength: 24 },
    customRules: [],
    allowlist: [],
  }
}

export function policyWithProfile(
  profile: 'strict' | 'balanced' | 'internal',
  existing: Pick<ScanPolicy, 'customRules' | 'allowlist'> = { customRules: [], allowlist: [] },
): ScanPolicy {
  return { ...defaultPolicy(profile), ...existing }
}

export function severityRank(severity: Severity): number {
  switch (severity) {
    case 'critical':
      return 0
    case 'high':
      return 1
    case 'medium':
      return 2
    case 'low':
      return 3
  }
}

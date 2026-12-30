import type { CustomRule, ScanPolicy, SecretCategory, Severity } from './types.ts'
import { compileCustomRule, sanitizePlaceholderType } from './policy.ts'

export type MaskKind =
  | 'generic'
  | 'token'
  | 'jwt'
  | 'private-key'
  | 'email'
  | 'card'
  | 'ssn'
  | 'url-credential'
  | 'cookie'
  | 'database'
  | 'ip'
  | 'username'
  | 'hostname'
  | 'base64'

export interface RawFinding {
  ruleId: string
  type: string
  category: SecretCategory
  label: string
  severity: Severity
  confidence: number
  priority: number
  placeholderType: string
  hint: string | null
  rawValue: string
  start: number
  end: number
  maskKind: MaskKind
  source: 'builtin' | 'custom' | 'entropy'
  seq: number
}

interface TextPattern {
  ruleId: string
  type: string
  label: string
  category: SecretCategory
  severity: Severity
  confidence: number
  priority: number
  placeholderType: string
  hint: string
  maskKind: MaskKind
  regex: RegExp
  group?: number
  trimTrailingPunctuation?: boolean
  validate?: (value: string, match: RegExpExecArray) => boolean
}

const PUNCTUATION_TAIL = /[.,;:)\]}]+$/

function regex(source: string, flags = 'g'): RegExp {
  const cleaned = flags.replace(/[^dgimsuvy]/g, '')
  const withD = cleaned.includes('d') ? cleaned : `${cleaned}d`
  return new RegExp(source, withD.includes('g') ? withD : `${withD}g`)
}

const TEXT_PATTERNS: TextPattern[] = [
  {
    ruleId: 'private-key-pem',
    type: 'private-key',
    label: 'Private key block',
    category: 'key',
    severity: 'critical',
    confidence: 1,
    priority: 100,
    placeholderType: 'PRIVATE_KEY',
    hint: 'Private key material must be rotated and never shared with a model.',
    maskKind: 'private-key',
    regex: regex(
      /-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY-----[\s\S]{20,}?-----END (?:[A-Z0-9 ]+ )?PRIVATE KEY-----/.source,
    ),
  },
  {
    ruleId: 'private-key-pgp',
    type: 'private-key',
    label: 'PGP private key block',
    category: 'key',
    severity: 'critical',
    confidence: 1,
    priority: 100,
    placeholderType: 'PRIVATE_KEY',
    hint: 'Private key material must be rotated and never shared with a model.',
    maskKind: 'private-key',
    regex: regex(/-----BEGIN PGP PRIVATE KEY BLOCK-----[\s\S]{20,}?-----END PGP PRIVATE KEY BLOCK-----/.source),
  },
  {
    ruleId: 'aws-access-key',
    type: 'aws-access-key',
    label: 'AWS access key ID',
    category: 'cloud',
    severity: 'critical',
    confidence: 0.99,
    priority: 100,
    placeholderType: 'AWS_ACCESS_KEY',
    hint: 'Rotate the AWS access key and review CloudTrail for use.',
    maskKind: 'token',
    regex: regex(/\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/.source),
  },
  {
    ruleId: 'github-token',
    type: 'github-token',
    label: 'GitHub token',
    category: 'token',
    severity: 'critical',
    confidence: 0.99,
    priority: 100,
    placeholderType: 'GITHUB_TOKEN',
    hint: 'Revoke the token in GitHub settings and audit its activity.',
    maskKind: 'token',
    regex: regex(
      /\b(?:gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{40,})\b/.source,
    ),
  },
  {
    ruleId: 'opencode-key',
    type: 'opencode-key',
    label: 'OpenCode API key',
    category: 'key',
    severity: 'critical',
    confidence: 0.99,
    priority: 100,
    placeholderType: 'API_KEY',
    hint: 'Revoke and rotate the OpenCode API key immediately.',
    maskKind: 'token',
    regex: regex(/\boc_sk_[A-Za-z0-9_-]{20,}\b/.source),
  },
  {
    ruleId: 'sk-api-key',
    type: 'api-key',
    label: 'API key with sk- prefix',
    category: 'key',
    severity: 'critical',
    confidence: 0.98,
    priority: 100,
    placeholderType: 'API_KEY',
    hint: 'Revoke the key with its provider and check usage logs.',
    maskKind: 'token',
    regex: regex(/\bsk-(?:ant-|proj-)?[A-Za-z0-9_-]{20,}\b/.source),
  },
  {
    ruleId: 'stripe-key',
    type: 'stripe-key',
    label: 'Stripe secret key',
    category: 'key',
    severity: 'critical',
    confidence: 0.99,
    priority: 100,
    placeholderType: 'STRIPE_KEY',
    hint: 'Roll the Stripe key immediately and inspect payment activity.',
    maskKind: 'token',
    regex: regex(/\b(?:sk|rk)_(?:live|test)_[0-9A-Za-z]{16,}\b/.source),
  },
  {
    ruleId: 'slack-token',
    type: 'slack-token',
    label: 'Slack token',
    category: 'token',
    severity: 'critical',
    confidence: 0.99,
    priority: 100,
    placeholderType: 'SLACK_TOKEN',
    hint: 'Revoke the token and review workspace audit logs.',
    maskKind: 'token',
    regex: regex(/\bxox[baprs]-[A-Za-z0-9-]{10,}\b/.source),
  },
  {
    ruleId: 'google-api-key',
    type: 'google-api-key',
    label: 'Google API key',
    category: 'key',
    severity: 'high',
    confidence: 0.97,
    priority: 100,
    placeholderType: 'API_KEY',
    hint: 'Restrict or rotate the Google API key.',
    maskKind: 'token',
    regex: regex(/\bAIza[0-9A-Za-z_-]{35}\b/.source),
  },
  {
    ruleId: 'gitlab-token',
    type: 'gitlab-token',
    label: 'GitLab token',
    category: 'token',
    severity: 'critical',
    confidence: 0.98,
    priority: 100,
    placeholderType: 'TOKEN',
    hint: 'Revoke the GitLab token and audit recent access.',
    maskKind: 'token',
    regex: regex(/\bglpat-[A-Za-z0-9_-]{20,}\b/.source),
  },
  {
    ruleId: 'npm-token',
    type: 'npm-token',
    label: 'npm access token',
    category: 'token',
    severity: 'critical',
    confidence: 0.98,
    priority: 100,
    placeholderType: 'TOKEN',
    hint: 'Revoke the npm token and check package publish history.',
    maskKind: 'token',
    regex: regex(/\bnpm_[A-Za-z0-9]{36}\b/.source),
  },
  {
    ruleId: 'pypi-token',
    type: 'pypi-token',
    label: 'PyPI token',
    category: 'token',
    severity: 'critical',
    confidence: 0.98,
    priority: 100,
    placeholderType: 'TOKEN',
    hint: 'Revoke the PyPI token and review releases.',
    maskKind: 'token',
    regex: regex(/\bpypi-[A-Za-z0-9_-]{30,}\b/.source),
  },
  {
    ruleId: 'sendgrid-key',
    type: 'sendgrid-key',
    label: 'SendGrid API key',
    category: 'key',
    severity: 'critical',
    confidence: 0.98,
    priority: 100,
    placeholderType: 'API_KEY',
    hint: 'Revoke the SendGrid key and review sending activity.',
    maskKind: 'token',
    regex: regex(/\bSG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}\b/.source),
  },
  {
    ruleId: 'huggingface-token',
    type: 'huggingface-token',
    label: 'Hugging Face token',
    category: 'token',
    severity: 'high',
    confidence: 0.97,
    priority: 100,
    placeholderType: 'TOKEN',
    hint: 'Revoke the token in Hugging Face settings.',
    maskKind: 'token',
    regex: regex(/\bhf_[A-Za-z0-9]{20,}\b/.source),
  },
  {
    ruleId: 'digitalocean-token',
    type: 'digitalocean-token',
    label: 'DigitalOcean token',
    category: 'cloud',
    severity: 'critical',
    confidence: 0.99,
    priority: 100,
    placeholderType: 'TOKEN',
    hint: 'Revoke the DigitalOcean token and review account activity.',
    maskKind: 'token',
    regex: regex(/\bdop_v1_[a-f0-9]{64}\b/.source),
  },
  {
    ruleId: 'google-oauth-token',
    type: 'google-oauth-token',
    label: 'Google OAuth access token',
    category: 'cloud',
    severity: 'critical',
    confidence: 0.98,
    priority: 100,
    placeholderType: 'OAUTH_TOKEN',
    hint: 'Revoke the OAuth grant and rotate credentials.',
    maskKind: 'token',
    regex: regex(/\bya29\.[0-9A-Za-z_-]{20,}\b/.source),
  },
  {
    ruleId: 'jwt',
    type: 'jwt',
    label: 'JSON Web Token',
    category: 'token',
    severity: 'critical',
    confidence: 0.99,
    priority: 100,
    placeholderType: 'JWT',
    hint: 'JWTs are bearer credentials. Treat the capture as a credential dump.',
    maskKind: 'jwt',
    regex: regex(/\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b/.source),
  },
  {
    ruleId: 'bearer-token',
    type: 'bearer-token',
    label: 'Bearer token',
    category: 'token',
    severity: 'critical',
    confidence: 0.97,
    priority: 100,
    placeholderType: 'TOKEN',
    hint: 'Bearer credentials grant direct API access.',
    maskKind: 'token',
    regex: regex(/\bBearer\s+([A-Za-z0-9._~+/=-]{16,})/.source, 'gi'),
    group: 1,
    validate: (value) => !/^REDACTED/i.test(value),
  },
  {
    ruleId: 'basic-auth',
    type: 'basic-auth',
    label: 'Basic auth credentials',
    category: 'credential',
    severity: 'high',
    confidence: 0.95,
    priority: 100,
    placeholderType: 'CREDENTIAL',
    hint: 'Basic auth values are base64-encoded username and password pairs.',
    maskKind: 'token',
    regex: regex(/\bBasic\s+([A-Za-z0-9+/]{12,}={0,2})/.source, 'gi'),
    group: 1,
    validate: (value) => {
      const decoded = decodeBase64Text(value)
      if (!decoded) return false
      if (decoded.includes(':')) return true
      return /^[\x20-\x7e]+$/.test(decoded)
    },
  },
  {
    ruleId: 'db-connection-string',
    type: 'db-connection-string',
    label: 'Database connection string',
    category: 'database',
    severity: 'critical',
    confidence: 0.98,
    priority: 101,
    placeholderType: 'DB_CONNECTION',
    hint: 'Connection strings commonly contain database credentials and internal hosts.',
    maskKind: 'database',
    regex: regex(
      /\b(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis(?:s)?|amqp(?:s)?|mssql|sqlserver|oracle|clickhouse):\/\/[^\s"'<>]+/.source,
      'gi',
    ),
    trimTrailingPunctuation: true,
    validate: (value) => value.includes('@') || /[?&](?:password|passwd|pwd)=/i.test(value),
  },
  {
    ruleId: 'url-credentials',
    type: 'url-credentials',
    label: 'Username or password in URL',
    category: 'credential',
    severity: 'critical',
    confidence: 0.99,
    priority: 100,
    placeholderType: 'URL_CREDENTIAL',
    hint: 'Credentials in URLs leak through logs, history and referrers.',
    maskKind: 'url-credential',
    regex: regex(/\b([a-z][a-z0-9+.-]*:\/\/)([^/\s:@]+:[^/\s@]+)@/.source, 'gi'),
    group: 2,
  },
  {
    ruleId: 'cookie-header',
    type: 'cookie-header',
    label: 'Cookie header',
    category: 'cookie',
    severity: 'high',
    confidence: 0.94,
    priority: 95,
    placeholderType: 'COOKIE',
    hint: 'Cookie headers carry session and authentication state.',
    maskKind: 'cookie',
    regex: regex(/\b((?:set-)?cookie\s*:\s*)([^\r\n]+)/.source, 'gi'),
    group: 2,
  },
  {
    ruleId: 'sensitive-header',
    type: 'sensitive-header',
    label: 'Sensitive authentication header',
    category: 'credential',
    severity: 'high',
    confidence: 0.93,
    priority: 90,
    placeholderType: 'CREDENTIAL',
    hint: 'Authentication headers commonly leak bearer tokens and API keys.',
    maskKind: 'token',
    regex: regex(
      /\b((?:proxy-)?authorization|x-api-key|x-auth-token|api-key|x-access-token|x-session-token|x-secret-key|private-token|x-csrf-token|x-amz-security-token|ocp-apim-subscription-key)\s*:\s*([^\r\n]+)/.source,
      'gi',
    ),
    group: 2,
  },
]

const SENSITIVE_KEY_WORDS =
  /password|passwd|pwd|secret|token|api[_-]?key|apikey|authorization|auth|session|sid|cookie|jwt|private[_-]?key|credential|signature|sig|losenord|lösenord|card[_-]?number|credit[_-]?card|ssn|connection[_-]?string|access[_-]?key|account[_-]?key|sharedaccesskey|storage[_-]?key|subscription[_-]?key|client[_-]?key|encryption[_-]?key|signing[_-]?key|master[_-]?key|functions[_-]?key/i

const BENIGN_KEY_SUFFIX =
  /(?:_type|_count|_name|_url|_uri|_method|_header|_enabled|_expires(?:_in)?|_length|_limit|_ttl|_format|_policy|_pattern|_location)$/i

const PLACEHOLDER_RE = /\[(?:REDACTED|MASKED):[A-Z0-9_]+(?:_\d+)?\]/

export function isPlaceholder(value: string): boolean {
  return PLACEHOLDER_RE.test(value)
}

export function decodeBase64Text(input: string): string | null {
  const normalized = input.replace(/\s+/g, '').replace(/-/g, '+').replace(/_/g, '/')
  if (normalized.length < 4) return null
  const padded = normalized.length % 4 === 0 ? normalized : normalized.padEnd(normalized.length + (4 - (normalized.length % 4)), '=')
  try {
    const binary = atob(padded)
    const bytes = new Uint8Array(binary.length)
    for (let index = 0; index < binary.length; index += 1) bytes[index] = binary.charCodeAt(index)
    return new TextDecoder('utf-8', { fatal: false }).decode(bytes)
  } catch {
    return null
  }
}

export function maskValue(raw: string, kind: MaskKind): string {
  const value = raw.trim()
  if (!value) return '[empty]'
  if (kind === 'private-key') {
    const lines = value.split(/\r?\n/).length
    return `[private key, ${lines} line${lines === 1 ? '' : 's'}]`
  }
  if (kind === 'email') {
    const at = value.indexOf('@')
    if (at > 0) return `${value.slice(0, 1)}***@${value.slice(at + 1)}`
  }
  if (kind === 'card') return `**** **** **** ${value.replace(/\D/g, '').slice(-4)}`
  if (kind === 'ssn') return `***-**-${value.slice(-4)}`
  if (kind === 'jwt') return `${value.slice(0, 6)}…${value.slice(-4)}`
  if (kind === 'database') {
    try {
      const parsed = new URL(value)
      return `${parsed.protocol}//***@${parsed.hostname}`
    } catch {
      return `${value.slice(0, 10)}…`
    }
  }
  if (kind === 'base64') return `[base64, ${value.length} chars]`
  if (value.length <= 6) return '***'
  if (value.length <= 12) return `${value.slice(0, 2)}…${value.slice(-2)}`
  return `${value.slice(0, 3)}…${value.slice(-3)}`
}

interface ScanContext {
  findings: RawFinding[]
  policy: ScanPolicy
  seq: number
}

function pushFinding(
  ctx: ScanContext,
  data: Omit<RawFinding, 'seq'>,
): void {
  if (!data.rawValue || data.end <= data.start) return
  if (isPlaceholder(data.rawValue)) return
  ctx.findings.push({ ...data, seq: ctx.seq })
  ctx.seq += 1
}

function indicesFor(match: RegExpExecArray, group: number): [number, number] | null {
  const indices = match.indices
  if (!indices) return null
  const span = indices[group]
  if (!span) return null
  return [span[0], span[1]]
}

function scanTextPatterns(ctx: ScanContext, text: string): void {
  for (const pattern of TEXT_PATTERNS) {
    pattern.regex.lastIndex = 0
    let match: RegExpExecArray | null
    while ((match = pattern.regex.exec(text)) !== null) {
      if (match[0].length === 0) {
        pattern.regex.lastIndex += 1
        continue
      }
      const group = pattern.group ?? 0
      const span = indicesFor(match, group)
      if (!span) continue
      const start = span[0]
      let end = span[1]
      let value = text.slice(start, end)
      if (pattern.trimTrailingPunctuation) {
        const trimmed = value.replace(PUNCTUATION_TAIL, '')
        if (trimmed.length !== value.length) {
          value = trimmed
          end = start + trimmed.length
        }
      }
      if (pattern.validate && !pattern.validate(value, match)) continue
      pushFinding(ctx, {
        ruleId: pattern.ruleId,
        type: pattern.type,
        category: pattern.category,
        label: pattern.label,
        severity: pattern.severity,
        confidence: pattern.confidence,
        priority: pattern.priority,
        placeholderType: pattern.placeholderType,
        hint: pattern.hint,
        rawValue: value,
        start,
        end,
        maskKind: pattern.maskKind,
        source: 'builtin',
      })
    }
  }
}

export function sensitiveKeyKind(key: string): {
  placeholderType: string
  type: string
  label: string
  category: SecretCategory
  severity: Severity
  maskKind: MaskKind
} {
  const normalized = key.toLowerCase()
  if (/private[_-]?key/.test(normalized)) {
    return { placeholderType: 'PRIVATE_KEY', type: 'private-key-field', label: `Private key field "${key}"`, category: 'key', severity: 'critical', maskKind: 'generic' }
  }
  if (/ssn/.test(normalized)) {
    return { placeholderType: 'SSN', type: 'pii-ssn', label: `SSN field "${key}"`, category: 'pii', severity: 'critical', maskKind: 'ssn' }
  }
  if (/card|credit/.test(normalized)) {
    return { placeholderType: 'CARD', type: 'pii-card', label: `Payment card field "${key}"`, category: 'pii', severity: 'critical', maskKind: 'card' }
  }
  if (/cookie/.test(normalized)) {
    return { placeholderType: 'COOKIE', type: 'cookie-field', label: `Cookie field "${key}"`, category: 'cookie', severity: 'high', maskKind: 'cookie' }
  }
  if (/password|passwd|pwd|losenord|lösenord/.test(normalized)) {
    return { placeholderType: 'PASSWORD', type: 'password-field', label: `Password field "${key}"`, category: 'credential', severity: 'critical', maskKind: 'generic' }
  }
  if (/client[_-]?secret|secret/.test(normalized)) {
    return { placeholderType: 'SECRET', type: 'secret-field', label: `Secret field "${key}"`, category: 'credential', severity: 'high', maskKind: 'generic' }
  }
  if (/account[_-]?key|sharedaccesskey|storage[_-]?key|subscription[_-]?key|functions[_-]?key/.test(normalized)) {
    return { placeholderType: 'STORAGE_KEY', type: 'storage-key-field', label: `Storage/subscription key field "${key}"`, category: 'key', severity: 'high', maskKind: 'token' }
  }
  if (/api[_-]?key|apikey|access[_-]?key|client[_-]?key|encryption[_-]?key|signing[_-]?key|master[_-]?key/.test(normalized)) {
    return { placeholderType: 'API_KEY', type: 'api-key-field', label: `API key field "${key}"`, category: 'key', severity: 'high', maskKind: 'token' }
  }
  if (/session/.test(normalized) || /^sid$/.test(normalized)) {
    return { placeholderType: 'SESSION', type: 'session-field', label: `Session field "${key}"`, category: 'cookie', severity: 'high', maskKind: 'cookie' }
  }
  if (/token|jwt/.test(normalized)) {
    return { placeholderType: 'TOKEN', type: 'token-field', label: `Token field "${key}"`, category: 'token', severity: 'high', maskKind: 'token' }
  }
  if (/authorization|auth|credential/.test(normalized)) {
    return { placeholderType: 'CREDENTIAL', type: 'auth-field', label: `Auth field "${key}"`, category: 'credential', severity: 'high', maskKind: 'token' }
  }
  if (/signature|^sig$/.test(normalized)) {
    return { placeholderType: 'SIGNATURE', type: 'signature-field', label: `Signature field "${key}"`, category: 'credential', severity: 'high', maskKind: 'token' }
  }
  return { placeholderType: 'SECRET', type: 'sensitive-field', label: `Sensitive field "${key}"`, category: 'credential', severity: 'high', maskKind: 'generic' }
}

export function isSensitiveKeyName(key: string): boolean {
  if (!key || key.length > 100) return false
  const normalized = key.trim()
  if (BENIGN_KEY_SUFFIX.test(normalized)) return false
  if (/^(?:token_type|auth_type|auth_method|session_name|session_ttl|secret_name|api_key_name|password_policy)$/i.test(normalized)) return false
  return SENSITIVE_KEY_WORDS.test(normalized)
}

function shouldSkipAssignedValue(key: string, value: string, quotedValue = false): boolean {
  if (!value || value.length < 1) return true
  if (!quotedValue && /^(?:authorization|proxy-authorization|cookie|set-cookie)$/i.test(key)) return true
  if (/^\[(?:REDACTED|MASKED):/.test(value) || isPlaceholder(value)) return true
  if (/^(?:true|false|null|undefined|none|nil|redacted|hidden|\*+|•+)$/i.test(value)) return true
  if (/^(?:process\.env|import\.meta\.env|\$\{?[A-Z0-9_]+\}?|env:)/i.test(value)) return true
  if (/^\d{1,2}$/.test(value) && !/password|passwd|pwd|ssn|pin/i.test(key)) return true
  return false
}

function scanAssignments(ctx: ScanContext, text: string, depth: number): void {
  if (depth > 1) return
  const regex = /(?<![A-Za-z0-9_])(?:"([^"\r\n]{1,100})"|'([^'\r\n]{1,100})'|([A-Za-z_][A-Za-z0-9_.-]{0,100}))[ \t]*[:=][ \t]*(?:"([^"\r\n]{1,2000})"|'([^'\r\n]{1,2000})'|([^\s,;&"'<>}\]]{1,2000}))/gd
  let match: RegExpExecArray | null
  while ((match = regex.exec(text)) !== null) {
    if (match[0].length === 0) {
      regex.lastIndex += 1
      continue
    }
    const key = match[1] ?? match[2] ?? match[3] ?? ''
    let valueGroup = 4
    let value = match[4]
    if (value === undefined) {
      valueGroup = 5
      value = match[5]
    }
    if (value === undefined) {
      valueGroup = 6
      value = match[6]
    }
    if (!key || value === undefined) continue
    if (!isSensitiveKeyName(key)) continue
    const quotedValue = valueGroup === 4 || valueGroup === 5
    if (shouldSkipAssignedValue(key, value, quotedValue)) continue
    const span = indicesFor(match, valueGroup)
    if (!span) continue
    const kind = sensitiveKeyKind(key)
    pushFinding(ctx, {
      ruleId: `sensitive-field:${key.toLowerCase()}`,
      type: kind.type,
      category: kind.category,
      label: kind.label,
      severity: kind.severity,
      confidence: 0.88,
      priority: 80,
      placeholderType: kind.placeholderType,
      hint: 'Key/value pairs with sensitive names usually hold live credentials.',
      rawValue: value,
      start: span[0],
      end: span[1],
      maskKind: kind.maskKind,
      source: 'builtin',
    })
  }
}

const SENSITIVE_QUERY_NAMES = new Set([
  'access_token',
  'access-token',
  'accesstoken',
  'refresh_token',
  'refresh-token',
  'refreshtoken',
  'id_token',
  'id-token',
  'idtoken',
  'token',
  'api_key',
  'api-key',
  'apikey',
  'key',
  'sig',
  'signature',
  'password',
  'passwd',
  'pwd',
  'secret',
  'client_secret',
  'client-secret',
  'auth',
  'authorization',
  'session',
  'session_id',
  'sessionid',
  'sid',
  'jwt',
  'code',
  'awssaccesskeyid',
  'awsaccesskeyid',
  'x-goog-signature',
  'x-goog-credential',
  'x-amz-signature',
  'x-amz-credential',
  'x-amz-security-token',
])

const AZURE_SAS_NAMES = new Set(['sv', 'se', 'sp', 'sr', 'st', 'spr', 'ss', 'srt'])

export function queryNameKind(name: string): { placeholderType: string; type: string; category: SecretCategory } {
  const lower = name.toLowerCase()
  if (lower === 'sig' || lower === 'signature' || lower === 'x-amz-signature' || lower === 'x-goog-signature') {
    return { placeholderType: 'SIGNATURE', type: 'query-signature', category: 'credential' }
  }
  if (lower.includes('password') || lower === 'pwd') {
    return { placeholderType: 'PASSWORD', type: 'query-password', category: 'credential' }
  }
  if (lower.includes('key')) {
    return { placeholderType: 'API_KEY', type: 'query-api-key', category: 'key' }
  }
  if (lower.includes('token')) {
    return { placeholderType: 'TOKEN', type: 'query-token', category: 'token' }
  }
  if (lower.includes('session') || lower === 'sid') {
    return { placeholderType: 'SESSION', type: 'query-session', category: 'cookie' }
  }
  return { placeholderType: 'TOKEN', type: 'query-credential', category: 'token' }
}

export function isSensitiveQueryName(name: string, hasSasContext = false): boolean {
  const lower = name.toLowerCase()
  return (
    SENSITIVE_QUERY_NAMES.has(lower) ||
    lower.startsWith('x-amz-') ||
    lower.startsWith('x-goog-') ||
    (hasSasContext && AZURE_SAS_NAMES.has(lower))
  )
}

export function isSensitiveCookieName(name: string): boolean {
  return /session|sid|auth|token|jwt|csrf|xsrf|remember|secret|connect\.sid|phpsessid|jsessionid/i.test(name)
}

export function isSensitiveHeaderName(name: string): boolean {
  const lower = name.trim().toLowerCase()
  if (
    [
      'authorization',
      'proxy-authorization',
      'cookie',
      'set-cookie',
      'x-api-key',
      'x-auth-token',
      'api-key',
      'x-access-token',
      'x-session-token',
      'x-secret-key',
      'private-token',
      'x-csrf-token',
      'x-xsrf-token',
      'x-amz-security-token',
      'ocp-apim-subscription-key',
      'x-functions-key',
      'x-goog-api-key',
      'x-subscription-key',
      'x-api-token',
    ].includes(lower)
  ) {
    return true
  }
  return /(?:^|[-_])(?:auth|authorization|token|api[-_]?key|secret|session|cookie|credential|subscription[-_]?key|functions[-_]?key)(?:$|[-_])/i.test(lower)
}

function scanQueryParameters(ctx: ScanContext, text: string): void {
  const hasSas = /[?&](?:sig|sv|se)=/i.test(text)
  const regex = /([?&])([A-Za-z0-9_.-]+)=([^&#\s"'<>?]*)/gd
  let match: RegExpExecArray | null
  while ((match = regex.exec(text)) !== null) {
    const rawName = match[2] ?? ''
    const value = match[3] ?? ''
    if (!rawName || !value) continue
    let decodedName = rawName
    try {
      decodedName = decodeURIComponent(rawName)
    } catch {
      // keep raw name
    }
    const lower = decodedName.toLowerCase()
    const isSensitive =
      SENSITIVE_QUERY_NAMES.has(lower) ||
      lower.startsWith('x-amz-') ||
      lower.startsWith('x-goog-') ||
      (hasSas && AZURE_SAS_NAMES.has(lower))
    if (!isSensitive) continue
    if (isPlaceholder(value)) continue
    const span = indicesFor(match, 3)
    if (!span) continue
    const kind = queryNameKind(lower)
    pushFinding(ctx, {
      ruleId: `query:${lower}`,
      type: kind.type,
      category: kind.category,
      label: `Sensitive query parameter "${decodedName}"`,
      severity: 'high',
      confidence: 0.93,
      priority: 95,
      placeholderType: lower.startsWith('x-amz-') && lower.includes('token') ? 'SESSION' : kind.placeholderType,
      hint: 'Query parameters leak through logs, browser history and referrers.',
      rawValue: value,
      start: span[0],
      end: span[1],
      maskKind: 'token',
      source: 'builtin',
    })
  }
}

function scanHeaderValuePatterns(ctx: ScanContext, text: string): void {
  // Header lines are already handled by TEXT_PATTERNS for cookie and auth
  // headers. This helper exists for symmetry and future header rules.
  void ctx
  void text
}

function decodePercentWithMap(text: string): { decoded: string; starts: number[]; ends: number[] } {
  let decoded = ''
  const starts: number[] = []
  const ends: number[] = []
  for (let index = 0; index < text.length; index += 1) {
    const char = text[index]
    if (char === '%' && /^[0-9A-Fa-f]{2}$/.test(text.slice(index + 1, index + 3))) {
      const byte = Number.parseInt(text.slice(index + 1, index + 3), 16)
      // Only ASCII/UTF-8 single bytes; multi-byte sequences remain best-effort.
      const decodedChar = byte < 0x80 ? String.fromCharCode(byte) : `%${text.slice(index + 1, index + 3)}`
      for (const unit of decodedChar) {
        decoded += unit
        starts.push(index)
        ends.push(index + 3)
      }
      index += 2
      continue
    }
    decoded += char
    starts.push(index)
    ends.push(index + 1)
  }
  return { decoded, starts, ends }
}

function scanPercentEncoded(ctx: ScanContext, text: string, depth = 0): void {
  if (depth >= 2 || !/%[0-9A-Fa-f]{2}/.test(text)) return
  if (text.length > 2_000_000) return
  const { decoded, starts, ends } = decodePercentWithMap(text)
  if (decoded === text) return
  const nested: ScanContext = { findings: [], policy: ctx.policy, seq: 0 }
  scanBasePatterns(nested, decoded)
  scanPercentEncoded(nested, decoded, depth + 1)
  for (const inner of nested.findings) {
    if (inner.end > ends.length || inner.start >= starts.length) continue
    const rawStart = starts[inner.start]
    const rawEnd = ends[inner.end - 1]
    if (rawStart === undefined || rawEnd === undefined || rawEnd <= rawStart) continue
    const rawSlice = text.slice(rawStart, rawEnd)
    if (!rawSlice.includes('%')) continue
    if (rawSlice === inner.rawValue) continue
    pushFinding(ctx, {
      ...inner,
      type: inner.type,
      label: `${inner.label} (URL-encoded)`,
      confidence: Math.min(0.99, inner.confidence),
      priority: Math.max(10, inner.priority - 10),
      rawValue: rawSlice,
      start: rawStart,
      end: rawEnd,
      maskKind: inner.maskKind,
      hint: inner.hint,
      source: inner.source,
      ruleId: inner.ruleId,
      category: inner.category,
      severity: inner.severity,
      placeholderType: inner.placeholderType,
    })
  }
}

function isMostlyPrintable(value: string): boolean {
  if (value.length === 0) return false
  let printable = 0
  for (const char of value) {
    const code = char.codePointAt(0) ?? 0
    if (code === 9 || code === 10 || code === 13 || (code >= 0x20 && code <= 0x7e) || code > 0x9f) printable += 1
  }
  return printable / value.length >= 0.85
}

function scanBase64Blobs(ctx: ScanContext, text: string, depth: number): void {
  if (depth > 1) return
  const regex = /\b[A-Za-z0-9+/_-]{24,}={0,2}(?![A-Za-z0-9+/_=-])/gd
  let match: RegExpExecArray | null
  while ((match = regex.exec(text)) !== null) {
    const value = match[0]
    if (isPlaceholder(value)) continue
    // Avoid spending time on long ordinary words or pure identifiers.
    const decoded = decodeBase64Text(value)
    if (!decoded || decoded.length < 6 || !isMostlyPrintable(decoded)) continue
    const nested: ScanContext = { findings: [], policy: ctx.policy, seq: 0 }
    scanBasePatterns(nested, decoded)
    scanAssignments(nested, decoded, depth + 1)
    if (nested.findings.length === 0) continue
    nested.findings.sort((left, right) => right.priority - left.priority || right.confidence - left.confidence)
    const best = nested.findings[0]
    if (!best) continue
    const span = indicesFor(match, 0)
    if (!span) continue
    pushFinding(ctx, {
      ...best,
      ruleId: `base64:${best.ruleId}`,
      type: best.type,
      label: `${best.label} (base64-encoded)`,
      severity: best.severity,
      confidence: Math.min(0.99, best.confidence),
      priority: 85,
      placeholderType: best.placeholderType,
      hint: best.hint,
      rawValue: value,
      start: span[0],
      end: span[1],
      maskKind: 'base64',
      source: 'builtin',
    })
  }
}

function passesLuhn(candidate: string): boolean {
  const digits = candidate.replace(/\D/g, '')
  if (digits.length < 13 || digits.length > 19) return false
  let sum = 0
  let double = false
  for (let index = digits.length - 1; index >= 0; index -= 1) {
    let value = digits.charCodeAt(index) - 48
    if (double) {
      value *= 2
      if (value > 9) value -= 9
    }
    sum += value
    double = !double
  }
  return sum % 10 === 0
}

function scanPii(ctx: ScanContext, text: string): void {
  const pii = ctx.policy.pii
  const cardRegex = /\b\d(?:[ -]?\d){12,18}\b/gd
  let cardMatch: RegExpExecArray | null
  while ((cardMatch = cardRegex.exec(text)) !== null) {
    if (!passesLuhn(cardMatch[0])) continue
    const span = cardMatch.indices?.[0]
    if (!span) continue
    pushFinding(ctx, {
      ruleId: 'pii-card',
      type: 'pii-card',
      category: 'pii',
      label: 'Payment card number',
      severity: 'critical',
      confidence: 0.97,
      priority: 70,
      placeholderType: 'CARD',
      hint: 'A Luhn-valid card number was detected. Redact it before sharing.',
      rawValue: cardMatch[0],
      start: span[0],
      end: span[1],
      maskKind: 'card',
      source: 'builtin',
    })
  }
  const ssnRegex = /\b\d{3}-\d{2}-\d{4}\b/gd
  let ssnMatch: RegExpExecArray | null
  while ((ssnMatch = ssnRegex.exec(text)) !== null) {
    const span = ssnMatch.indices?.[0]
    if (!span) continue
    pushFinding(ctx, {
      ruleId: 'pii-ssn',
      type: 'pii-ssn',
      category: 'pii',
      label: 'US Social Security number pattern',
      severity: 'critical',
      confidence: 0.9,
      priority: 70,
      placeholderType: 'SSN',
      hint: 'Treat content containing this pattern as regulated personal data.',
      rawValue: ssnMatch[0],
      start: span[0],
      end: span[1],
      maskKind: 'ssn',
      source: 'builtin',
    })
  }
  if (pii.emails) {
    const regex = /\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,24}\b/gid
    let match: RegExpExecArray | null
    while ((match = regex.exec(text)) !== null) {
      const span = indicesFor(match, 0)
      if (!span) continue
      pushFinding(ctx, {
        ruleId: 'pii-email',
        type: 'pii-email',
        category: 'pii',
        label: 'Email address',
        severity: 'medium',
        confidence: 0.88,
        priority: 60,
        placeholderType: 'EMAIL',
        hint: 'Email addresses are personal data and may be covered by policy.',
        rawValue: match[0],
        start: span[0],
        end: span[1],
        maskKind: 'email',
        source: 'builtin',
      })
    }
  }
  if (pii.usernames) {
    const regex = /\b(?:user(?:name)?|login|userid|user_id)\s*[:=]\s*["']?([A-Za-z0-9._@-]{2,64})["']?/gid
    let match: RegExpExecArray | null
    while ((match = regex.exec(text)) !== null) {
      const span = indicesFor(match, 1)
      if (!span) continue
      const value = match[1] ?? ''
      if (isPlaceholder(value)) continue
      pushFinding(ctx, {
        ruleId: 'pii-username',
        type: 'pii-username',
        category: 'pii',
        label: 'Username',
        severity: 'medium',
        confidence: 0.68,
        priority: 50,
        placeholderType: 'USERNAME',
        hint: 'Usernames can identify a person or account.',
        rawValue: value,
        start: span[0],
        end: span[1],
        maskKind: 'username',
        source: 'builtin',
      })
    }
  }
  if (pii.ips) {
    const ipv4 = /\b(?:(?:25[0-5]|2[0-4]\d|1\d{2}|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d{2}|[1-9]?\d)\b/gd
    let match: RegExpExecArray | null
    while ((match = ipv4.exec(text)) !== null) {
      if (match[0] === '0.0.0.0') continue
      const span = indicesFor(match, 0)
      if (!span) continue
      pushFinding(ctx, {
        ruleId: 'pii-ip',
        type: 'pii-ip',
        category: 'pii',
        label: 'IP address',
        severity: 'low',
        confidence: 0.78,
        priority: 45,
        placeholderType: 'IP',
        hint: 'IP addresses can identify users or internal infrastructure.',
        rawValue: match[0],
        start: span[0],
        end: span[1],
        maskKind: 'ip',
        source: 'builtin',
      })
    }
  }
  if (pii.hostnames) {
    const regex =
      /\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:internal|local|corp|lan|home|example|test|invalid|com|net|org|io|dev|cloud|app|ai)\b/gid
    let match: RegExpExecArray | null
    while ((match = regex.exec(text)) !== null) {
      const before = text[match.index - 1]
      const after = text[match.index + match[0].length]
      if (before === '@' || after === '@') continue
      if (/^[a-z0-9-]+$/i.test(match[0])) continue
      const span = indicesFor(match, 0)
      if (!span) continue
      pushFinding(ctx, {
        ruleId: 'pii-hostname',
        type: 'pii-hostname',
        category: 'pii',
        label: 'Hostname',
        severity: 'low',
        confidence: 0.65,
        priority: 40,
        placeholderType: 'HOSTNAME',
        hint: 'Internal hostnames reveal infrastructure details.',
        rawValue: match[0],
        start: span[0],
        end: span[1],
        maskKind: 'hostname',
        source: 'builtin',
      })
    }
  }
}

function shannonEntropy(value: string): number {
  if (!value) return 0
  const counts = new Map<string, number>()
  for (const char of value) counts.set(char, (counts.get(char) ?? 0) + 1)
  let entropy = 0
  for (const count of counts.values()) {
    const probability = count / value.length
    entropy -= probability * Math.log2(probability)
  }
  return entropy
}

function scanEntropy(ctx: ScanContext, text: string): void {
  const entropy = ctx.policy.entropy
  if (!entropy.enabled) return
  const minLength = Math.max(16, Math.min(256, Math.round(entropy.minLength)))
  const threshold = Math.max(2.5, Math.min(6, entropy.threshold))
  const regex = new RegExp(`[A-Za-z0-9+/=_-]{${minLength},}`, 'gd')
  let match: RegExpExecArray | null
  while ((match = regex.exec(text)) !== null) {
    const value = match[0]
    if (isPlaceholder(value)) continue
    if (!/[0-9]/.test(value) || !/[A-Za-z]/.test(value)) continue
    if (/^(?:[a-f0-9]+|[A-F0-9]+)$/.test(value) && value.length <= 64) continue
    if (/^(?:[A-Za-z]+)$/.test(value)) continue
    const score = shannonEntropy(value)
    if (score < threshold) continue
    const span = indicesFor(match, 0)
    if (!span) continue
    const confidence = Math.max(0.5, Math.min(0.78, 0.45 + (score - threshold) * 0.3))
    pushFinding(ctx, {
      ruleId: 'entropy',
      type: 'high-entropy-secret',
      label: 'High-entropy token',
      category: 'entropy',
      severity: 'medium',
      confidence: Number(confidence.toFixed(2)),
      priority: 20,
      placeholderType: 'SECRET',
      hint: `Unknown high-entropy value (${score.toFixed(2)} bits/char, threshold ${threshold.toFixed(1)}). Review whether it is a credential.`,
      rawValue: value,
      start: span[0],
      end: span[1],
      maskKind: 'token',
      source: 'entropy',
    })
  }
}

function scanCustomRules(ctx: ScanContext, text: string, depth: number): string[] {
  const warnings: string[] = []
  if (depth > 0) return warnings
  for (const rule of ctx.policy.customRules) {
    const { regex, error } = compileCustomRule(rule)
    if (error) {
      warnings.push(error)
      continue
    }
    if (!regex) continue
    let match: RegExpExecArray | null
    let iterations = 0
    while ((match = regex.exec(text)) !== null) {
      iterations += 1
      if (iterations > 5000) break
      const value = match[0]
      if (!value) {
        regex.lastIndex += 1
        continue
      }
      if (isPlaceholder(value)) continue
      const span = indicesFor(match, 0)
      if (!span) continue
      const placeholderType = sanitizePlaceholderType(rule.placeholderType, 'CUSTOM_SECRET')
      pushFinding(ctx, {
        ruleId: `custom:${rule.id}`,
        type: `custom-${rule.name.toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-+|-+$/g, '').slice(0, 40) || 'rule'}`,
        category: 'custom',
        label: rule.name || 'Custom rule match',
        severity: rule.severity,
        confidence: Math.max(0.5, Math.min(1, rule.confidence)),
        priority: 86,
        placeholderType,
        hint: 'Matched a user-defined custom redaction rule.',
        rawValue: value,
        start: span[0],
        end: span[1],
        maskKind: 'generic',
        source: 'custom',
      })
    }
  }
  return warnings
}

function scanEscapedAssignments(ctx: ScanContext, text: string): void {
  if (!text.includes('\\"')) return
  const regex = /\\"([^"\\\r\n]{1,100})\\"[ \t]*:[ \t]*\\"((?:[^"\\\r\n]|\\.){1,1000}?)\\"/gd
  let match: RegExpExecArray | null
  while ((match = regex.exec(text)) !== null) {
    const key = match[1] ?? ''
    const value = match[2] ?? ''
    if (!isSensitiveKeyName(key)) continue
    if (!value || /^\[(?:REDACTED|MASKED):/.test(value) || isPlaceholder(value)) continue
    if (/^(?:true|false|null|undefined|none|nil|redacted|hidden)$/i.test(value)) continue
    if (/^(?:process\.env|import\.meta\.env|\$\{?[A-Z0-9_]+\}?|env:)/i.test(value)) continue
    const span = indicesFor(match, 2)
    if (!span) continue
    const kind = sensitiveKeyKind(key)
    pushFinding(ctx, {
      ruleId: `escaped-field:${key.toLowerCase()}`,
      type: kind.type,
      category: kind.category,
      label: `${kind.label} (escaped JSON)`,
      severity: kind.severity,
      confidence: 0.88,
      priority: 80,
      placeholderType: kind.placeholderType,
      hint: 'Escaped JSON log fields with sensitive names usually hold credentials.',
      rawValue: value,
      start: span[0],
      end: span[1],
      maskKind: kind.maskKind,
      source: 'builtin',
    })
  }
}

function scanYamlBlockScalars(ctx: ScanContext, text: string): void {
  if (!/[|>]/.test(text)) return
  const header = /(^|\n)([ \t]*)([A-Za-z_][A-Za-z0-9_.-]{0,100})[ \t]*:[ \t]*[|>][+-]?[ \t]*(?=\r?\n)/gd
  let match: RegExpExecArray | null
  while ((match = header.exec(text)) !== null) {
    const key = match[3] ?? ''
    if (!isSensitiveKeyName(key)) continue
    let pos = match.index + match[0].length
    if (text[pos] === '\r') pos += 1
    if (text[pos] === '\n') pos += 1
    let cursor = pos
    let firstContentStart: number | null = null
    let lastContentEnd = pos
    let lastLineEnd = pos
    while (cursor < text.length) {
      let lineEnd = text.indexOf('\n', cursor)
      const hasNewline = lineEnd !== -1
      if (!hasNewline) lineEnd = text.length
      let contentEnd = lineEnd
      if (contentEnd > cursor && text[contentEnd - 1] === '\r') contentEnd -= 1
      const line = text.slice(cursor, contentEnd)
      if (line.trim() === '') {
        cursor = hasNewline ? lineEnd + 1 : text.length
        lastLineEnd = cursor
        continue
      }
      if (!/^[ \t]/.test(line)) break
      if (firstContentStart === null) {
        let leading = 0
        while (leading < line.length && (line[leading] === ' ' || line[leading] === '\t')) leading += 1
        firstContentStart = cursor + leading
      }
      lastContentEnd = contentEnd
      lastLineEnd = hasNewline ? lineEnd + 1 : lineEnd
      cursor = hasNewline ? lineEnd + 1 : text.length
    }
    header.lastIndex = Math.max(header.lastIndex, lastLineEnd)
    if (firstContentStart === null || lastContentEnd <= firstContentStart) continue
    const rawValue = text.slice(firstContentStart, lastContentEnd)
    if (!rawValue.trim() || isPlaceholder(rawValue)) continue
    const kind = sensitiveKeyKind(key)
    pushFinding(ctx, {
      ruleId: `yaml-block:${key.toLowerCase()}`,
      type: kind.type,
      category: kind.category,
      label: `${kind.label} (block scalar)`,
      severity: kind.severity,
      confidence: 0.88,
      priority: 80,
      placeholderType: kind.placeholderType,
      hint: 'Multiline YAML block scalars with sensitive names can contain secrets across lines.',
      rawValue,
      start: firstContentStart,
      end: lastContentEnd,
      maskKind: 'generic',
      source: 'builtin',
    })
  }
}

function scanBasePatterns(ctx: ScanContext, text: string): void {
  scanTextPatterns(ctx, text)
  scanAssignments(ctx, text, 0)
  scanEscapedAssignments(ctx, text)
  scanYamlBlockScalars(ctx, text)
  scanQueryParameters(ctx, text)
  scanHeaderValuePatterns(ctx, text)
}

export interface StringScanOptions {
  policy: ScanPolicy
  /** Skip entropy for nested decoded containers to avoid duplicate noise. */
  includeEntropy?: boolean
  includePii?: boolean
  includeCustom?: boolean
}

export function scanStringContent(text: string, options: StringScanOptions): {
  findings: RawFinding[]
  warnings: string[]
} {
  const ctx: ScanContext = { findings: [], policy: options.policy, seq: 0 }
  const warnings: string[] = []
  scanBasePatterns(ctx, text)
  scanPercentEncoded(ctx, text)
  scanBase64Blobs(ctx, text, 0)
  if (options.includePii !== false) scanPii(ctx, text)
  if (options.includeEntropy !== false) scanEntropy(ctx, text)
  if (options.includeCustom !== false) warnings.push(...scanCustomRules(ctx, text, 0))
  return { findings: ctx.findings, warnings }
}

export function scanDecodedContent(text: string, policy: ScanPolicy): {
  findings: RawFinding[]
  warnings: string[]
} {
  const ctx: ScanContext = { findings: [], policy, seq: 0 }
  scanBasePatterns(ctx, text)
  scanPercentEncoded(ctx, text)
  scanBase64Blobs(ctx, text, 0)
  scanPii(ctx, text)
  scanEntropy(ctx, text)
  const warnings = scanCustomRules(ctx, text, 0)
  return { findings: ctx.findings, warnings }
}

export function parseCustomRules(raw: unknown): CustomRule[] {
  if (!Array.isArray(raw)) return []
  const rules: CustomRule[] = []
  for (const item of raw.slice(0, 20)) {
    if (!item || typeof item !== 'object') continue
    const record = item as Record<string, unknown>
    if (typeof record.pattern !== 'string') continue
    rules.push({
      id: typeof record.id === 'string' ? record.id.slice(0, 80) : `custom-${rules.length}`,
      name: typeof record.name === 'string' ? record.name.slice(0, 80) : 'Custom rule',
      pattern: record.pattern,
      flags: typeof record.flags === 'string' ? record.flags.slice(0, 12) : 'i',
      severity:
        record.severity === 'critical' ||
        record.severity === 'high' ||
        record.severity === 'medium' ||
        record.severity === 'low'
          ? record.severity
          : 'high',
      placeholderType: sanitizePlaceholderType(
        typeof record.placeholderType === 'string' ? record.placeholderType : 'CUSTOM_SECRET',
      ),
      confidence: typeof record.confidence === 'number' && Number.isFinite(record.confidence)
        ? Math.max(0.5, Math.min(1, record.confidence))
        : 0.9,
      enabled: record.enabled !== false,
    })
  }
  return rules
}

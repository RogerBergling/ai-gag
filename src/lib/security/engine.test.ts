import { describe, expect, it } from 'vitest'
import {
  DEMO_API_KEY_QUERY,
  DEMO_AWS_KEY,
  DEMO_BASE64_PASSWORD,
  DEMO_BASIC_PASSWORD,
  DEMO_DB_URL,
  DEMO_EMAIL,
  DEMO_GITHUB_TOKEN,
  DEMO_JWT,
  DEMO_PASSWORD,
  DEMO_QUERY_TOKEN,
  DEMO_SAS_SIGNATURE,
  DEMO_SESSION_COOKIE,
  DEMO_SK_KEY,
  DEMO_STRIPE_KEY,
  buildDemoHar,
  buildDemoLog,
} from '../demo/demoData.ts'
import { analyzeDocument, redactDocument } from './engine.ts'
import { defaultPolicy, isAllowlistableFinding, isBlockingFinding, validateCustomPattern } from './policy.ts'
import type { FindingDecision, ScanPolicy } from './types.ts'

async function scan(text: string, fileName: string, policy: ScanPolicy = defaultPolicy()) {
  return analyzeDocument(text, { fileName, policy })
}

function allDecisions(
  findings: Array<{ id: string; confidence: number }>,
  highDecision: FindingDecision = 'redact',
  lowDecision: FindingDecision = 'redact',
): Record<string, FindingDecision> {
  const decisions: Record<string, FindingDecision> = {}
  for (const finding of findings) {
    decisions[finding.id] = finding.confidence >= 0.85 ? highDecision : lowDecision
  }
  return decisions
}

describe('HAR structured detection and redaction', () => {
  it('finds structured secrets in headers, cookies, query strings, URLs and bodies', async () => {
    const analysis = await scan(buildDemoHar(), 'checkout.demo.har')
    const types = new Set(analysis.result.findings.map((finding) => finding.type))
    expect(analysis.format).toBe('har')
    expect(types.has('jwt')).toBe(true)
    expect(types.has('api-key')).toBe(true)
    expect(types.has('cookie-header')).toBe(true)
    expect(types.has('cookie')).toBe(true)
    expect(analysis.result.findings.some((finding) => finding.field === 'Authorization')).toBe(true)
    expect(types.has('url-credentials')).toBe(true)
    expect(types.has('query-token')).toBe(true)
    expect(types.has('query-signature')).toBe(true)
    expect(types.has('query-api-key')).toBe(true)
    expect(types.has('password-field')).toBe(true)
    expect(analysis.result.findings.some((finding) => finding.path.includes('api_key'))).toBe(true)
    expect(types.has('pii-card')).toBe(true)
    expect(types.has('pii-email')).toBe(true)
    expect(types.has('private-key')).toBe(true)
    expect(types.has('aws-access-key')).toBe(true)
    expect(types.has('github-token')).toBe(true)
    expect(types.has('db-connection-string')).toBe(true)
    expect(types.has('basic-auth')).toBe(true)
    // Base64-encoded JSON body is decoded and inspected.
    expect(analysis.result.findings.some((finding) => finding.path.includes('→base64'))).toBe(true)
    // Findings carry exact JSON-path locations and masked previews, never raw secrets.
    const passwordFinding = analysis.result.findings.find((finding) => finding.type === 'password-field')
    expect(passwordFinding?.location).toContain('postData.text')
    expect(passwordFinding?.maskedPreview).not.toContain(DEMO_PASSWORD)
    expect(JSON.stringify(analysis.result.findings)).not.toContain(DEMO_JWT)
    expect(JSON.stringify(analysis.result.findings)).not.toContain(DEMO_PASSWORD)
    expect(JSON.stringify(analysis.result.findings)).not.toContain(DEMO_SK_KEY)
  })

  it('keeps sanitized HAR valid JSON and free of every seeded secret', async () => {
    const analysis = await scan(buildDemoHar(), 'checkout.demo.har')
    const decisions = allDecisions(analysis.result.findings)
    const result = await redactDocument(analysis, decisions)
    expect(result.changed).toBe(true)
    expect(result.remainingHighConfidence).toBe(0)

    const parsed = JSON.parse(result.sanitized) as { log: { entries: unknown[] } }
    expect(Array.isArray(parsed.log.entries)).toBe(true)
    expect(parsed.log.entries).toHaveLength(3)

    const seeded = [
      DEMO_JWT,
      DEMO_SK_KEY,
      DEMO_SESSION_COOKIE,
      DEMO_QUERY_TOKEN,
      DEMO_SAS_SIGNATURE,
      DEMO_API_KEY_QUERY,
      DEMO_PASSWORD,
      DEMO_EMAIL,
      DEMO_DB_URL,
      DEMO_GITHUB_TOKEN,
      DEMO_AWS_KEY,
      DEMO_BASIC_PASSWORD,
      DEMO_BASE64_PASSWORD,
      'demo-pass@',
      'demo_db_pass_42',
      '4111 1111 1111 1111',
      'BEGIN PRIVATE KEY',
      'MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQDEMOFAKEPRIVATEKEY',
    ]
    for (const secret of seeded) {
      expect(result.sanitized).not.toContain(secret)
    }
    expect(result.sanitized).toContain('[REDACTED:')
    expect(result.sanitized).toContain('[REDACTED:JWT_1]')

    // The base64-encoded response body is re-encoded and remains valid JSON.
    const encoded = (parsed.log.entries[2] as any).response.content.text as string
    const decoded = JSON.parse(Buffer.from(encoded, 'base64').toString('utf8')) as Record<string, string>
    expect(decoded.password).toMatch(/^\[REDACTED:PASSWORD_\d+\]$/)
    expect(decoded.token).toMatch(/^\[REDACTED:GITHUB_TOKEN_\d+\]$/)
    expect(decoded.email).toMatch(/^\[REDACTED:EMAIL_\d+\]$/)

    // Duplicate raw values reuse one placeholder (the same sk- demo key appears
    // in the request header, JSON body and response body).
    const skPlaceholders = analysis.result.findings
      .filter((finding) => finding.maskedPreview === 'sk-…nop')
      .map((finding) => finding.placeholder)
    expect(skPlaceholders.length).toBeGreaterThanOrEqual(3)
    expect(new Set(skPlaceholders).size).toBe(1)
    expect(result.sanitized).toContain(skPlaceholders[0])
    expect(result.audit.placeholders).toBeGreaterThan(5)
    expect(result.audit.duplicateValues).toBeGreaterThan(0)
  })

  it('records audit metadata without any raw secret and produces a deterministic hash', async () => {
    const analysis = await scan(buildDemoHar(), 'checkout.demo.har')
    const result = await redactDocument(analysis, allDecisions(analysis.result.findings))
    const auditJson = JSON.stringify(result.audit)
    for (const secret of [DEMO_JWT, DEMO_SK_KEY, DEMO_PASSWORD, DEMO_EMAIL, DEMO_SESSION_COOKIE, DEMO_DB_URL]) {
      expect(auditJson).not.toContain(secret)
    }
    expect(result.audit.sanitizedSha256).toMatch(/^[a-f0-9]{64}$/)
    expect(result.audit.originalSha256).toMatch(/^[a-f0-9]{64}$/)
    expect(result.audit.generatedAt).toMatch(/^\d{4}-\d{2}-\d{2}T/)
    expect(result.audit.counts.total).toBe(analysis.result.findings.length)
    expect(result.audit.counts.redacted).toBe(analysis.result.findings.length)
    expect(result.sanitizedSha256).toBe(result.audit.sanitizedSha256)
    expect(result.preview.originalMasked).not.toContain(DEMO_JWT)
    expect(result.preview.sanitized).not.toContain(DEMO_JWT)
  })

  it('assigns stable IDs and reused typed placeholders for repeated values', async () => {
    const first = await scan(buildDemoHar(), 'checkout.demo.har')
    const second = await scan(buildDemoHar(), 'checkout.demo.har')
    expect(first.result.findings.map((finding) => finding.id)).toEqual(
      second.result.findings.map((finding) => finding.id),
    )
    const keyFindings = first.result.findings.filter((finding) => finding.maskedPreview === 'sk-…nop')
    expect(keyFindings.length).toBeGreaterThan(1)
    const placeholders = new Set(keyFindings.map((finding) => finding.placeholder))
    expect(placeholders.size).toBe(1)
  })
})

describe('log detection and redaction', () => {
  it('finds bearer/basic, JWT, cloud keys, PEM, DB URL, query tokens, encoded values and PII', async () => {
    const analysis = await scan(buildDemoLog(), 'gateway.demo.log')
    expect(analysis.format).toBe('text')
    const types = new Set(analysis.result.findings.map((finding) => finding.type))
    expect(types.has('jwt')).toBe(true)
    expect(types.has('basic-auth')).toBe(true)
    expect(types.has('aws-access-key')).toBe(true)
    expect(types.has('github-token')).toBe(true)
    expect(types.has('stripe-key')).toBe(true)
    expect(types.has('private-key')).toBe(true)
    expect(types.has('db-connection-string')).toBe(true)
    expect(types.has('url-credentials')).toBe(true)
    expect(types.has('query-token')).toBe(true)
    expect(types.has('cookie-header')).toBe(true)
    expect(types.has('password-field')).toBe(true)
    expect(types.has('pii-email')).toBe(true)
    expect(types.has('pii-card')).toBe(true)
    const pem = analysis.result.findings.find((finding) => finding.type === 'private-key')
    expect(pem?.line).toBeGreaterThan(0)
    expect(pem?.maskedPreview).toContain('private key')
    expect(pem?.maskedPreview).not.toContain('MIIEow')
  })

  it('preserves line structure and removes all seeded secrets from the sanitized log', async () => {
    const raw = buildDemoLog()
    const analysis = await scan(raw, 'gateway.demo.log')
    const result = await redactDocument(analysis, allDecisions(analysis.result.findings))
    expect(result.remainingHighConfidence).toBe(0)
    expect(result.sanitized.split(/\r?\n/).length).toBe(raw.split(/\r?\n/).length)
    const lines = result.sanitized.split('\n')
    expect(lines.length).toBe(raw.split('\n').length)
    // The multiline PEM block keeps the same number of lines.
    const pemStart = raw.split('\n').findIndex((line) => line.includes('BEGIN RSA PRIVATE KEY'))
    expect(lines[pemStart]).toContain('[REDACTED:PRIVATE_KEY_1]')
    expect(lines.slice(pemStart, pemStart + 3).join('\n')).not.toContain('MIIEow')
    expect(lines.length).toBe(raw.split('\n').length)

    for (const secret of [
      DEMO_JWT,
      DEMO_AWS_KEY,
      DEMO_GITHUB_TOKEN,
      DEMO_STRIPE_KEY,
      'MIIEowIBAAKCAQEA7DEMO7PRIVATE7KEY7MATERIAL7NOT7REAL7AT7ALL7DEMO7ONLY',
      'demo_db_pass_42',
      DEMO_PASSWORD,
      DEMO_EMAIL,
      '4111 1111 1111 1111',
      DEMO_BASIC_PASSWORD,
      'c2stZGVtby0wMTIzNDU2Nzg5YWJjZGVmZ2hpamtsbW5vcA==',
      'DEMO%255FURLENCODED',
      'DEMO%5FURLENCODED',
      'DEMO_URLENCODED_SECRET_12345',
    ]) {
      expect(result.sanitized).not.toContain(secret)
    }
    expect(result.sanitized).toContain('Authorization: Bearer [REDACTED:JWT_1]')
    expect(result.sanitized).toContain('[REDACTED:PASSWORD_')
    expect(result.sanitized).toContain('[REDACTED:EMAIL_')
  })
})

describe('custom rules, false positives, allowlist and policy', () => {
  it('supports custom regex rules and validates unsafe patterns', async () => {
    const policy = defaultPolicy()
    policy.customRules = [
      {
        id: 'tenant-rule',
        name: 'Tenant identifier',
        pattern: 'TENANT-[A-Z0-9]{8}',
        flags: 'i',
        severity: 'high',
        placeholderType: 'TENANT_ID',
        confidence: 0.95,
        enabled: true,
      },
    ]
    const analysis = await scan('hello TENANT-AB12CD34 world', 'custom.log', policy)
    const custom = analysis.result.findings.find((finding) => finding.ruleId === 'custom:tenant-rule')
    expect(custom).toBeDefined()
    expect(custom?.placeholder).toBe('[REDACTED:TENANT_ID_1]')
    const result = await redactDocument(analysis, { [custom!.id]: 'redact' })
    expect(result.sanitized).toBe('hello [REDACTED:TENANT_ID_1] world')
    expect(validateCustomPattern('(a+)+')).not.toBeNull()
    expect(validateCustomPattern('([a-z]+)*')).not.toBeNull()
    expect(validateCustomPattern('foo(bar')).not.toBeNull()
    expect(validateCustomPattern('TENANT-[A-Z0-9]{8}')).toBeNull()
  })

  it('keeps false positives, emits allowlist hashes and skips them on re-scan', async () => {
    const policy = defaultPolicy()
    const analysis = await scan(buildDemoLog(), 'gateway.demo.log', policy)
    const email = analysis.result.findings.find((finding) => finding.type === 'pii-email')
    expect(email).toBeDefined()
    const decisions = { [email!.id]: 'false-positive' as const }
    const result = await redactDocument(analysis, decisions)
    expect(result.sanitized).toContain(DEMO_EMAIL)
    expect(result.allowlistHashes).toContain(email!.valueHash)
    expect(result.remainingHighConfidence).toBeGreaterThanOrEqual(0)

    const allowlistedPolicy: ScanPolicy = {
      ...policy,
      pii: { ...policy.pii, emails: true },
      allowlist: [
        {
          ruleId: email!.ruleId,
          valueHash: email!.valueHash,
          label: 'Known documentation address',
          createdAt: new Date().toISOString(),
        },
      ],
    }
    const rescanned = await scan(buildDemoLog(), 'gateway.demo.log', allowlistedPolicy)
    expect(rescanned.result.findings.some((finding) => finding.id === email!.id)).toBe(false)
    expect(rescanned.result.findings.some((finding) => finding.type === 'pii-email')).toBe(false)
  })

  it('honours PII policy toggles and entropy thresholds', async () => {
    const text = 'Contact Jane at jane@example.com from 10.2.3.4 on app.internal user=jsmith with value abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOP012345'
    const balanced = await scan(text, 'sample.log', defaultPolicy('balanced'))
    const balancedTypes = new Set(balanced.result.findings.map((finding) => finding.type))
    expect(balancedTypes.has('pii-email')).toBe(true)
    expect(balancedTypes.has('pii-username')).toBe(false)
    expect(balancedTypes.has('pii-ip')).toBe(false)
    expect(balancedTypes.has('pii-hostname')).toBe(false)
    expect(balancedTypes.has('high-entropy-secret')).toBe(true)

    const strict = await scan(text, 'sample.log', defaultPolicy('strict'))
    const strictTypes = new Set(strict.result.findings.map((finding) => finding.type))
    expect(strictTypes.has('pii-email')).toBe(true)
    expect(strictTypes.has('pii-username')).toBe(true)
    expect(strictTypes.has('pii-ip')).toBe(true)
    expect(strictTypes.has('pii-hostname')).toBe(true)

    const internal = await scan(text, 'sample.log', defaultPolicy('internal'))
    expect(internal.result.findings.some((finding) => finding.category === 'pii')).toBe(false)

    const highThreshold = defaultPolicy('balanced')
    highThreshold.entropy.threshold = 5.9
    const noEntropy = await scan(text, 'sample.log', highThreshold)
    expect(noEntropy.result.findings.some((finding) => finding.source === 'entropy')).toBe(false)

    const disabledEntropy = defaultPolicy('balanced')
    disabledEntropy.entropy.enabled = false
    const disabled = await scan(text, 'sample.log', disabledEntropy)
    expect(disabled.result.findings.some((finding) => finding.source === 'entropy')).toBe(false)
  })
})

describe('edge cases', () => {
  it('handles JSON bodies, escaped PEM, URL-encoded and base64 values without breaking validity', async () => {
    const text = JSON.stringify({
      password: 'super-secret-pw',
      note: 'token=DEMO%5FURLENCODED%5FSECRET%5F12345',
      blob: "-----BEGIN PRIVATE KEY-----\\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQDEMO\\n-----END PRIVATE KEY-----",
      encoded: Buffer.from('password=base64password123').toString('base64'),
    })
    const analysis = await scan(text, 'sample.json')
    expect(analysis.format).toBe('json')
    const result = await redactDocument(analysis, allDecisions(analysis.result.findings))
    const parsed = JSON.parse(result.sanitized) as Record<string, string>
    expect(parsed.password).toMatch(/^\[REDACTED:PASSWORD_\d+\]$/)
    expect(parsed.note).not.toContain('DEMO%5FURLENCODED')
    expect(parsed.blob).toContain('[REDACTED:')
    expect(parsed.encoded).toContain('[REDACTED:')
  })

  it('handles large logs and caps expensive scans while remaining deterministic', async () => {
    const lines: string[] = []
    for (let index = 0; index < 2500; index += 1) {
      lines.push(`2026-12-30T10:00:00Z INFO line ${index} Authorization: Bearer token_${index}_abcdefghijklmnopqrstuvwxyz`)
    }
    const raw = lines.join('\n')
    const started = Date.now()
    const analysis = await scan(raw, 'large.log')
    expect(analysis.result.findings.length).toBeGreaterThan(2000)
    const result = await redactDocument(analysis, allDecisions(analysis.result.findings))
    expect(Date.now() - started).toBeLessThan(20_000)
    expect(result.sanitized.split('\n').length).toBe(lines.length)
    expect(result.sanitized).not.toContain('token_0_abcdefghijklmnopqrstuvwxyz')
    // A second scan of the sanitized log finds no remaining high-confidence findings.
    const rescan = await scan(result.sanitized, 'large.redacted.log')
    expect(rescan.result.findings.filter((finding) => finding.confidence >= 0.85 && !finding.placeholder)).toHaveLength(0)
  })
})

describe('support-log hardening regressions', () => {
  it('detects escaped Docker JSONL, YAML block scalars, Azure account keys, single-char passwords and double encoding', async () => {
    const dockerJsonl = [
      JSON.stringify({ log: '{"password":"docker-secret-123","msg":"login failed"}\n', stream: 'stdout' }),
      JSON.stringify({ log: 'GET /health 200\n', stream: 'stdout' }),
    ].join('\n')
    const dockerFinding = (await scan(dockerJsonl, 'docker.log')).result.findings.find(
      (finding) => finding.type === 'password-field',
    )
    expect(dockerFinding).toBeDefined()
    expect(dockerFinding?.maskedPreview).not.toContain('docker-secret-123')

    const yaml = 'password: |\n  yaml-secret-line-1\n  yaml-secret-line-2\nnext: ok\n'
    const yamlAnalysis = await scan(yaml, 'config.yaml')
    const yamlFinding = yamlAnalysis.result.findings.find((finding) => finding.type === 'password-field')
    expect(yamlFinding).toBeDefined()
    const yamlRedacted = await redactDocument(yamlAnalysis, allDecisions(yamlAnalysis.result.findings))
    expect(yamlRedacted.sanitized).not.toContain('yaml-secret-line-1')
    expect(yamlRedacted.sanitized.split('\n').length).toBe(yaml.split('\n').length)

    const azure =
      'DefaultEndpointsProtocol=https;AccountName=demo;AccountKey=abcdefghijklmnopqrstuvwxyz0123456789ABCDEFGH==;EndpointSuffix=core.windows.net'
    const azureFinding = (await scan(azure, 'azure.log')).result.findings.find(
      (finding) => finding.type === 'storage-key-field',
    )
    expect(azureFinding).toBeDefined()
    expect(azureFinding && isBlockingFinding(azureFinding)).toBe(true)

    const singleChar = await scan('password=x', 'single.log')
    expect(singleChar.result.findings.some((finding) => finding.type === 'password-field')).toBe(true)

    const doubleEncoded = 'https://x.example/cb?next=https%253A%252F%252Fapp.example%252F%253Ftoken%253DDEMO_SECRET_123456'
    const encodedAnalysis = await scan(doubleEncoded, 'encoded.log')
    const encodedRedacted = await redactDocument(encodedAnalysis, allDecisions(encodedAnalysis.result.findings))
    expect(encodedRedacted.sanitized).not.toContain('DEMO%255F')
    expect(encodedRedacted.sanitized).not.toContain('DEMO%5F')
  })

  it('keeps encoded, cookie and OAuth-code findings blocking after bulk high-confidence redaction', async () => {
    const base64Password = Buffer.from('password=base64-super-secret').toString('base64')
    const text = [
      `blob ${base64Password}`,
      'GET https://app.example/cb?code=AUTHCODE123456789',
      JSON.stringify({
        log: {
          entries: [
            {
              request: {
                url: 'https://x.example/',
                headers: [],
                cookies: [{ name: 'prefs', value: 'theme=dark-user-123' }],
                queryString: [],
              },
              response: { headers: [], cookies: [], content: { mimeType: 'text/plain', text: '' } },
            },
          ],
        },
      }),
    ].join('\n')
    const analysis = await scan(text, 'encoded.log')
    const blocking = analysis.result.findings.filter((finding) => isBlockingFinding(finding))
    expect(blocking.some((finding) => finding.type === 'password-field')).toBe(true)
    expect(blocking.some((finding) => finding.type === 'query-credential')).toBe(true)
    const result = await redactDocument(
      analysis,
      Object.fromEntries(blocking.map((finding) => [finding.id, 'redact' as const])),
    )
    expect(result.remainingHighConfidence).toBe(0)
    expect(result.sanitized).not.toContain(base64Password)
    expect(result.sanitized).not.toContain('AUTHCODE123456789')

    const harAnalysis = await scan(
      JSON.stringify({
        log: {
          entries: [
            {
              request: {
                url: 'https://x.example/',
                headers: [],
                cookies: [{ name: 'prefs', value: 'theme=dark-user-123' }],
                queryString: [],
              },
              response: { headers: [], cookies: [], content: { mimeType: 'text/plain', text: '' } },
            },
          ],
        },
      }),
      'cookie.har',
    )
    const cookie = harAnalysis.result.findings.find((finding) => finding.type === 'cookie')
    expect(cookie).toBeDefined()
    expect(cookie && isBlockingFinding(cookie)).toBe(true)
    expect(cookie && isAllowlistableFinding(cookie)).toBe(false)
  })

  it('never lets allowlists hide core secret rules, while allowlisting optional PII still works', async () => {
    const policy = defaultPolicy()
    const analysis = await scan(buildDemoLog(), 'gateway.demo.log', policy)
    const jwt = analysis.result.findings.find((finding) => finding.type === 'jwt')!
    expect(isAllowlistableFinding(jwt)).toBe(false)
    const withJwtAllowlist: ScanPolicy = {
      ...policy,
      allowlist: [
        {
          ruleId: jwt.ruleId,
          valueHash: jwt.valueHash,
          label: 'attempted bypass',
          createdAt: new Date().toISOString(),
        },
      ],
    }
    const rescanned = await scan(buildDemoLog(), 'gateway.demo.log', withJwtAllowlist)
    expect(rescanned.result.findings.some((finding) => finding.type === 'jwt')).toBe(true)

    const decisions = Object.fromEntries(
      analysis.result.findings.map((finding) => [
        finding.id,
        finding.id === jwt.id ? ('false-positive' as const) : ('redact' as const),
      ]),
    )
    const result = await redactDocument(analysis, decisions)
    expect(result.sanitized).toContain(DEMO_JWT)
    expect(result.allowlistHashes).not.toContain(jwt.valueHash)
    expect(result.remainingHighConfidence).toBeGreaterThan(0)
  })
})

import { describe, expect, it } from 'vitest'
import { buildBundleContent, buildEvidenceBundle } from './bundle.ts'
import { computeEffectiveOutput } from './effective.ts'
import { analyzeDocument, redactDocument } from './security/engine.ts'
import { defaultPolicy } from './security/policy.ts'
import { sha256Hex } from './security/sha256.ts'
import type { EffectiveOutput } from './appTypes.ts'

async function makeEffective(fileName: string, text: string, placeholderPrefix?: string): Promise<EffectiveOutput> {
  const analysis = await analyzeDocument(text, {
    fileName,
    policy: defaultPolicy(),
    ...(placeholderPrefix ? { placeholderPrefix } : {}),
  })
  const decisions = Object.fromEntries(analysis.result.findings.map((finding) => [finding.id, 'redact' as const]))
  const redaction = await redactDocument(analysis, decisions)
  const effective = computeEffectiveOutput({ result: analysis.result, decisions, redaction }, null)
  if (!effective) throw new Error('Expected effective output')
  return effective
}

describe('multi-file evidence bundles', () => {
  it('namespaces placeholders per file so distinct values cannot collide across sections', async () => {
    const first = await analyzeDocument('password=first-secret', {
      fileName: 'first.log',
      policy: defaultPolicy(),
    })
    const second = await analyzeDocument('password=second-secret', {
      fileName: 'second.log',
      policy: defaultPolicy(),
      placeholderPrefix: 'FILE2',
    })
    expect(first.result.findings[0]?.placeholder).toBe('[REDACTED:PASSWORD_1]')
    expect(second.result.findings[0]?.placeholder).toBe('[REDACTED:FILE2_PASSWORD_1]')
  })

  it('combines per-file sanitized payloads, aggregate audit and deterministic hashes', async () => {
    const first = await makeEffective('app.log', 'request password=alpha-secret-123')
    const second = await makeEffective('debug.log', 'worker password=beta-secret-456', 'FILE2')
    const inputs = [
      {
        fileName: 'app.log',
        format: 'text' as const,
        sourceKind: 'text' as const,
        binaryLabel: null,
        effective: first,
      },
      {
        fileName: 'debug.log',
        format: 'text' as const,
        sourceKind: 'text' as const,
        binaryLabel: null,
        effective: second,
      },
    ]
    const bundle = await buildEvidenceBundle(inputs)
    expect(bundle.fileCount).toBe(2)
    expect(bundle.audit.fileName).toBe('evidence-bundle-2-files.txt')
    expect(bundle.audit.format).toBe('text')
    expect(bundle.audit.bundle?.fileCount).toBe(2)
    expect(bundle.audit.bundle?.files.map((file) => file.fileName)).toEqual(['app.log', 'debug.log'])
    expect(bundle.audit.counts.total).toBe(2)
    expect(bundle.audit.counts.redacted).toBe(2)
    expect(bundle.audit.placeholders).toBe(2)
    expect(bundle.audit.originalBytes).toBe(first.audit.originalBytes + second.audit.originalBytes)
    expect(bundle.sha256).toBe(await sha256Hex(bundle.sanitized))
    expect(bundle.audit.sanitizedSha256).toBe(bundle.sha256)
    expect(bundle.audit.sanitizedBytes).toBe(new TextEncoder().encode(bundle.sanitized).byteLength)
    expect(bundle.sanitized).toContain('===== FILE 1/2: app.log =====')
    expect(bundle.sanitized).toContain('===== FILE 2/2: debug.log =====')
    expect(bundle.sanitized).toContain('[REDACTED:PASSWORD_1]')
    expect(bundle.sanitized).toContain('[REDACTED:FILE2_PASSWORD_1]')
    expect(bundle.sanitized).not.toContain('alpha-secret-123')
    expect(bundle.sanitized).not.toContain('beta-secret-456')
    expect(bundle.preview.sanitized).toContain('ai-gag multi-file evidence bundle')
    expect(bundle.preview.truncated).toBe(false)
    expect(bundle.remainingHighConfidence).toBe(0)
    expect(bundle.unresolvedReview).toBe(0)
    expect(buildBundleContent(inputs)).toBe(bundle.sanitized)
  })
})

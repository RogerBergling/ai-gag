import { describe, expect, it } from 'vitest'
import { MetadataStore } from './store.ts'
import type { AuditSummary } from '../src/lib/security/types.ts'

function audit(fileName: string, sha: string): AuditSummary {
  return {
    version: 1,
    generatedAt: new Date().toISOString(),
    fileName,
    format: 'text',
    originalBytes: 10,
    sanitizedBytes: 10,
    originalSha256: 'a'.repeat(64),
    sanitizedSha256: sha,
    policy: {
      profile: 'balanced',
      pii: { emails: true, usernames: false, ips: false, hostnames: false },
      entropy: { enabled: true, threshold: 4.5, minLength: 24 },
      customRules: [],
      allowlistCount: 0,
    },
    counts: { total: 1, redacted: 1, kept: 0, falsePositive: 0, unreviewed: 0, unreviewedHighConfidence: 0 },
    byType: [],
    placeholders: 1,
    duplicateValues: 0,
    manualEditsRescanned: false,
  }
}

describe('MetadataStore history', () => {
  it('keeps one session row and exposes the latest follow-up audit', () => {
    const store = new MetadataStore(':memory:')
    try {
      store.createSession({
        id: 'sess-followup',
        title: 'first.log · model · 2026-12-30',
        project: 'support',
        model: 'deepseek-v4.1-flash',
        fileName: 'first.log',
        artifactSha256: 'b'.repeat(64),
        opencodeSessionId: 'ses_1',
        createdAt: '2026-12-30T12:00:00.000Z',
        audit: audit('first.log', 'b'.repeat(64)),
        retentionMinutes: 60,
        format: 'text',
        originalBytes: 10,
        sanitizedBytes: 10,
        originalSha256: 'a'.repeat(64),
      })
      store.recordFollowup('sess-followup', {
        model: 'kimi-k3',
        fileName: 'second.log',
        artifactSha256: 'c'.repeat(64),
        audit: audit('second.log', 'c'.repeat(64)),
        format: 'text',
        originalBytes: 20,
        sanitizedBytes: 20,
        originalSha256: 'd'.repeat(64),
        retentionMinutes: 60,
      })

      const list = store.listSessions()
      expect(list).toHaveLength(1)
      expect(list[0]?.id).toBe('sess-followup')
      expect(list[0]?.fileName).toBe('second.log')
      expect(list[0]?.artifactSha256).toBe('c'.repeat(64))
      expect(list[0]?.model).toBe('kimi-k3')
      expect(list[0]?.audit?.fileName).toBe('second.log')
      expect(list[0]?.audit?.sanitizedSha256).toBe('c'.repeat(64))

      const detail = store.getSession('sess-followup')
      expect(detail?.audit?.fileName).toBe('second.log')
      expect(detail?.opencodeSessionId).toBe('ses_1')

      expect(store.deleteSession('sess-followup')?.id).toBe('sess-followup')
      expect(store.listSessions()).toHaveLength(0)
      expect(store.getSession('sess-followup')).toBeNull()
    } finally {
      store.close()
    }
  })
})

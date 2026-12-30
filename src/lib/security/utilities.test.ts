import { describe, expect, it, vi } from 'vitest'
import fs from 'node:fs/promises'
import os from 'node:os'
import path from 'node:path'
import { safeBaseName, safeEvidenceFileName, redactedDownloadName } from './filenames.ts'
import { sha256Hex, hashFindingValue, sha256BytesFallback, bytesToHex } from './sha256.ts'
import { randomUUID } from './random.ts'
import { buildSideBySideDiff } from './diff.ts'
import { WorkspaceManager } from '../../../server/workspace.ts'
import { HttpError } from '../../../server/errors.ts'
import { stripControlChars } from './text.ts'

describe('security utilities', () => {
  it('computes SHA-256 test vectors and salted value hashes', async () => {
    expect(await sha256Hex('')).toBe('e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855')
    expect(await sha256Hex('abc')).toBe('ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad')
    const first = await hashFindingValue('jwt', 'same-value')
    const second = await hashFindingValue('jwt', 'same-value')
    const differentRule = await hashFindingValue('sk-api-key', 'same-value')
    expect(first).toBe(second)
    expect(first).not.toBe(differentRule)
    expect(first).toMatch(/^[a-f0-9]{64}$/)
  })

  it('works in insecure contexts without crypto.subtle or crypto.randomUUID', async () => {
    expect(bytesToHex(sha256BytesFallback(new TextEncoder().encode('abc')))).toBe(
      'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad',
    )
    const originalCrypto = globalThis.crypto
    try {
      vi.stubGlobal('crypto', {
        getRandomValues: (bytes: Uint8Array) => originalCrypto.getRandomValues(bytes),
      })
      expect(await sha256Hex('abc')).toBe('ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad')
      const id = randomUUID()
      expect(id).toMatch(/^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/)
      expect(randomUUID()).not.toBe(id)
    } finally {
      vi.unstubAllGlobals()
      vi.stubGlobal('crypto', originalCrypto)
    }
  })

  it('sanitizes filenames against traversal and control characters', () => {
    expect(safeBaseName('../../etc/passwd')).toBe('passwd')
    expect(safeBaseName('..\\..\\windows\\system32\\cmd.exe')).toBe('cmd.exe')
    expect(safeBaseName('')).toBe('evidence.txt')
    expect(safeBaseName('a\u0000b\nc.txt')).toBe('abc.txt')
    expect(safeEvidenceFileName('../../etc/passwd')).toEqual({ name: 'passwd.txt', extension: '.txt' })
    expect(safeEvidenceFileName('My Capture.HAR')).toEqual({ name: 'My_Capture.har', extension: '.har' })
    expect(redactedDownloadName('checkout.demo.har')).toBe('checkout_demo.redacted.har')
    expect(stripControlChars('a\u0000b\u001fc')).toBe('abc')
  })

  it('builds a bounded line diff for previews', () => {
    const diff = buildSideBySideDiff('a\nsecret\nc', 'a\n[REDACTED]\nc')
    expect(diff.truncated).toBe(false)
    expect(diff.rows.some((row) => row.changed && row.right?.includes('[REDACTED]'))).toBe(true)
    const same = buildSideBySideDiff('same\ntext', 'same\ntext')
    expect(same.rows.every((row) => !row.changed)).toBe(true)
  })

  it('writes artifacts only inside the workspace with safe names and cleans up by retention', async () => {
    const tempDir = await fs.mkdtemp(path.join(os.tmpdir(), 'ai-gag-ws-'))
    try {
      const workspace = new WorkspaceManager(path.join(tempDir, 'workspace'), 60)
      await expect(workspace.writeArtifact('../escape', 'a.txt', 'content')).rejects.toBeInstanceOf(HttpError)
      const artifact = await workspace.writeArtifact('12345678-1234-1234-1234-1234567890ab', '../../etc/passwd', 'sanitized')
      expect(artifact.fileName).toBe('passwd.txt')
      expect(artifact.absolutePath.startsWith(path.join(tempDir, 'workspace', 'artifacts'))).toBe(true)
      expect(await fs.readFile(artifact.absolutePath, 'utf8')).toBe('sanitized')
      const stat = await fs.stat(artifact.absolutePath)
      expect(stat.mode & 0o777).toBe(0o600)
      expect(artifact.fileUri.startsWith('file://')).toBe(true)

      const old = new Date(Date.now() - 2 * 60 * 60_000)
      await fs.utimes(path.dirname(artifact.absolutePath), old, old)
      const removed = await workspace.cleanupExpired()
      expect(removed).toBe(1)
      await expect(fs.stat(artifact.absolutePath)).rejects.toThrow()
    } finally {
      await fs.rm(tempDir, { recursive: true, force: true })
    }
  })
})

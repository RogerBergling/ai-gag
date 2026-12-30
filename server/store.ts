import fs from 'node:fs'
import path from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import type { AuditSummary } from '../src/lib/security/types.ts'

export interface SessionMeta {
  id: string
  title: string
  project: string
  model: string
  fileName: string
  artifactSha256: string
  opencodeSessionId: string | null
  demo: boolean
  createdAt: string
  updatedAt: string
  audit: AuditSummary | null
}

interface SessionRow {
  id: string
  title: string
  project: string
  model: string
  file_name: string
  artifact_sha256: string
  opencode_session_id: string | null
  demo: number
  created_at: string
  updated_at: string
  audit_json: string | null
}

export interface CreateSessionInput {
  id: string
  title: string
  project: string
  model: string
  fileName: string
  artifactSha256: string
  opencodeSessionId: string | null
  demo?: boolean
  createdAt?: string
  audit?: AuditSummary
  retentionMinutes: number
  format: string
  originalBytes: number
  sanitizedBytes: number
  originalSha256: string
}

export class MetadataStore {
  private readonly db: DatabaseSync

  constructor(dbPath: string) {
    if (dbPath !== ':memory:') {
      fs.mkdirSync(path.dirname(dbPath), { recursive: true, mode: 0o700 })
    }
    this.db = new DatabaseSync(dbPath)
    this.db.exec('PRAGMA journal_mode = WAL')
    this.db.exec('PRAGMA foreign_keys = ON')
    this.db.exec(`
      CREATE TABLE IF NOT EXISTS sessions (
        id TEXT PRIMARY KEY,
        title TEXT NOT NULL,
        project TEXT NOT NULL DEFAULT 'default',
        model TEXT NOT NULL,
        file_name TEXT NOT NULL,
        artifact_sha256 TEXT NOT NULL,
        opencode_session_id TEXT,
        demo INTEGER NOT NULL DEFAULT 0,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL
      );
      CREATE TABLE IF NOT EXISTS audits (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        session_id TEXT NOT NULL,
        file_name TEXT NOT NULL,
        format TEXT NOT NULL,
        original_bytes INTEGER NOT NULL,
        sanitized_bytes INTEGER NOT NULL,
        original_sha256 TEXT NOT NULL,
        sanitized_sha256 TEXT NOT NULL,
        audit_json TEXT NOT NULL,
        created_at TEXT NOT NULL,
        retention_delete_after TEXT NOT NULL,
        FOREIGN KEY (session_id) REFERENCES sessions(id) ON DELETE CASCADE
      );
      CREATE INDEX IF NOT EXISTS idx_sessions_created_at ON sessions(created_at DESC);
      CREATE INDEX IF NOT EXISTS idx_audits_session_id ON audits(session_id);
    `)
  }

  createSession(input: CreateSessionInput): SessionMeta {
    const now = input.createdAt ?? new Date().toISOString()
    const retentionDeleteAfter = new Date(Date.now() + input.retentionMinutes * 60_000).toISOString()
    this.db
      .prepare(
        `INSERT INTO sessions (id, title, project, model, file_name, artifact_sha256, opencode_session_id, demo, created_at, updated_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      )
      .run(
        input.id,
        input.title.slice(0, 180),
        input.project.slice(0, 80),
        input.model.slice(0, 120),
        input.fileName.slice(0, 160),
        input.artifactSha256,
        input.opencodeSessionId,
        input.demo ? 1 : 0,
        now,
        now,
      )
    if (input.audit) {
      this.db
        .prepare(
          `INSERT INTO audits (session_id, file_name, format, original_bytes, sanitized_bytes, original_sha256, sanitized_sha256, audit_json, created_at, retention_delete_after)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
        )
        .run(
          input.id,
          input.fileName.slice(0, 160),
          input.format.slice(0, 20),
          input.originalBytes,
          input.sanitizedBytes,
          input.originalSha256,
          input.artifactSha256,
          JSON.stringify(input.audit),
          now,
          retentionDeleteAfter,
        )
    }
    return this.getSession(input.id) as SessionMeta
  }

  recordFollowup(
    id: string,
    input: {
      model: string
      fileName: string
      artifactSha256: string
      audit: AuditSummary
      format: string
      originalBytes: number
      sanitizedBytes: number
      originalSha256: string
      retentionMinutes: number
      opencodeSessionId?: string
    },
  ): SessionMeta | null {
    const existing = this.getSession(id)
    if (!existing) return null
    const now = new Date().toISOString()
    const retentionDeleteAfter = new Date(Date.now() + input.retentionMinutes * 60_000).toISOString()
    this.db
      .prepare(
        `UPDATE sessions
         SET model = ?, file_name = ?, artifact_sha256 = ?, updated_at = ?,
             opencode_session_id = COALESCE(?, opencode_session_id)
         WHERE id = ?`,
      )
      .run(
        input.model.slice(0, 120),
        input.fileName.slice(0, 160),
        input.artifactSha256,
        now,
        input.opencodeSessionId ?? null,
        id,
      )
    this.db
      .prepare(
        `INSERT INTO audits (session_id, file_name, format, original_bytes, sanitized_bytes, original_sha256, sanitized_sha256, audit_json, created_at, retention_delete_after)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      )
      .run(
        id,
        input.fileName.slice(0, 160),
        input.format.slice(0, 20),
        input.originalBytes,
        input.sanitizedBytes,
        input.originalSha256,
        input.artifactSha256,
        JSON.stringify(input.audit),
        now,
        retentionDeleteAfter,
      )
    return this.getSession(id)
  }

  updateOpenCodeSession(id: string, opencodeSessionId: string): void {
    this.db
      .prepare('UPDATE sessions SET opencode_session_id = ?, updated_at = ? WHERE id = ?')
      .run(opencodeSessionId, new Date().toISOString(), id)
  }

  touchSession(id: string): void {
    this.db.prepare('UPDATE sessions SET updated_at = ? WHERE id = ?').run(new Date().toISOString(), id)
  }

  getSession(id: string): SessionMeta | null {
    const row = this.db
      .prepare(
        `SELECT s.id, s.title, s.project, s.model, s.file_name, s.artifact_sha256, s.opencode_session_id, s.demo,
                s.created_at, s.updated_at,
                (SELECT a.audit_json FROM audits a WHERE a.session_id = s.id ORDER BY a.id DESC LIMIT 1) AS audit_json
         FROM sessions s
         WHERE s.id = ?`,
      )
      .get(id) as SessionRow | undefined
    return row ? this.mapRow(row) : null
  }

  listSessions(limit = 50): SessionMeta[] {
    const rows = this.db
      .prepare(
        `SELECT s.id, s.title, s.project, s.model, s.file_name, s.artifact_sha256, s.opencode_session_id, s.demo,
                s.created_at, s.updated_at,
                (SELECT a.audit_json FROM audits a WHERE a.session_id = s.id ORDER BY a.id DESC LIMIT 1) AS audit_json
         FROM sessions s
         ORDER BY s.created_at DESC
         LIMIT ?`,
      )
      .all(Math.max(1, Math.min(200, limit))) as unknown as SessionRow[]
    return rows.map((row) => this.mapRow(row))
  }

  deleteSession(id: string): SessionMeta | null {
    const existing = this.getSession(id)
    if (!existing) return null
    this.db.prepare('DELETE FROM sessions WHERE id = ?').run(id)
    return existing
  }

  close(): void {
    this.db.close()
  }

  private mapRow(row: SessionRow): SessionMeta {
    let audit: AuditSummary | null = null
    if (row.audit_json) {
      try {
        const parsed: unknown = JSON.parse(row.audit_json)
        if (parsed && typeof parsed === 'object') audit = parsed as AuditSummary
      } catch {
        audit = null
      }
    }
    return {
      id: row.id,
      title: row.title,
      project: row.project,
      model: row.model,
      fileName: row.file_name,
      artifactSha256: row.artifact_sha256,
      opencodeSessionId: row.opencode_session_id,
      demo: row.demo === 1,
      createdAt: row.created_at,
      updatedAt: row.updated_at,
      audit,
    }
  }
}

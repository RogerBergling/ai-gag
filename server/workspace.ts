import fs from 'node:fs/promises'
import path from 'node:path'
import { pathToFileURL } from 'node:url'
import { safeEvidenceFileName } from '../src/lib/security/filenames.ts'
import { HttpError } from './errors.ts'

export interface WrittenArtifact {
  approvalId: string
  fileName: string
  relativePath: string
  absolutePath: string
  fileUri: string
}

export class WorkspaceManager {
  private readonly root: string
  private readonly retentionMs: number

  constructor(root: string, retentionMinutes: number) {
    this.root = path.resolve(root)
    this.retentionMs = retentionMinutes * 60_000
  }

  async initialize(): Promise<void> {
    await fs.mkdir(this.root, { recursive: true, mode: 0o700 })
    await fs.mkdir(path.join(this.root, 'artifacts'), { recursive: true, mode: 0o700 })
  }

  async writeArtifact(approvalId: string, originalFileName: string, content: string): Promise<WrittenArtifact> {
    if (!/^[a-f0-9-]{16,64}$/i.test(approvalId)) {
      throw new HttpError(400, 'invalid_approval', 'Invalid approval identifier.')
    }
    await this.initialize()
    const { name: fileName } = safeEvidenceFileName(originalFileName)
    const directory = path.resolve(this.root, 'artifacts', approvalId)
    const absolutePath = path.resolve(directory, fileName)
    const rootPrefix = `${this.root}${path.sep}`
    if (!directory.startsWith(rootPrefix) || !absolutePath.startsWith(rootPrefix)) {
      throw new HttpError(400, 'invalid_path', 'Invalid workspace path.')
    }
    await fs.mkdir(directory, { recursive: true, mode: 0o700 })
    // O_NOFOLLOW protects the final path from a planted symlink; 'wx' refuses overwrites.
    const handle = await fs.open(absolutePath, 'wx', 0o600).catch(async (error: NodeJS.ErrnoException) => {
      if (error.code === 'EEXIST') {
        // Unique approval IDs make this exceptional; replace only an existing regular file.
        const stat = await fs.lstat(absolutePath)
        if (!stat.isFile() || stat.isSymbolicLink()) {
          throw new HttpError(400, 'invalid_path', 'Refusing to replace a non-regular workspace entry.')
        }
        await fs.unlink(absolutePath)
        return fs.open(absolutePath, 'wx', 0o600)
      }
      throw error
    })
    try {
      await handle.writeFile(content, 'utf8')
    } finally {
      await handle.close()
    }
    const relativePath = path.relative(this.root, absolutePath).split(path.sep).join('/')
    return {
      approvalId,
      fileName,
      relativePath,
      absolutePath,
      fileUri: pathToFileURL(absolutePath).href,
    }
  }

  async removeApproval(approvalId: string): Promise<void> {
    if (!/^[a-f0-9-]{16,64}$/i.test(approvalId)) return
    const directory = path.resolve(this.root, 'artifacts', approvalId)
    if (!directory.startsWith(`${this.root}${path.sep}`)) return
    await fs.rm(directory, { recursive: true, force: true })
  }

  async cleanupExpired(now = Date.now()): Promise<number> {
    const artifactsRoot = path.join(this.root, 'artifacts')
    let entries: string[]
    try {
      entries = await fs.readdir(artifactsRoot)
    } catch {
      return 0
    }
    let removed = 0
    for (const entry of entries) {
      if (!/^[a-f0-9-]{16,64}$/i.test(entry)) continue
      const directory = path.join(artifactsRoot, entry)
      try {
        const stat = await fs.lstat(directory)
        if (!stat.isDirectory() || stat.isSymbolicLink()) continue
        if (now - stat.mtimeMs > this.retentionMs) {
          await fs.rm(directory, { recursive: true, force: true })
          removed += 1
        }
      } catch {
        // Ignore races with concurrent cleanup.
      }
    }
    return removed
  }
}

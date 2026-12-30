import type { AllowlistEntry, CustomRule } from './security/types.ts'
import { parseCustomRules } from './security/patterns.ts'
import { sanitizePlaceholderType } from './security/policy.ts'
import { randomUUID } from './security/random.ts'

export interface Project {
  id: string
  name: string
  createdAt: string
  customRules: CustomRule[]
  allowlist: AllowlistEntry[]
}

interface StoredProjects {
  activeId: string
  projects: Project[]
}

const STORAGE_KEY = 'ai-gag.projects.v1'

export function newProject(name: string): Project {
  return {
    id: `proj-${randomUUID().slice(0, 8)}`,
    name: name.trim().slice(0, 60) || 'Untitled project',
    createdAt: new Date().toISOString(),
    customRules: [],
    allowlist: [],
  }
}

function sanitizeAllowlist(raw: unknown): AllowlistEntry[] {
  if (!Array.isArray(raw)) return []
  const entries: AllowlistEntry[] = []
  for (const item of raw.slice(0, 500)) {
    if (!item || typeof item !== 'object') continue
    const record = item as Record<string, unknown>
    if (typeof record.ruleId !== 'string' || typeof record.valueHash !== 'string') continue
    if (!/^[a-f0-9]{64}$/i.test(record.valueHash)) continue
    entries.push({
      ruleId: record.ruleId.slice(0, 120),
      valueHash: record.valueHash.toLowerCase(),
      label: typeof record.label === 'string' ? record.label.slice(0, 100) : 'Allowlisted false positive',
      createdAt: typeof record.createdAt === 'string' ? record.createdAt.slice(0, 40) : new Date().toISOString(),
    })
  }
  return entries
}

function sanitizeRuleList(raw: unknown): CustomRule[] {
  return parseCustomRules(raw).map((rule) => ({
    ...rule,
    placeholderType: sanitizePlaceholderType(rule.placeholderType),
  }))
}

function sanitizeProject(raw: unknown): Project | null {
  if (!raw || typeof raw !== 'object') return null
  const record = raw as Record<string, unknown>
  if (typeof record.id !== 'string' || typeof record.name !== 'string') return null
  return {
    id: record.id.slice(0, 80),
    name: record.name.slice(0, 60) || 'Untitled project',
    createdAt: typeof record.createdAt === 'string' ? record.createdAt : new Date().toISOString(),
    customRules: sanitizeRuleList(record.customRules),
    allowlist: sanitizeAllowlist(record.allowlist),
  }
}

export function loadProjects(): StoredProjects {
  try {
    const raw = globalThis.localStorage?.getItem(STORAGE_KEY)
    if (!raw) return defaultProjects()
    const parsed = JSON.parse(raw) as Record<string, unknown>
    const projects = Array.isArray(parsed.projects)
      ? parsed.projects.map(sanitizeProject).filter((project): project is Project => project !== null).slice(0, 20)
      : []
    if (projects.length === 0) return defaultProjects()
    const activeId = typeof parsed.activeId === 'string' && projects.some((project) => project.id === parsed.activeId)
      ? parsed.activeId
      : projects[0]!.id
    return { activeId, projects }
  } catch {
    return defaultProjects()
  }
}

function defaultProjects(): StoredProjects {
  const project = newProject('Default project')
  return { activeId: project.id, projects: [project] }
}

export function saveProjects(state: StoredProjects): void {
  try {
    globalThis.localStorage?.setItem(STORAGE_KEY, JSON.stringify(state))
  } catch {
    // Local storage can be unavailable in privacy modes; projects remain in memory.
  }
}

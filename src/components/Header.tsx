import { useState } from 'react'
import type { PublicConfig } from '../lib/ai/types.ts'
import type { Project } from '../lib/projectStore.ts'
import { Badge } from './ui.tsx'
import { Icon } from './Icon.tsx'

export function Header({
  config,
  projects,
  activeProjectId,
  onSelectProject,
  onCreateProject,
}: {
  config: PublicConfig | null
  projects: Project[]
  activeProjectId: string
  onSelectProject: (id: string) => void
  onCreateProject: (name: string) => void
}) {
  const [creating, setCreating] = useState(false)
  const [name, setName] = useState('')

  const submit = (event: React.FormEvent) => {
    event.preventDefault()
    if (!name.trim()) return
    onCreateProject(name.trim())
    setName('')
    setCreating(false)
  }

  return (
    <header className="topbar">
      <div className="brand">
        <div className="brand-mark" aria-hidden="true">
          <svg viewBox="0 0 48 48" width="38" height="38" role="img">
            <rect x="3" y="3" width="42" height="42" rx="11" fill="var(--accent)" />
            <rect x="10" y="14" width="28" height="7" rx="2" fill="#10151c" />
            <rect x="10" y="25" width="18" height="7" rx="2" fill="#10151c" />
            <path d="M32 25h6v7h-6z" fill="#10151c" opacity=".45" />
          </svg>
        </div>
        <div>
          <div className="brand-line">
            <h1 className="brand-name">ai-gag</h1>
            <span className="brand-version mono">v{config?.appVersion ?? '0.1.0'}</span>
            {config?.demoMode ? <Badge tone="accent">DEMO MODE · simulated</Badge> : null}
            {config?.aiMode === 'live' ? <Badge tone="good">LIVE GO GATEWAY</Badge> : null}
            {config?.aiMode === 'disabled' ? <Badge tone="neutral">LOCAL ONLY</Badge> : null}
          </div>
          <p className="tagline">A gag order for your prompts.</p>
        </div>
      </div>

      <div className="topbar-tools">
        <div className="local-chip" title="Files are parsed and redacted in your browser Web Worker. Only the approved sanitized artifact can be sent.">
          <Icon name="shield" size={14} /> local-first egress gate
        </div>
        <div className="project-picker">
          <label className="field-inline">
            <span className="field-label">Project</span>
            <select
              className="select select-sm"
              value={activeProjectId}
              onChange={(event) => onSelectProject(event.target.value)}
              aria-label="Active project"
            >
              {projects.map((project) => (
                <option key={project.id} value={project.id}>
                  {project.name}
                </option>
              ))}
            </select>
          </label>
          {creating ? (
            <form className="new-project-form" onSubmit={submit}>
              <input
                className="input input-sm"
                value={name}
                onChange={(event) => setName(event.target.value)}
                placeholder="Project name"
                aria-label="New project name"
                maxLength={60}
                autoFocus
              />
              <button type="submit" className="btn btn-primary btn-sm">
                Add
              </button>
              <button type="button" className="btn btn-ghost btn-sm" onClick={() => setCreating(false)}>
                Cancel
              </button>
            </form>
          ) : (
            <button type="button" className="btn btn-ghost btn-sm" onClick={() => setCreating(true)} title="Create a project with its own rules and allowlist">
              <Icon name="plus" size={14} /> Project
            </button>
          )}
        </div>
      </div>
    </header>
  )
}

import { useState } from 'react'
import type { Project } from '../lib/projectStore.ts'
import type { PolicyUi } from '../lib/appTypes.ts'
import { defaultPolicy, defaultCustomRule, validateCustomPattern } from '../lib/security/policy.ts'
import type { CustomRule, Severity } from '../lib/security/types.ts'
import { Badge, Panel } from './ui.tsx'
import { Icon } from './Icon.tsx'

const PROFILES: Array<{ id: 'strict' | 'balanced' | 'internal'; label: string; description: string }> = [
  { id: 'strict', label: 'Strict external share', description: 'Secrets + emails, usernames, IPs and hostnames; entropy threshold 4.2.' },
  { id: 'balanced', label: 'Balanced', description: 'Secrets + emails; entropy threshold 4.5. Recommended default.' },
  { id: 'internal', label: 'Internal debug', description: 'Secrets only; no optional PII; entropy threshold 4.8.' },
]

export function PolicyPanel({
  policy,
  onPolicyChange,
  project,
  onProjectChange,
}: {
  policy: PolicyUi
  onPolicyChange: (next: PolicyUi) => void
  project: Project
  onProjectChange: (next: Project) => void
}) {
  const [ruleName, setRuleName] = useState('')
  const [rulePattern, setRulePattern] = useState('')
  const [ruleFlags, setRuleFlags] = useState('i')
  const [ruleSeverity, setRuleSeverity] = useState<Severity>('high')
  const [rulePlaceholder, setRulePlaceholder] = useState('CUSTOM_SECRET')
  const [ruleError, setRuleError] = useState<string | null>(null)

  const updateProfile = (profile: PolicyUi['profile']) => {
    if (profile === 'custom') {
      onPolicyChange({ ...policy, profile })
      return
    }
    const base = defaultPolicy(profile)
    onPolicyChange({ profile, pii: base.pii, entropy: base.entropy })
  }

  const addRule = (event: React.FormEvent) => {
    event.preventDefault()
    const problem = validateCustomPattern(rulePattern)
    if (problem) {
      setRuleError(problem)
      return
    }
    if (!ruleName.trim()) {
      setRuleError('Give the rule a short name.')
      return
    }
    if (project.customRules.length >= 20) {
      setRuleError('A project can hold at most 20 custom rules.')
      return
    }
    const rule = defaultCustomRule({
      name: ruleName.trim(),
      pattern: rulePattern,
      flags: ruleFlags.trim() || 'i',
      severity: ruleSeverity,
      placeholderType: rulePlaceholder.trim() || 'CUSTOM_SECRET',
      confidence: 0.9,
      enabled: true,
    })
    onProjectChange({ ...project, customRules: [...project.customRules, rule] })
    setRuleName('')
    setRulePattern('')
    setRuleFlags('i')
    setRuleSeverity('high')
    setRulePlaceholder('CUSTOM_SECRET')
    setRuleError(null)
  }

  const updateRule = (id: string, patch: Partial<CustomRule>) => {
    onProjectChange({
      ...project,
      customRules: project.customRules.map((rule) => (rule.id === id ? { ...rule, ...patch } : rule)),
    })
  }

  const removeRule = (id: string) => {
    onProjectChange({ ...project, customRules: project.customRules.filter((rule) => rule.id !== id) })
  }

  const removeAllowlist = (valueHash: string) => {
    onProjectChange({ ...project, allowlist: project.allowlist.filter((entry) => entry.valueHash !== valueHash) })
  }

  return (
    <Panel
      title="Policy & project rules"
      subtitle={`Project "${project.name}" — deterministic detection policy, custom regex rules and local allowlist hashes.`}
      icon="shield"
      actions={<Badge tone="accent">{policy.profile}</Badge>}
    >
      <div className="policy-grid">
        <label className="field">
          <span className="field-label">Policy profile</span>
          <select className="select" value={policy.profile} onChange={(event) => updateProfile(event.target.value as PolicyUi['profile'])}>
            {PROFILES.map((profile) => (
              <option key={profile.id} value={profile.id}>
                {profile.label}
              </option>
            ))}
            <option value="custom">Custom (manual toggles)</option>
          </select>
          <span className="field-hint">
            {policy.profile === 'custom'
              ? 'Custom PII and entropy settings.'
              : PROFILES.find((profile) => profile.id === policy.profile)?.description}
          </span>
        </label>

        <fieldset className="fieldset">
          <legend className="field-label">Optional PII categories</legend>
          <div className="checkbox-grid">
            {(
              [
                ['emails', 'Emails'],
                ['usernames', 'Usernames'],
                ['ips', 'IP addresses'],
                ['hostnames', 'Hostnames'],
              ] as const
            ).map(([key, label]) => (
              <label key={key} className="checkbox">
                <input
                  type="checkbox"
                  checked={policy.pii[key]}
                  onChange={(event) =>
                    onPolicyChange({
                      ...policy,
                      profile: 'custom',
                      pii: { ...policy.pii, [key]: event.target.checked },
                    })
                  }
                />
                <span>{label}</span>
              </label>
            ))}
          </div>
          <span className="field-hint">Payment cards and SSN-shaped patterns are always detected.</span>
        </fieldset>

        <fieldset className="fieldset">
          <legend className="field-label">Entropy-based unknown secrets</legend>
          <div className="entropy-row">
            <label className="checkbox">
              <input
                type="checkbox"
                checked={policy.entropy.enabled}
                onChange={(event) =>
                  onPolicyChange({
                    ...policy,
                    profile: 'custom',
                    entropy: { ...policy.entropy, enabled: event.target.checked },
                  })
                }
              />
              <span>Enabled</span>
            </label>
            <label className="inline-number">
              <span>Threshold</span>
              <input
                type="number"
                className="input input-sm width-70"
                min={2.5}
                max={6}
                step={0.1}
                value={policy.entropy.threshold}
                disabled={!policy.entropy.enabled}
                onChange={(event) =>
                  onPolicyChange({
                    ...policy,
                    profile: 'custom',
                    entropy: {
                      ...policy.entropy,
                      threshold: Math.max(2.5, Math.min(6, Number(event.target.value) || 4.5)),
                    },
                  })
                }
              />
            </label>
            <label className="inline-number">
              <span>Min length</span>
              <input
                type="number"
                className="input input-sm width-70"
                min={16}
                max={128}
                value={policy.entropy.minLength}
                disabled={!policy.entropy.enabled}
                onChange={(event) =>
                  onPolicyChange({
                    ...policy,
                    profile: 'custom',
                    entropy: {
                      ...policy.entropy,
                      minLength: Math.max(16, Math.min(128, Math.round(Number(event.target.value) || 24))),
                    },
                  })
                }
              />
            </label>
          </div>
          <span className="field-hint">Lower thresholds catch more unknown tokens but add false positives. Entropy findings are medium confidence.</span>
        </fieldset>
      </div>

      <details className="collapsible" open={project.customRules.length > 0}>
        <summary>
          <span>
            Custom regex rules <Badge tone="neutral">{project.customRules.length}</Badge>
          </span>
          <span className="muted small">per project · browser + server gate</span>
        </summary>
        <div className="collapsible-body">
          {project.customRules.length > 0 ? (
            <ul className="rule-list">
              {project.customRules.map((rule) => (
                <li key={rule.id} className="rule-item">
                  <label className="checkbox" title="Enable rule">
                    <input type="checkbox" checked={rule.enabled} onChange={(event) => updateRule(rule.id, { enabled: event.target.checked })} />
                  </label>
                  <div className="rule-main">
                    <div className="rule-name">
                      <strong>{rule.name}</strong> <Badge tone="neutral">{rule.severity}</Badge>{' '}
                      <Badge tone="info">{rule.placeholderType}</Badge>
                    </div>
                    <code className="rule-pattern">
                      /{rule.pattern}/{rule.flags}
                    </code>
                  </div>
                  <button type="button" className="icon-btn" onClick={() => removeRule(rule.id)} title="Delete rule" aria-label={`Delete custom rule ${rule.name}`}>
                    <Icon name="trash" size={14} />
                  </button>
                </li>
              ))}
            </ul>
          ) : (
            <p className="muted small">No custom rules yet. Add a regex below and it is re-scanned in the worker and verified again by the server gate.</p>
          )}
          <form className="rule-form" onSubmit={addRule}>
            <div className="rule-form-row">
              <label className="field">
                <span className="field-label">Rule name</span>
                <input className="input" value={ruleName} onChange={(event) => setRuleName(event.target.value)} placeholder="Internal ticket id" maxLength={80} />
              </label>
              <label className="field grow">
                <span className="field-label">Regex pattern</span>
                <input
                  className="input mono"
                  value={rulePattern}
                  onChange={(event) => setRulePattern(event.target.value)}
                  placeholder="ACME-[A-Z0-9]{8}"
                  maxLength={300}
                  spellCheck={false}
                />
              </label>
              <label className="field width-70">
                <span className="field-label">Flags</span>
                <input className="input mono" value={ruleFlags} onChange={(event) => setRuleFlags(event.target.value)} maxLength={8} />
              </label>
            </div>
            <div className="rule-form-row">
              <label className="field">
                <span className="field-label">Severity</span>
                <select className="select" value={ruleSeverity} onChange={(event) => setRuleSeverity(event.target.value as Severity)}>
                  <option value="critical">critical</option>
                  <option value="high">high</option>
                  <option value="medium">medium</option>
                  <option value="low">low</option>
                </select>
              </label>
              <label className="field">
                <span className="field-label">Placeholder type</span>
                <input
                  className="input mono"
                  value={rulePlaceholder}
                  onChange={(event) => setRulePlaceholder(event.target.value)}
                  placeholder="TENANT_ID"
                  maxLength={32}
                />
              </label>
              <div className="rule-form-submit">
                <button type="submit" className="btn btn-primary">
                  <Icon name="plus" size={14} /> Add & re-scan
                </button>
              </div>
            </div>
            {ruleError ? (
              <div className="notice notice-danger compact" role="alert">
                {ruleError}
              </div>
            ) : null}
            <p className="fine-print">
              Nested quantifiers and backreferences are rejected in the browser and in the server gate. A custom rule applies to every string leaf,
              JSON path and log line scanned in this project.
            </p>
          </form>
        </div>
      </details>

      <details className="collapsible" open={project.allowlist.length > 0}>
        <summary>
          <span>
            Allowlist <Badge tone="neutral">{project.allowlist.length}</Badge>
          </span>
          <span className="muted small">stored as salted hashes only</span>
        </summary>
        <div className="collapsible-body">
          {project.allowlist.length === 0 ? (
            <p className="muted small">
              Mark a finding as a false positive to add its salted SHA-256 value hash here. Raw values are never stored in the project allowlist.
            </p>
          ) : (
            <ul className="allowlist">
              {project.allowlist.map((entry) => (
                <li key={`${entry.ruleId}:${entry.valueHash}`}>
                  <div>
                    <strong>{entry.label}</strong>
                    <div className="mono small muted">
                      {entry.ruleId} · sha256:{entry.valueHash.slice(0, 12)}…
                    </div>
                  </div>
                  <button
                    type="button"
                    className="icon-btn"
                    onClick={() => removeAllowlist(entry.valueHash)}
                    title="Remove allowlist entry"
                    aria-label={`Remove allowlist entry ${entry.label}`}
                  >
                    <Icon name="trash" size={14} />
                  </button>
                </li>
              ))}
            </ul>
          )}
        </div>
      </details>
    </Panel>
  )
}

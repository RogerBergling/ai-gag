import type { PublicModel } from '../lib/ai/types.ts'
import { formatCompactTokens, formatCost, formatNumber, formatTimestamp } from '../lib/format.ts'
import { Badge, Panel, Spinner } from './ui.tsx'
import { Icon } from './Icon.tsx'

export function ModelPanel({
  models,
  selectedModel,
  onSelect,
  defaultModel,
  loading,
  error,
  onRefresh,
  demo,
  aiMode,
  disabledReason,
}: {
  models: PublicModel[]
  selectedModel: string
  onSelect: (id: string) => void
  defaultModel: string
  loading: boolean
  error: string | null
  onRefresh: () => void
  demo: boolean
  aiMode: 'demo' | 'live' | 'disabled'
  disabledReason: string | null
}) {
  const selected = models.find((model) => model.id === selectedModel) ?? null
  const featured = models.filter((model) => model.go.featured).slice(0, 6)

  return (
    <Panel
      title="Model gateway"
      subtitle="OpenCode Go catalog with live descriptions, limits, cost and privacy signals."
      icon="sparkles"
      actions={
        <div className="row gap-8">
          {demo ? <Badge tone="accent">demo catalog</Badge> : null}
          <button type="button" className="btn btn-ghost btn-sm" onClick={onRefresh} disabled={loading || aiMode === 'disabled'}>
            <Icon name="refresh" size={14} /> Refresh
          </button>
        </div>
      }
    >
      {aiMode === 'disabled' ? (
        <div className="notice notice-warn">
          <strong>AI sending is disabled.</strong> {disabledReason ?? 'Set AI_ENABLED=true and configure the OpenCode server to enable it.'}{' '}
          Scanning, review, redaction, preview and download still work locally.
        </div>
      ) : null}

      {error ? (
        <div className="notice notice-danger" role="alert">
          <strong>Could not load the model catalog.</strong> {error}
        </div>
      ) : null}

      {loading && models.length === 0 ? (
        <Spinner label="Loading the live Go model catalog…" />
      ) : models.length > 0 ? (
        <>
          <div className="model-picker-row">
            <label className="field grow">
              <span className="field-label">Choose a model</span>
              <select
                className="select model-select"
                value={selected?.id ?? ''}
                onChange={(event) => onSelect(event.target.value)}
                aria-label="Choose AI model"
              >
                {models.map((model) => (
                  <option key={model.id} value={model.id}>
                    {model.name}
                    {model.id === defaultModel ? ' · default' : ''}
                    {model.go.zdr ? ' · ZDR' : ''}
                    {model.go.training ? ' · trains on data' : ''}
                  </option>
                ))}
              </select>
            </label>
            {featured.length > 0 ? (
              <div className="featured-models" aria-label="Featured models">
                {featured.map((model) => (
                  <button
                    key={model.id}
                    type="button"
                    className={`chip chip-button ${model.id === selected?.id ? 'chip-active' : ''}`}
                    onClick={() => onSelect(model.id)}
                    title={model.description || model.name}
                  >
                    {model.name}
                  </button>
                ))}
              </div>
            ) : null}
          </div>

          {selected ? (
            <div className="model-detail">
              <div className="model-detail-head">
                <div>
                  <h3 className="model-name">
                    {selected.name}{' '}
                    {selected.default ? <Badge tone="accent">default</Badge> : null}{' '}
                    {selected.openWeights ? <Badge tone="info">open weights</Badge> : null}
                  </h3>
                  <p className="model-description">{selected.description || 'No description provided by the catalog.'}</p>
                </div>
                <div className="model-id mono" title={`OpenCode model reference: ${selected.openCodeModel}`}>
                  {selected.openCodeModel}
                </div>
              </div>

              <div className="model-badges">
                <Badge tone={selected.capabilities.tools ? 'good' : 'neutral'}>tools: {selected.capabilities.tools ? 'yes' : 'no'}</Badge>
                <Badge tone={selected.capabilities.reasoning ? 'good' : 'neutral'}>
                  reasoning: {selected.capabilities.reasoning ? selected.capabilities.reasoningEffort.join('/') || 'yes' : 'no'}
                </Badge>
                <Badge tone={selected.capabilities.structuredOutput ? 'good' : 'neutral'}>
                  structured output: {selected.capabilities.structuredOutput ? 'yes' : 'no'}
                </Badge>
                <Badge tone="neutral">input: {selected.modalities.input.join(', ')}</Badge>
                <Badge tone="neutral">output: {selected.modalities.output.join(', ')}</Badge>
                <Badge
                  tone={selected.go.training === false ? 'good' : selected.go.training === true ? 'warn' : 'neutral'}
                  title={
                    selected.go.training === null
                      ? 'Not reported by the live catalog'
                      : selected.go.training
                        ? 'The provider may train on request data.'
                        : 'The catalog reports that request data is not used for training.'
                  }
                >
                  trains on data: {selected.go.training === null ? 'n/a' : selected.go.training ? 'yes' : 'no'}
                </Badge>
                <Badge
                  tone={selected.go.zdr === true ? 'good' : selected.go.zdr === false ? 'warn' : 'neutral'}
                  title={
                    selected.go.zdr === null
                      ? 'Not reported by the live catalog'
                      : selected.go.zdr
                        ? 'Zero data retention is reported.'
                        : 'Zero data retention is not offered.'
                  }
                >
                  ZDR: {selected.go.zdr === null ? 'n/a' : selected.go.zdr ? 'yes' : 'no'}
                </Badge>
                <Badge tone={selected.go.limitedRegions ? 'warn' : 'neutral'}>
                  regions: {selected.go.limitedRegions ? 'restricted' : 'global'}
                </Badge>
              </div>

              <div className="metric-grid model-metrics">
                <div className="metric">
                  <span className="metric-label">Context window</span>
                  <span className="metric-value">{formatCompactTokens(selected.limit.context)}</span>
                  <span className="metric-sub">{selected.limit.context ? `${formatNumber(selected.limit.context)} tokens` : 'not reported'}</span>
                </div>
                <div className="metric">
                  <span className="metric-label">Max output</span>
                  <span className="metric-value">{formatCompactTokens(selected.limit.output)}</span>
                  <span className="metric-sub">{selected.limit.output ? `${formatNumber(selected.limit.output)} tokens` : 'not reported'}</span>
                </div>
                <div className="metric">
                  <span className="metric-label">Input / 1M</span>
                  <span className="metric-value">{formatCost(selected.cost.input)}</span>
                  <span className="metric-sub">cache read {formatCost(selected.cost.cacheRead)}</span>
                </div>
                <div className="metric">
                  <span className="metric-label">Output / 1M</span>
                  <span className="metric-value">{formatCost(selected.cost.output)}</span>
                  <span className="metric-sub">cache write {formatCost(selected.cost.cacheWrite)}</span>
                </div>
                <div className="metric">
                  <span className="metric-label">Go monthly usage</span>
                  <span className="metric-value">
                    {selected.go.monthlyUsage ? formatCost(selected.go.monthlyUsage.go) : '—'}
                  </span>
                  <span className="metric-sub">
                    Go Plus {selected.go.monthlyUsage ? formatCost(selected.go.monthlyUsage.goPlus) : '—'} · Teams{' '}
                    {selected.go.monthlyUsage ? formatCost(selected.go.monthlyUsage.goTeams) : '—'}
                  </span>
                </div>
                <div className="metric">
                  <span className="metric-label">Catalog family</span>
                  <span className="metric-value metric-value-small">{selected.family || '—'}</span>
                  <span className="metric-sub">OpenCode Go · prices live, per 1M tokens</span>
                </div>
              </div>

              {selected.go.training || selected.go.zdr === false ? (
                <div className="notice notice-warn compact">
                  <strong>Privacy check:</strong> this model is flagged as {selected.go.training ? 'training on data' : 'not ZDR'} in the live catalog.
                  Only send the approved sanitized payload if that matches your data policy.{' '}
                  <a href="https://opencode.ai/console/go#privacy" target="_blank" rel="noreferrer noopener">
                    Privacy details <Icon name="external" size={12} />
                  </a>
                </div>
              ) : null}
            </div>
          ) : null}
          <p className="fine-print">
            Catalog fetched live from the Go models endpoint{models.length ? ` · ${models.length} chat models` : ''}. Cost is per 1M tokens and may include
            time-of-day multipliers; Go limits reset monthly, with 5-hour and weekly caps. {demo ? 'Demo values are fictional.' : ''}
            {selected ? ` · selected ${selected.name}` : ''}{' '}
            <span className="mono" title="Catalog availability is controlled by your Go subscription">
              {selected?.go.monthlyUsage ? 'Go allowance shown per plan' : 'Go allowance unavailable'}
            </span>
          </p>
        </>
      ) : !loading && aiMode !== 'disabled' ? (
        <p className="muted">No chat models were returned by the catalog.</p>
      ) : null}
      {!demo && selected ? (
        <p className="fine-print">Fetched {formatTimestamp(new Date().toISOString())} · refresh for live price changes.</p>
      ) : null}
    </Panel>
  )
}

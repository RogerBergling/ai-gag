import type { UsageResponse } from '../lib/ai/types.ts'
import { formatTimestamp } from '../lib/format.ts'
import { Panel, ProgressBar, Spinner } from './ui.tsx'
import { Icon } from './Icon.tsx'

function Meter({ label, meter, hint }: { label: string; meter: { status: string; percent: number; resetsAt: string }; hint: string }) {
  return (
    <div className="meter">
      <div className="meter-head">
        <span className="meter-label">{label}</span>
        <span className={`meter-value ${meter.status !== 'ok' || meter.percent >= 100 ? 'danger-text' : ''}`}>
          {meter.percent}% <span className="muted-small">{meter.status}</span>
        </span>
      </div>
      <ProgressBar percent={meter.percent} label={`${label} usage`} />
      <div className="meter-foot">
        <span>{hint}</span>
        <span title={meter.resetsAt}>resets {formatTimestamp(meter.resetsAt)}</span>
      </div>
    </div>
  )
}

export function UsagePanel({
  usage,
  loading,
  error,
  onRefresh,
  demo,
  aiMode,
}: {
  usage: UsageResponse | null
  loading: boolean
  error: string | null
  onRefresh: () => void
  demo: boolean
  aiMode: 'demo' | 'live' | 'disabled'
}) {
  return (
    <Panel
      title="Go usage limits"
      subtitle="5-hour, weekly and monthly subscription meters."
      icon="clock"
      actions={
        <button type="button" className="btn btn-ghost btn-sm" onClick={onRefresh} disabled={loading || aiMode === 'disabled'}>
          <Icon name="refresh" size={14} />
        </button>
      }
    >
      {demo ? (
        <div className="notice notice-accent compact">
          Demo usage values are fictional and fetched without any network request.
        </div>
      ) : null}
      {loading && !usage ? <Spinner label="Checking Go usage…" /> : null}
      {error ? <div className="notice notice-warn compact">{error}</div> : null}
      {usage?.usage ? (
        <div className="meters">
          <Meter label="5-hour rolling" meter={usage.usage.rolling} hint="20% of monthly allowance" />
          <Meter label="Weekly" meter={usage.usage.weekly} hint="resets Monday 00:00 UTC" />
          <Meter label="Monthly" meter={usage.usage.monthly} hint="billing-cycle allowance" />
        </div>
      ) : !loading && aiMode !== 'disabled' ? (
        <p className="muted small">
          {usage?.error ?? (usage?.configured === false ? 'Usage is hidden until OPENCODE_API_KEY is configured server-side.' : 'Usage is unavailable right now.')}
        </p>
      ) : aiMode === 'disabled' ? (
        <p className="muted small">Go usage appears when live AI is configured.</p>
      ) : null}
    </Panel>
  )
}

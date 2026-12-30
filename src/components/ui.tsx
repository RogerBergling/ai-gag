import type { ReactNode } from 'react'
import { Icon, type IconName } from './Icon.tsx'

export function Badge({
  children,
  tone = 'neutral',
  title,
}: {
  children: ReactNode
  tone?: 'neutral' | 'accent' | 'good' | 'warn' | 'danger' | 'info'
  title?: string
}) {
  return (
    <span className={`badge badge-${tone}`} title={title}>
      {children}
    </span>
  )
}

export function Panel({
  title,
  subtitle,
  icon,
  actions,
  children,
  className = '',
  id,
}: {
  title: string
  subtitle?: string
  icon?: IconName
  actions?: ReactNode
  children: ReactNode
  className?: string
  id?: string
}) {
  return (
    <section className={`panel ${className}`} id={id} aria-label={title}>
      <header className="panel-head">
        <div className="panel-title-wrap">
          {icon ? (
            <span className="panel-icon" aria-hidden="true">
              <Icon name={icon} size={18} />
            </span>
          ) : null}
          <div>
            <h2 className="panel-title">{title}</h2>
            {subtitle ? <p className="panel-subtitle">{subtitle}</p> : null}
          </div>
        </div>
        {actions ? <div className="panel-actions">{actions}</div> : null}
      </header>
      <div className="panel-body">{children}</div>
    </section>
  )
}

export function Spinner({ label }: { label?: string }) {
  return (
    <span className="spinner-wrap" role="status" aria-live="polite">
      <span className="spinner" aria-hidden="true" />
      {label ? <span>{label}</span> : null}
    </span>
  )
}

export function ProgressBar({ percent, label }: { percent: number; label?: string }) {
  const bounded = Math.max(0, Math.min(100, Math.round(percent)))
  return (
    <div className="progress" role="progressbar" aria-valuemin={0} aria-valuemax={100} aria-valuenow={bounded} aria-label={label ?? 'Progress'}>
      <div className="progress-fill" style={{ width: `${bounded}%` }} />
    </div>
  )
}

export function noticeClass(tone: 'info' | 'warn' | 'danger' | 'good' | 'neutral' = 'info'): string {
  return `notice notice-${tone}`
}

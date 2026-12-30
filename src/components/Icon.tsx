export type IconName =
  | 'shield'
  | 'upload'
  | 'sparkles'
  | 'history'
  | 'check'
  | 'x'
  | 'send'
  | 'download'
  | 'copy'
  | 'trash'
  | 'plus'
  | 'alert'
  | 'edit'
  | 'refresh'
  | 'lock'
  | 'file'
  | 'clock'
  | 'key'
  | 'chevron'
  | 'eye'
  | 'filter'
  | 'list'
  | 'external'

const PATHS: Record<IconName, string> = {
  shield: 'M12 3 4.5 6v5.4c0 4.4 3 8.4 7.5 9.6 4.5-1.2 7.5-5.2 7.5-9.6V6L12 3Z',
  upload: 'M12 16V4m0 0L7.5 8.5M12 4l4.5 4.5M4 16.5v2A1.5 1.5 0 0 0 5.5 20h13a1.5 1.5 0 0 0 1.5-1.5v-2',
  sparkles: 'm12 3 1.7 4.6L18 9.3l-4.3 1.7L12 15.6l-1.7-4.6L6 9.3l4.3-1.7L12 3Zm6.5 9 .9 2.3 2.1.9-2.1.9-.9 2.3-.9-2.3-2.1-.9 2.1-.9.9-2.3ZM5 15l.7 1.8 1.8.7-1.8.7L5 20l-.7-1.8-1.8-.7 1.8-.7L5 15Z',
  history: 'M4 12a8 8 0 1 0 2.3-5.6L4 8.7M4 4v4.7h4.7M12 8v4.5l3 1.8',
  check: 'm5 12.5 4.2 4.2L19 7',
  x: 'M6 6l12 12M18 6 6 18',
  send: 'M4 12 20 4l-4.5 16-4-6.5L4 12Zm7.5 1.5L20 4',
  download: 'M12 4v11m0 0-4-4m4 4 4-4M5 20h14',
  copy: 'M9 9h9.5A1.5 1.5 0 0 1 20 10.5V19a1.5 1.5 0 0 1-1.5 1.5H9A1.5 1.5 0 0 1 7.5 19v-8.5A1.5 1.5 0 0 1 9 9Zm-2.5 6H5A1.5 1.5 0 0 1 3.5 13.5v-9A1.5 1.5 0 0 1 5 3h8.5A1.5 1.5 0 0 1 15 4.5V6',
  trash: 'M5 7h14M9 7V4.5h6V7m-8 0 .8 12a1.5 1.5 0 0 0 1.5 1.4h5.4a1.5 1.5 0 0 0 1.5-1.4L17 7M10 11v6m4-6v6',
  plus: 'M12 5v14M5 12h14',
  alert: 'M12 4 2.8 20h18.4L12 4Zm0 6v4.5m0 2.8v.2',
  edit: 'm4 20 4.2-1 10.4-10.4a1.8 1.8 0 0 0 0-2.5l-.7-.7a1.8 1.8 0 0 0-2.5 0L5 15.8 4 20Zm9.6-12.9 3.3 3.3',
  refresh: 'M20 12a8 8 0 1 1-2.3-5.6M20 4v4.7h-4.7',
  lock: 'M6.5 10.5V8a5.5 5.5 0 0 1 11 0v2.5M5.5 10.5h13A1.5 1.5 0 0 1 20 12v7a1.5 1.5 0 0 1-1.5 1.5h-13A1.5 1.5 0 0 1 4 19v-7a1.5 1.5 0 0 1 1.5-1.5ZM12 14.5v2.5',
  file: 'M6 3.5h7l5 5v12H6v-17Zm7 0v5h5',
  clock: 'M12 21a9 9 0 1 0 0-18 9 9 0 0 0 0 18Zm0-13v4.5l3 1.8',
  key: 'M14.5 9.5a4.5 4.5 0 1 0-4.2 4.5L8 16.3V19H5.5v2.5H3v-3.6l6.3-6.3a4.5 4.5 0 0 1 5.2-2.1ZM15 8.5h.1',
  chevron: 'm6 9 6 6 6-6',
  eye: 'M2.5 12s3.5-6 9.5-6 9.5 6 9.5 6-3.5 6-9.5 6-9.5-6-9.5-6Zm9.5 2.5a2.5 2.5 0 1 0 0-5 2.5 2.5 0 0 0 0 5Z',
  filter: 'M4 5h16l-6.2 7.2V19l-3.6 1.5v-8.3L4 5Z',
  list: 'M8 6h12M8 12h12M8 18h12M4 6h.01M4 12h.01M4 18h.01',
  external: 'M14 4h6v6m0-6-9 9M18 13v5.5a1.5 1.5 0 0 1-1.5 1.5h-11A1.5 1.5 0 0 1 4 18.5v-11A1.5 1.5 0 0 1 5.5 6H11',
}

export function Icon({ name, size = 16, className }: { name: IconName; size?: number; className?: string }) {
  return (
    <svg
      className={className}
      width={size}
      height={size}
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth="1.8"
      strokeLinecap="round"
      strokeLinejoin="round"
      aria-hidden="true"
      focusable="false"
    >
      <path d={PATHS[name]} />
    </svg>
  )
}

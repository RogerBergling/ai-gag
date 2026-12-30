import type { DiffRow } from './types.ts'

const MAX_DIFF_LINES = 1500

function splitLines(text: string): string[] {
  const lines = text.split(/\r?\n/)
  if (lines.length > 0 && lines[lines.length - 1] === '') lines.pop()
  return lines
}

export function buildSideBySideDiff(leftText: string, rightText: string): {
  rows: DiffRow[]
  truncated: boolean
} {
  const left = splitLines(leftText)
  const right = splitLines(rightText)
  const max = Math.min(MAX_DIFF_LINES, left.length, right.length)
  const truncated = left.length > MAX_DIFF_LINES || right.length > MAX_DIFF_LINES

  if (left.length === 0 && right.length === 0) {
    return { rows: [], truncated: false }
  }

  // Fast path for identical files.
  if (leftText === rightText) {
    const rows: DiffRow[] = []
    const limit = Math.min(Math.max(left.length, 1), MAX_DIFF_LINES)
    for (let index = 0; index < limit; index += 1) {
      rows.push({ leftNo: index + 1, left: left[index] ?? '', rightNo: index + 1, right: right[index] ?? '', changed: false })
    }
    return { rows, truncated }
  }

  const leftSlice = left.slice(0, max)
  const rightSlice = right.slice(0, max)
  const n = leftSlice.length
  const m = rightSlice.length
  const rows: DiffRow[] = []

  // LCS table is bounded to 1500 * 1500 = 2.25M cells; acceptable in a worker.
  if (n * m <= 2_250_000 && (n > 0 || m > 0)) {
    const dp = new Uint16Array((n + 1) * (m + 1))
    const width = m + 1
    for (let i = n - 1; i >= 0; i -= 1) {
      for (let j = m - 1; j >= 0; j -= 1) {
        dp[i * width + j] =
          leftSlice[i] === rightSlice[j]
            ? (dp[(i + 1) * width + (j + 1)] ?? 0) + 1
            : Math.max(dp[(i + 1) * width + j] ?? 0, dp[i * width + (j + 1)] ?? 0)
      }
    }
    let i = 0
    let j = 0
    while (i < n && j < m) {
      if (leftSlice[i] === rightSlice[j]) {
        rows.push({ leftNo: i + 1, left: leftSlice[i] ?? '', rightNo: j + 1, right: rightSlice[j] ?? '', changed: false })
        i += 1
        j += 1
      } else if ((dp[(i + 1) * width + j] ?? 0) >= (dp[i * width + (j + 1)] ?? 0)) {
        rows.push({ leftNo: i + 1, left: leftSlice[i] ?? '', rightNo: null, right: null, changed: true })
        i += 1
      } else {
        rows.push({ leftNo: null, left: null, rightNo: j + 1, right: rightSlice[j] ?? '', changed: true })
        j += 1
      }
    }
    while (i < n) {
      rows.push({ leftNo: i + 1, left: leftSlice[i] ?? '', rightNo: null, right: null, changed: true })
      i += 1
    }
    while (j < m) {
      rows.push({ leftNo: null, left: null, rightNo: j + 1, right: rightSlice[j] ?? '', changed: true })
      j += 1
    }
  } else {
    const count = Math.max(n, m)
    for (let index = 0; index < count; index += 1) {
      const leftLine = left[index]
      const rightLine = right[index]
      rows.push({
        leftNo: leftLine !== undefined ? index + 1 : null,
        left: leftLine ?? null,
        rightNo: rightLine !== undefined ? index + 1 : null,
        right: rightLine ?? null,
        changed: leftLine !== rightLine,
      })
    }
  }

  if (left.length > max || right.length > max) {
    const remainingLeft = left.slice(max)
    const remainingRight = right.slice(max)
    const count = Math.max(remainingLeft.length, remainingRight.length)
    for (let offset = 0; offset < Math.min(count, MAX_DIFF_LINES - rows.length); offset += 1) {
      rows.push({
        leftNo: offset < remainingLeft.length ? max + offset + 1 : null,
        left: remainingLeft[offset] ?? null,
        rightNo: offset < remainingRight.length ? max + offset + 1 : null,
        right: remainingRight[offset] ?? null,
        changed: true,
      })
    }
  }

  return { rows, truncated }
}

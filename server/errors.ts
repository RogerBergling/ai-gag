export class HttpError extends Error {
  readonly status: number
  readonly code: string
  readonly extra: Record<string, unknown> | undefined

  constructor(status: number, code: string, message: string, extra?: Record<string, unknown>) {
    super(message)
    this.name = 'HttpError'
    this.status = status
    this.code = code
    this.extra = extra
  }
}

export class OpenCodeError extends HttpError {
  constructor(status: number, code: string, message: string) {
    super(status, code, message)
    this.name = 'OpenCodeError'
  }
}

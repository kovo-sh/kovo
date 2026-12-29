import type { ReproductionSteps } from '../../src/shared/finding-reproduction.ts'

export const SESSION: string

interface Sent {
  readonly form?: Readonly<Record<string, string>>
  /** Sent as `multipart/form-data`. */
  readonly parts?: Readonly<Record<string, string>>
  readonly json?: unknown
  readonly answer?: string
  readonly status?: number
  readonly headers?: Readonly<Record<string, string>>
}

export function repeatableRun(t: { after(done: () => void): void }): Promise<{
  /** `op`: `GET /path?query`. Returns the id of the recorded request. */
  readonly send: (op: string, given?: Sent) => string
  readonly confirm: (exchangeIds: readonly string[], title?: string) => { readonly id: string }
  readonly judge: (exchangeIds: readonly string[], violationCase: string) => { readonly id: string }
  readonly reproductionOf: (findingId: string) => ReproductionSteps
}>

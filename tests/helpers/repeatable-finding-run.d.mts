import type { ActionContext } from '../../src/server/app/action-context.ts'
import type { Run, Store } from '../../src/server/store.ts'
import type { WireExchange } from '../../src/server/verify/exchange-recorder.ts'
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

export function repeatableRun(
  t: { after(done: () => void): void },
  origin?: string,
): Promise<{
  readonly store: Store
  readonly run: Run
  readonly context: ActionContext
  readonly record: (exchange: WireExchange) => string
  /** `op`: `GET /path?query`. Returns the id of the recorded request. */
  readonly send: (op: string, given?: Sent) => string
  readonly confirm: (exchangeIds: readonly string[], title?: string) => { readonly id: string }
  readonly judge: (exchangeIds: readonly string[], violationCase: string) => { readonly id: string }
  readonly reproductionOf: (findingId: string) => ReproductionSteps
}>

/** Every text about the findings `ids` that leaves the server, by the way it takes. */
export function everyWayOut(
  t: { after(done: () => void): void },
  run: Awaited<ReturnType<typeof repeatableRun>>,
  ids: readonly string[],
): Promise<Readonly<Record<string, string>>>

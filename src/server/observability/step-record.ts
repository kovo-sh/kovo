/** What every run timeline record shares: how it is written, how a step's error is described, and its read states. */
import { z } from 'zod'

export interface RunTimelineSink {
  event(runId: string, kind: string, message: string, detail: Record<string, unknown>): unknown
}

/** One stored run event, as the store returns it. */
export interface RunTimelineEvent {
  readonly kind: string
  readonly detail: unknown
}

export const stepErrorSchema = z.strictObject({
  name: z.string(),
  code: z.string().nullable(),
  message: z.string(),
})
export type StepError = z.infer<typeof stepErrorSchema>

export const TEXT_WITHHELD = '[text withheld: it could not be redacted]'

export function describeError(error: unknown, scrub: (text: string) => string): StepError {
  const code = error instanceof Error && 'code' in error ? error.code : null
  let message: string
  try {
    message = scrub(error instanceof Error ? error.message : String(error))
  } catch {
    message = '[error text withheld: it could not be redacted]'
  }
  return {
    name: error instanceof Error ? error.name : 'NonErrorThrown',
    code: typeof code === 'string' ? code : null,
    message,
  }
}

export type AtomicState =
  | { readonly kind: 'running' }
  | { readonly kind: 'succeeded'; readonly durationMs: number }
  | { readonly kind: 'failed'; readonly durationMs: number; readonly error: StepError }
  | { readonly kind: 'did_not_finish'; readonly label: 'did not finish' }

export type NotRecorded = {
  readonly kind: 'not_recorded'
  readonly label: 'not recorded for this run'
}
export const NOT_RECORDED: NotRecorded = {
  kind: 'not_recorded',
  label: 'not recorded for this run',
}

/** `value` with `clean` applied to every text in it. A `kind` is a schema's own word, never recorded text. */
export function cleanTexts<T>(value: T, clean: (text: string) => string): T
export function cleanTexts(value: unknown, clean: (text: string) => string): unknown {
  if (typeof value === 'string') return clean(value)
  if (Array.isArray(value)) return value.map(item => cleanTexts<unknown>(item, clean))
  if (typeof value !== 'object' || value === null) return value
  return Object.fromEntries(
    Object.entries(value).map(([key, item]) => [
      key,
      key === 'kind' ? item : cleanTexts<unknown>(item, clean),
    ]),
  )
}

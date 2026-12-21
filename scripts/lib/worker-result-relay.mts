/**
 * worker-exec's RESULT relay read (kovo-dispatch.mjs `runWorkerExec`): the worker's untruncated final result comes
 * from its returned text (codex) or its stream-json log. A log the host cannot read (EACCES, EISDIR, ENOENT) is a
 * host infra fault, never "the worker left no result": a missing RESULT marker reads downstream as worker blame
 * (`no-result-text`, `empty-unexpected`), so the fault is its own state and the job exits INFRA_FAULT_EXIT.
 */
import { readFileSync } from 'node:fs'

export const RESULT_LOG_UNREADABLE = 'RESULT_LOG_UNREADABLE'

export type WorkerResultRead =
  | { readonly kind: 'text'; readonly text: string }
  | { readonly kind: 'none' }
  | { readonly kind: 'infra_fault'; readonly detail: string }

/** `extractFinal`: the log's final result text (kovo-dispatch-results.mjs `extractFinalResult`), else null. */
export function readWorkerResult(
  res: { readonly text?: string | null; readonly logPath?: string | null },
  extractFinal: (log: string) => string | null,
): WorkerResultRead {
  if (res.text) return { kind: 'text', text: res.text }
  if (!res.logPath) return { kind: 'none' }
  let log: string
  try {
    log = readFileSync(res.logPath, 'utf8')
  } catch (err) {
    const e = err as NodeJS.ErrnoException
    return { kind: 'infra_fault', detail: `${e.code ?? 'unknown'} ${res.logPath}: ${e.message}` }
  }
  const text = extractFinal(log)
  return text ? { kind: 'text', text } : { kind: 'none' }
}

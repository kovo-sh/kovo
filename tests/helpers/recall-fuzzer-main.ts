/**
 * `scripts/c103-recall-killer-fuzzer.mts` `main(argv, io)` behind a structured-clone boundary, so a test can run it
 * on a `ModuleWorkerPool` thread. A worker owns its own `process.env` copy, so each run's seam pool (which points
 * `KOVO_STATE_DIR` / `KOVO_DATA_DIR` at its own scratch store) never races another run's.
 */
import { main } from '../../scripts/c103-recall-killer-fuzzer.mts'

export interface FuzzerMainRequest {
  readonly argv: readonly string[]
  readonly env: Readonly<Record<string, string | undefined>>
}

export interface FuzzerMainResult {
  readonly status: number
  readonly stdout: string
  readonly stderr: string
}

/** One `main` run with its stdout / stderr captured verbatim. */
export async function runFuzzerMain(req: FuzzerMainRequest): Promise<FuzzerMainResult> {
  let stdout = ''
  let stderr = ''
  const status = await main(req.argv, {
    stdout: chunk => (stdout += chunk),
    stderr: chunk => (stderr += chunk),
    env: req.env,
  })
  return { status, stdout, stderr }
}

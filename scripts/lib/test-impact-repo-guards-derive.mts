/**
 * Fault-isolated cold derivation for `repoGuardTests` (split out of `test-impact-repo-guards.mts`).
 *
 * The parent stays synchronous: it spawns the analyzer module as a `--derive <request.json>` child, which fans the
 * stale tests out over `lanes` worker threads. Each worker reports every test as it starts and as it ends, so a
 * worker that dies mid-test (heap exhaustion, a crash) charges exactly the test it was on: that test's derivation is
 * `failed` with the worker's own error, and a fresh worker resumes the rest of its slice. An analysis that throws is
 * caught inside the worker for that test alone. One bad test can never cost the scan; a worker that dies before it
 * starts any test is an infrastructure failure and rejects the whole derive (fail fast, never a silent opaque set).
 */
import { spawnSync, type SpawnSyncReturns } from 'node:child_process'
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { Worker } from 'node:worker_threads'

/** One test's derivation: its analysis, or why it could not be analyzed (the test then stays a repo-wide guard). */
export type Derivation<E> =
  | { readonly kind: 'entry'; readonly entry: E }
  | { readonly kind: 'failed'; readonly reason: string }

/** What a derive worker posts: before analyzing a test, and with its result. */
export type DeriveProgress<E> =
  | { readonly kind: 'start'; readonly test: string }
  | { readonly kind: 'done'; readonly test: string; readonly derivation: Derivation<E> }

const DERIVE_KIND = 'kovo-repo-guards-derive'
export type DeriveRequest = {
  readonly kind: typeof DERIVE_KIND
  readonly root: string
  readonly tests: readonly string[]
  /** Worker threads the derive child may start (the gate's fast-test job count). */
  readonly lanes: number
}

export const isDeriveRequest = (v: unknown): v is DeriveRequest =>
  typeof v === 'object' && v !== null && (v as { kind?: unknown }).kind === DERIVE_KIND

type ProcEnv = Readonly<Record<string, string | undefined>>
type Derived<E> = Record<string, Derivation<E>>

/** One worker over `tests`, until it exits: the derivations it finished, the test it was on, and how it ended. */
function runWorker<E>(
  script: URL,
  req: DeriveRequest,
  out: Derived<E>,
): Promise<{ readonly inFlight: string | undefined; readonly ended: string | undefined }> {
  return new Promise(resolve => {
    const worker = new Worker(script, { workerData: req })
    let inFlight: string | undefined
    let error: string | undefined
    worker.on('message', (m: DeriveProgress<E>) => {
      if (m.kind === 'start') inFlight = m.test
      else {
        out[m.test] = m.derivation
        inFlight = undefined
      }
    })
    worker.once('error', err => (error = err instanceof Error ? err.message : String(err)))
    worker.once('exit', code =>
      resolve({ inFlight, ended: error ?? (code === 0 ? undefined : `exited ${code}`) }),
    )
  })
}

/** One contiguous slice: a dead worker fails the test it was on, and a fresh worker resumes after it. */
async function deriveSlice<E>(script: URL, req: DeriveRequest): Promise<Derived<E>> {
  const out: Derived<E> = {}
  let rest = req.tests
  while (rest.length > 0) {
    const { inFlight, ended } = await runWorker(script, { ...req, tests: rest }, out)
    const pending = rest.filter(t => !(t in out))
    if (pending.length === 0) break
    if (inFlight === undefined)
      throw new Error(
        `test-impact-repo-guards: derive worker ${ended ?? 'exited 0'} before starting ${pending[0]}`,
      )
    out[inFlight] = { kind: 'failed', reason: `derive worker ${ended ?? 'exited 0'}` }
    rest = pending.filter(t => t !== inFlight)
  }
  return out
}

/**
 * `req.lanes` worker threads, each deriving a contiguous slice of the sorted tests (a cold scan is parse-bound, and
 * neighbouring test names tend to share helper modules a worker then parses once).
 */
export async function deriveWithWorkers<E>(script: URL, req: DeriveRequest): Promise<Derived<E>> {
  const lanes = Math.max(1, Math.min(req.lanes, req.tests.length))
  const per = Math.ceil(req.tests.length / lanes)
  const slices = Array.from({ length: lanes }, (_, i) =>
    req.tests.slice(i * per, (i + 1) * per),
  ).filter(slice => slice.length > 0)
  const parts = await Promise.all(slices.map(tests => deriveSlice<E>(script, { ...req, tests })))
  return Object.assign({}, ...parts) as Derived<E>
}

/** Why a `--derive` child failed: its exit status or signal, any spawn error, and its stderr. */
const deriveFailure = (r: SpawnSyncReturns<string>): string =>
  `test-impact-repo-guards --derive failed: ${r.signal ? `signal ${r.signal}` : `exit ${r.status}`}` +
  (r.error ? `; spawn error: ${r.error.message}` : '') +
  `; stderr: ${r.stderr?.trimEnd() || '(empty)'}`

/**
 * Cold derivation in a `script --derive` child process (worker-thread fan-out) so `repoGuardTests` stays synchronous.
 * The request travels in a temp file, never stdin: a child that exits before reading a piped request leaves the
 * parent with a bare EPIPE and loses the child's exit status and stderr.
 */
export function deriveOutOfProcess<E>(
  script: URL,
  root: string,
  tests: readonly string[],
  lanes: number,
  env: ProcEnv,
): Derived<E> {
  const childEnv = { ...env }
  delete childEnv.NODE_TEST_CONTEXT // a child of `node --test` would otherwise report to the parent runner
  const dir = mkdtempSync(join(tmpdir(), 'kovo-repo-guards-derive-'))
  try {
    const request = join(dir, 'request.json')
    writeFileSync(
      request,
      JSON.stringify({ kind: DERIVE_KIND, root, tests, lanes } satisfies DeriveRequest),
    )
    const r = spawnSync(process.execPath, [fileURLToPath(script), '--derive', request], {
      env: childEnv,
      stdio: ['ignore', 'pipe', 'pipe'],
      encoding: 'utf8',
      maxBuffer: Number.POSITIVE_INFINITY,
    })
    if (r.error || r.status !== 0) throw new Error(deriveFailure(r))
    return JSON.parse(r.stdout) as Derived<E>
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
}

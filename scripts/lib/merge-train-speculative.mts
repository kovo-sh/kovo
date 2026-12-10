/**
 * Speculative (pipelined) merge-train batches for `runQueuedBatch()` in scripts/merge-batch.mjs (GitHub merge
 * queue / Zuul style, depth 2: at most the head candidate and one speculative candidate are in flight).
 *
 * While head batch N gates on its candidate C_N = <base> + N (the first full-group gate of N's merge-batch pass),
 * tickets that become claimable are claimed as batch N+1, and C_{N+1} = C_N + N+1 gates in parallel through the
 * same gate placement as the head (remote / sharded pool picks; the merge-gate leases held by N's gate steer it
 * to another node, so the pipeline depth comes from the available gate nodes, not from a count).
 *
 * Landing stays strictly ordered and CAS-guarded:
 *   - N runs its normal merge-batch pass (R3-05 kernel review, MAIN_RED classifier, bisect, CAS fast-forward,
 *     push) exactly as a non-speculative cycle.
 *   - N+1 becomes the next head ONLY when <base> is exactly C_N afterwards and `main-red.lock` is absent. Its own
 *     normal merge-batch pass (R3-05 + MAIN_RED again, CAS fast-forward from C_N) reuses the speculative verdict
 *     only for a gate on exactly base C_N with the identical tree; any other gate (base moved, group changed,
 *     bisect half, unavailable speculative gate) runs fresh.
 *   - Otherwise the speculative result is discarded and N+1's claims are released without charging an attempt
 *     (not its fault): the next rolling cycle re-gates them on the actual <base>.
 *
 * Log lines (stderr): `SPECULATIVE gate=<k> on=<C_N sha> ...`, `SPECULATIVE_REUSE gate=<k> on=<sha> ...`,
 * `SPECULATIVE_DISCARD reason=<why> gate=<k> on=<sha> ...`, `SPECULATE_FAILED reason=<json> gate=<k> on=<sha>` (a
 * speculation that threw, e.g. queue lock busy / tip build failure: its claims are released, the head pass goes on).
 */
import { existsSync } from 'node:fs'
import { setTimeout as delay } from 'node:timers/promises'

/** Queue poll interval while a head gate runs (a tunable; speculation never waits past the head gate). */
export const SPECULATE_POLL_MS = 1000

export interface QueueClaim {
  readonly branch: string
  readonly sha: string
  readonly opusReviewSha?: unknown
}
export interface QueueOpts {
  readonly file?: string
  /** Probed solo fan-out slot count bounding the adaptive batch ceiling (merge-train-batch-size.mts). */
  readonly soloSlots?: number
}
export interface GateRequest {
  readonly baseSha: string
  readonly tipSha: string
  readonly label: string
  readonly hint: string
  readonly branches: readonly string[]
  readonly host?: string
}
export interface GateResult {
  readonly ok?: boolean
  readonly unavailable?: boolean
  readonly host?: string
  readonly logPath?: string
  readonly note?: string
  /** Set by a reused speculative verdict: land this exact gated commit (same base + tree). */
  readonly gatedTip?: string
}
export type Gate = (req: GateRequest) => Promise<GateResult>
export interface BatchRow {
  readonly branch: string
  readonly status: string
}
export interface BatchSummary {
  readonly base: string
  readonly baseSha: string
  readonly gateCalls: number
  readonly landings: number
  readonly elapsedMs: number
  readonly results: readonly BatchRow[]
  readonly merged: readonly string[]
  readonly failed: readonly string[]
  readonly opusFindings?: readonly unknown[]
}
export interface Settled {
  readonly landed: readonly string[]
  readonly requeued: readonly string[]
  readonly failed: readonly string[]
  readonly stale: readonly string[]
}
interface TipBranch {
  readonly name: string
  readonly sha: string
}
export interface SpeculativeIo {
  readonly runMergeBatch: (
    opts: Record<string, unknown>,
    deps: Record<string, unknown>,
  ) => Promise<BatchSummary>
  /** The speculative candidate's gate: the same placement as the head pass's default gate. */
  readonly gate: Gate
  readonly buildTip: (
    repo: string,
    baseSha: string,
    branches: readonly TipBranch[],
  ) => { readonly tip: string; readonly included: readonly TipBranch[] }
  readonly revParse: (repo: string, ref: string) => string
  readonly treeOf: (repo: string, sha: string) => string
  readonly queue: {
    readonly dequeueReadyBatch: (o: QueueOpts) => QueueClaim[]
    readonly claimableCount: (file?: string) => number
    readonly releaseClaims: (claims: readonly QueueClaim[], o: QueueOpts) => unknown
    readonly applyBatchResults: (
      claims: readonly QueueClaim[],
      results: readonly BatchRow[],
      o: QueueOpts & { readonly mainSha: string },
    ) => Settled
  }
  readonly redLockPath: string
  readonly pollMs?: number
  readonly sleep?: (ms: number) => Promise<unknown>
  readonly log?: (line: string) => void
}

interface Speculation {
  readonly k: number
  readonly claims: readonly QueueClaim[]
  readonly onSha: string
  readonly tip: string
  readonly tree: string
  readonly result: Promise<GateResult> | null
}
type SpecOutcome =
  | { readonly ok: true; readonly spec: Speculation | null }
  | { readonly ok: false; readonly k: number; readonly onSha: string; readonly error: unknown }

const short = (sha: string) => sha.slice(0, 12)
const errText = (err: unknown) => (err instanceof Error ? err.message : String(err))
const labelFor = (branches: readonly string[]) =>
  `merge-batch-spec-${branches.length}-${branches[0].replace(/[^A-Za-z0-9._-]/g, '_').slice(0, 60)}`

/** Per-head-pass batch options, pinned to the exact claimed SHAs (as the rolling train always did). */
function passOpts(o: Record<string, unknown>, claims: readonly QueueClaim[]) {
  return {
    ...o,
    branches: claims.map(c => c.branch),
    pins: Object.fromEntries(claims.map(c => [c.branch, c.sha])),
    opusReviewShas: Object.fromEntries(
      claims.filter(c => c.opusReviewSha).map(c => [c.branch, c.opusReviewSha]),
    ),
  }
}

/**
 * Claim every ready ticket, run head passes back to back, and speculate the next batch while each head's first
 * full gate runs. Returns ONE merge-batch summary (rows of every settled pass; `queue.dequeued` counts only
 * settled claims, released speculative claims go back to the queue) plus `speculative` telemetry.
 */
export async function runSpeculativeBatches(
  o: Record<string, unknown> & { readonly repo: string; readonly base: string },
  deps: Record<string, unknown>,
  queueOpts: QueueOpts,
  io: SpeculativeIo,
) {
  const log = io.log ?? ((line: string) => process.stderr.write(`${line}\n`))
  const sleep = io.sleep ?? ((ms: number) => delay(ms, undefined, { ref: false }))
  const pollMs = io.pollMs ?? SPECULATE_POLL_MS
  const seen = new Set<string>()
  const discarded: string[] = []
  let reused = 0
  const passes: { s: BatchSummary; claims: readonly QueueClaim[]; settled: Settled }[] = []

  const discard = (spec: Speculation, why: string) => {
    io.queue.releaseClaims(spec.claims, queueOpts)
    discarded.push(why)
    const names = spec.claims.map(c => c.branch).join(',')
    log(`SPECULATIVE_DISCARD reason=${why} gate=${spec.k} on=${spec.onSha} branches=${names}`)
  }

  /** Poll for batch k while `until` (the head's first full gate) runs; build + gate C_k on `onSha`. */
  async function speculate(k: number, onSha: string, until: Promise<unknown>) {
    let done = false
    const ended = until.then(
      () => (done = true),
      () => (done = true),
    )
    for (;;) {
      await Promise.race([sleep(pollMs), ended])
      if (done || existsSync(io.redLockPath)) return null
      if (io.queue.claimableCount(queueOpts.file) === 0) continue
      const claims = io.queue.dequeueReadyBatch(queueOpts)
      if (!claims.length) continue
      const busy = claims.filter(c => seen.has(c.branch)).map(c => c.branch)
      if (busy.length) {
        // A branch re-enqueued at a new head while its old head is in this cycle: next cycle, never twice here.
        discard(
          { k, claims, onSha, tip: '', tree: '', result: null },
          `branch_in_cycle:${busy.join(',')}`,
        )
        return null
      }
      try {
        return gateCandidate(k, onSha, claims)
      } catch (err) {
        io.queue.releaseClaims(claims, queueOpts) // never leave the dequeued batch claimed by a failed speculation
        throw err
      }
    }
  }

  function gateCandidate(k: number, onSha: string, claims: readonly QueueClaim[]): Speculation {
    const tipBranches = claims.map(c => ({ name: c.branch, sha: c.sha }))
    const built = io.buildTip(o.repo, onSha, tipBranches)
    if (!built.included.length || built.tip === onSha)
      return { k, claims, onSha, tip: '', tree: '', result: null } // nothing to gate: the head pass settles them
    const branches = built.included.map(b => b.name)
    const tree = io.treeOf(o.repo, built.tip)
    log(`SPECULATIVE gate=${k} on=${onSha} tip=${built.tip} branches=${branches.join(',')}`)
    const result = io
      .gate({
        baseSha: onSha,
        tipSha: built.tip,
        label: labelFor(branches),
        hint: 'any',
        branches,
      })
      .catch((err: unknown): GateResult => {
        const note = `speculative gate error: ${errText(err)}`
        log(`SPECULATIVE gate=${k} on=${onSha} ${note}`)
        return { ok: false, unavailable: true, note }
      })
    return { k, claims, onSha, tip: built.tip, tree, result }
  }

  /** Start a speculation with its rejection handled at creation: it may settle long before the head pass consumes it. */
  const startSpeculation = (
    k: number,
    onSha: string,
    until: Promise<unknown>,
  ): Promise<SpecOutcome> =>
    speculate(k, onSha, until).then(
      spec => ({ ok: true, spec }),
      (error: unknown) => ({ ok: false, k, onSha, error }),
    )
  /** Consume a stored outcome: a failed speculation is surfaced here and means "no speculative batch". */
  const consume = async (pending: Promise<SpecOutcome>): Promise<Speculation | null> => {
    const r = await pending
    if (r.ok) return r.spec
    log(`SPECULATE_FAILED reason=${JSON.stringify(errText(r.error))} gate=${r.k} on=${r.onSha}`)
    return null
  }

  let head: readonly QueueClaim[] = io.queue.dequeueReadyBatch(queueOpts)
  if (!head.length) return null
  let reuse: Speculation | null = null
  for (let k = 1; ; k++) {
    for (const c of head) seen.add(c.branch)
    let next: Promise<SpecOutcome> = Promise.resolve({ ok: true, spec: null })
    let first = true
    const wrapGate =
      (inner: Gate): Gate =>
      req => {
        const spec =
          reuse?.result &&
          req.baseSha === reuse.onSha &&
          io.treeOf(o.repo, req.tipSha) === reuse.tree
            ? reuse
            : null
        if (spec) reuse = null // one exact-match reuse per speculative verdict
        const run = spec?.result
          ? spec.result.then(r => {
              if (r.unavailable) return inner(req)
              reused += 1
              log(`SPECULATIVE_REUSE gate=${spec.k} on=${req.baseSha} ok=${!!r.ok} tip=${spec.tip}`)
              return { ...r, gatedTip: spec.tip }
            })
          : inner(req)
        // The next batch speculates on the commit this gate would land (the reused speculative tip, if any).
        if (first) next = startSpeculation(k + 1, spec ? spec.tip : req.tipSha, run)
        first = false
        return run
      }
    let s: BatchSummary
    try {
      s = await io.runMergeBatch(passOpts(o, head), { ...deps, wrapGate })
    } catch (err) {
      io.queue.releaseClaims(head, queueOpts)
      const pending = await consume(next)
      if (pending) discard(pending, 'head_pass_error')
      throw err
    }
    const settled = io.queue.applyBatchResults(head, s.results, {
      ...queueOpts,
      mainSha: s.baseSha,
    })
    passes.push({ s, claims: head, settled })
    const spec = await consume(next)
    if (!spec) break
    const actual = io.revParse(o.repo, o.base)
    const why = existsSync(io.redLockPath)
      ? 'main_red_lock'
      : o.dryRun
        ? 'dry_run'
        : actual === spec.onSha
          ? ''
          : s.landings === 0
            ? 'head_not_landed'
            : `base_mismatch:main=${short(actual)}`
    if (why) {
      discard(spec, why)
      await spec.result // drain the in-flight gate (its placement leases release with it)
      break
    }
    head = spec.claims
    reuse = spec
  }
  return combine(passes, { reused, discarded })
}

/** One merge-batch summary over every settled pass (rows in landing order; counters summed). */
function combine(
  passes: readonly { s: BatchSummary; claims: readonly QueueClaim[]; settled: Settled }[],
  speculative: { reused: number; discarded: readonly string[] },
) {
  const sum = (f: (s: BatchSummary) => number) => passes.reduce((n, p) => n + f(p.s), 0)
  const cat = <T,>(f: (p: (typeof passes)[number]) => readonly T[]) => passes.flatMap(f)
  return {
    ...passes[passes.length - 1].s,
    gateCalls: sum(s => s.gateCalls),
    landings: sum(s => s.landings),
    elapsedMs: sum(s => s.elapsedMs),
    results: cat(p => p.s.results),
    merged: cat(p => p.s.merged),
    failed: cat(p => p.s.failed),
    opusFindings: cat(p => p.s.opusFindings ?? []),
    queue: {
      dequeued: passes.reduce((n, p) => n + p.claims.length, 0),
      settled: {
        landed: cat(p => p.settled.landed),
        requeued: cat(p => p.settled.requeued),
        failed: cat(p => p.settled.failed),
        stale: cat(p => p.settled.stale),
      },
    },
    speculative: { passes: passes.length, ...speculative },
  }
}

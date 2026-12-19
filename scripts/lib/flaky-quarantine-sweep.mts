/**
 * Auto-quarantine owner sweep (QUARANTINE-EXPIRY). merge-batch reclaims a dead flaky fix owner only when the same test
 * goes FLAKY again, but a quarantined case never fails a gate: a fix worker that died after its dispatch (2026-12-15:
 * `merge-failed`) left its entry unowned until the 24h expiry turned main red. The standing merge-queue consumer
 * (`merge-queue-daemon.mjs --daemon`, also one-shot `--flaky-sweep`) runs this sweep on the registered
 * `p0UnownedRetryPeriodMs` timer. Per auto-quarantine generation on main (one test file; its earliest `expiresAt`):
 *
 *   fixed        quarantineResolvedOnMain: the generation's entries left main: nothing is dispatched; a P0 this
 *                sweep filed for the generation is closed (`--by` the main sha). A landed fix (`flaky_fix_landed`)
 *                or a closed P0 whose entries are still on main is NOT fixed (QA 11d6fa5bb / ee3c5c827: the expired
 *                entry still turns main red): it stays on the owned / reclaimable / escalated path below.
 *   escalated    a P0 is open for the generation, or due: `expiresAt - FLAKY_ESCALATE_LEAD_MS` passed with no fix,
 *                or the re-dispatch attempts are used up with no live owner, or no flaky_test row names the test
 *                (no brief evidence), or its P0 closed while its entries are still on main (`reopened`: a fresh
 *                attempt; the ledger fold re-opens it). Filing = one `finding` (P0, id `pmr-<sha256 12 hex of test + expiresAt>`, so
 *                exactly one per generation) in the post-merge ledger + `flaky_escalated`, then the post-merge P0
 *                dispatcher (dispatchOpenP0s) gives it a single owner; the P0 retry timer covers a failed start.
 *   owned        the flaky owner is live (flaky-owner-claim.mts flakyOwnerLive: claim pid or branch progress).
 *   reclaimable  no live owner: a dead owner is ledgered `flaky_dispatch_failed` once (its dispatcher verdict + log),
 *                then the fix worker is re-dispatched through flaky-test-dispatch.mts with the latest gate-rerun row
 *                (its gate log); every started or failed attempt is a `flaky_redispatch` row. One attempt per sweep.
 *
 * The 24h TTL stays the operator cap (flaky-auto-quarantine.mts); the attempt count and lead time below are this
 * brief's operator decisions (QUARANTINE-EXPIRY: a).
 */
import { createHash } from 'node:crypto'
import { spawnSync } from 'node:child_process'
import { type QuarantineDoc, readQuarantineAt } from './flaky-auto-quarantine.mts'
import {
  type FlakyRow,
  type FlakyTestRow,
  type FlakyTestState,
  appendFlakyRows,
  flakyStream,
  foldFlakyLedger,
  readFlakyRows,
} from './flaky-test-ledger.mts'
import { type FlakyOwnerCtx, flakyOwnerLive } from './flaky-owner-claim.mts'
import {
  type FlakyDispatchOutcome,
  defaultFlakyDispatchDeps,
  dispatchFlakyFixes,
  settleFlakyStarts,
} from './flaky-test-dispatch.mts'
import {
  type FindingRecord,
  QUARANTINE_EXPIRY_RULE,
  type WrittenCloseVerdict,
  appendLedger,
  closeFinding,
  foldLedger,
  isQuarantineFinding,
  ledgerPath,
  readLedger,
} from './post-merge-review-ledger.mts'
import { dispatchOpenP0s, p0OutcomeLine } from './post-merge-p0-dispatch.mts'
import { p0RetryBudgets } from './post-merge-p0-retry-schedule.mts'
import { readP0Stall } from './post-merge-p0-stall.mts'
import { pidAlive } from './pid-claim.mts'

/** Re-dispatches per auto-quarantine generation (operator decision, QUARANTINE-EXPIRY: a). */
export const FLAKY_SWEEP_MAX_ATTEMPTS = 2 // kovo-cap: physical:OPERATOR_FLAKY_SWEEP_ATTEMPTS_2
/** File the escalation P0 this long before the entry expires (operator decision, QUARANTINE-EXPIRY: a). */
export const FLAKY_ESCALATE_LEAD_MS = 6 * 3_600_000 // kovo-cap: physical:OPERATOR_FLAKY_ESCALATE_LEAD_6H
const STALL_TAIL_CHARS = 2048 // kovo-cap: render:lane=stderr-diagnostic

/** One test file's auto-quarantine entries on main, keyed by the earliest expiry. */
export interface QuarantineGen {
  readonly test: string
  readonly quarantinedAt: string
  readonly expiresAt: string
  readonly cases: readonly string[]
}

export function autoQuarantineGens(doc: QuarantineDoc): QuarantineGen[] {
  const by = new Map<string, QuarantineGen>()
  for (const e of doc.entries) {
    if (!e.autoQuarantine) continue
    const g = by.get(e.file)
    const a = e.autoQuarantine
    by.set(e.file, {
      test: e.file,
      quarantinedAt: g && g.quarantinedAt < a.quarantinedAt ? g.quarantinedAt : a.quarantinedAt,
      expiresAt: g && g.expiresAt < a.expiresAt ? g.expiresAt : a.expiresAt,
      cases: [...(g?.cases ?? []), e.testName],
    })
  }
  return [...by.values()].sort((a, b) => a.test.localeCompare(b.test))
}

/** The generation's one escalation P0 id (a `pmr` id: post-merge-p0-id.mts grammar). */
export const flakyEscalationP0Id = (test: string, expiresAt: string): string =>
  `pmr-${createHash('sha256').update(`flaky-quarantine\0${test}\0${expiresAt}`).digest('hex').slice(0, 12)}`

/**
 * THE "quarantine resolved" predicate (every close / classify decision of a quarantine finding routes through it):
 * true only when none of the finding's auto-quarantine entries (its generation: same file, the expiry its id hashes)
 * remain in main's tests/QUARANTINE.json.
 */
export function quarantineResolvedOnMain(
  finding: Pick<FindingRecord, 'id' | 'file'>,
  mainQuarantine: QuarantineDoc,
): boolean {
  return !mainQuarantine.entries.some(
    e =>
      e.file === finding.file &&
      e.autoQuarantine !== undefined &&
      flakyEscalationP0Id(e.file, e.autoQuarantine.expiresAt) === finding.id,
  )
}

/**
 * The verdict a close of `finding` carries at main `mainSha` of `repo` (null: a quarantine finding whose entries are
 * still on main there, so it may not close). Main's tests/QUARANTINE.json is read only for a quarantine finding.
 */
export function closeVerdictOnMain(
  finding: Pick<FindingRecord, 'id' | 'file' | 'ruleId'>,
  repo: string,
  mainSha: string,
): WrittenCloseVerdict | null {
  if (!isQuarantineFinding(finding)) return { kind: 'fix' }
  return quarantineResolvedOnMain(finding, readQuarantineAt(repo, mainSha))
    ? { kind: 'quarantine_left_main', mainSha }
    : null
}

export type EscalationReason = 'deadline' | 'attempts_exhausted' | 'unledgered' | 'reopened'
type Owner = { readonly stream: string; readonly pid: number }
interface GenKey {
  readonly test: string
  readonly stream: string
  readonly expiresAt: string
}
export type SweepEntryState =
  | (GenKey & { readonly kind: 'owned'; readonly owner: Owner; readonly attempts: number })
  | (GenKey & {
      readonly kind: 'reclaimable'
      readonly attempts: number
      readonly row: FlakyTestRow
      /** The dead dispatched owner, `recorded` once its flaky_dispatch_failed row exists. */
      readonly deadOwner: (Owner & { readonly log: string; readonly recorded: boolean }) | null
    })
  | (GenKey & {
      readonly kind: 'escalated'
      readonly p0Id: string
      readonly filed:
        | { readonly kind: 'filed' }
        | { readonly kind: 'due'; readonly reason: EscalationReason }
    })
  | (GenKey & {
      readonly kind: 'fixed'
      /** Open escalation P0 of this generation to close. */
      readonly openP0: string | null
    })

export type P0State = 'none' | 'open' | 'closed'

/** Pure: one generation against main's QUARANTINE.json, the flaky ledger and the P0's ledger state. */
export function classifyQuarantineGen(input: {
  readonly key: { readonly test: string; readonly expiresAt: string }
  readonly mainQuarantine: QuarantineDoc
  readonly rows: readonly FlakyRow[]
  readonly p0: P0State
  readonly nowMs: number
  readonly ownerLive: (owner: Owner) => boolean
}): SweepEntryState {
  const { test, expiresAt } = input.key
  const k: GenKey = { test, stream: flakyStream(test), expiresAt }
  const p0Id = flakyEscalationP0Id(test, expiresAt)
  const s: FlakyTestState | undefined = foldFlakyLedger(input.rows).get(test)
  const openP0 = input.p0 === 'open' ? p0Id : null
  if (quarantineResolvedOnMain({ id: p0Id, file: test }, input.mainQuarantine))
    return { ...k, kind: 'fixed', openP0 }
  const due = (reason: EscalationReason): SweepEntryState => ({
    ...k,
    kind: 'escalated',
    p0Id,
    filed: { kind: 'due', reason },
  })
  if (input.p0 === 'open') return { ...k, kind: 'escalated', p0Id, filed: { kind: 'filed' } }
  if (input.p0 === 'closed') return due('reopened')
  if (input.nowMs >= Date.parse(expiresAt) - FLAKY_ESCALATE_LEAD_MS) return due('deadline')
  const attempts = input.rows.filter(
    r => r.kind === 'flaky_redispatch' && r.test === test && r.expiresAt === expiresAt,
  ).length
  if (s?.owner && input.ownerLive(s.owner))
    return { ...k, kind: 'owned', owner: { stream: s.owner.stream, pid: s.owner.pid }, attempts }
  if (attempts >= FLAKY_SWEEP_MAX_ATTEMPTS) return due('attempts_exhausted')
  const row = input.rows.findLast(
    (r): r is FlakyTestRow =>
      r.kind === 'flaky_test' && r.test === test && r.origin === 'gate_rerun',
  )
  if (!row) return due('unledgered')
  const owner = s?.owner ?? null
  const dispatched = owner
    ? input.rows.findLast(
        r =>
          (r.kind === 'flaky_dispatched' || r.kind === 'flaky_spawned') &&
          r.test === test &&
          r.pid === owner.pid,
      )
    : undefined
  const deadOwner = owner
    ? {
        stream: owner.stream,
        pid: owner.pid,
        log:
          dispatched?.kind === 'flaky_dispatched' || dispatched?.kind === 'flaky_spawned'
            ? dispatched.log
            : '',
        recorded: input.rows.some(
          r =>
            r.kind === 'flaky_dispatch_failed' &&
            r.test === test &&
            r.pid === owner.pid &&
            r.ts >= owner.ts,
        ),
      }
    : null
  return { ...k, kind: 'reclaimable', attempts, row, deadOwner }
}

export interface QuarantineSweepDeps {
  readonly repo: string
  readonly stateDir: string
  readonly now: () => number
  readonly say: (line: string) => void
  /** The base (main) tip whose tests/QUARANTINE.json is swept. */
  readonly baseSha: () => string
  readonly readQuarantine: (sha: string) => QuarantineDoc
  readonly ownerLive: (ctx: FlakyOwnerCtx, owner: Owner) => boolean
  /** The dead owner's dispatcher verdict (its last DONE / *FAILED line). */
  readonly ownerVerdict: (log: string) => string
  readonly redispatch: (
    ctx: FlakyOwnerCtx,
    rows: readonly FlakyTestRow[],
  ) => Promise<FlakyDispatchOutcome[]>
  /** Hand a freshly ledgered P0 to the post-merge P0 dispatcher; returns its outcome lines. */
  readonly dispatchP0: (finding: FindingRecord) => Promise<string[]>
}

const oneLine = (s: string): string => s.replace(/\s+/g, ' ').trim()

/** One sweep over every auto-quarantine generation on main plus every left-main generation with an open P0. */
export async function runQuarantineSweep(deps: QuarantineSweepDeps): Promise<SweepEntryState[]> {
  // Outside the merge lock: verify the starts merge-batch's detached fix dispatches never waited for.
  settleFlakyStarts(deps.stateDir, {
    isAlive: pidAlive,
    say: deps.say,
    now: () => new Date(deps.now()),
  })
  const baseSha = deps.baseSha()
  const ctx: FlakyOwnerCtx = { repo: deps.repo, stateDir: deps.stateDir, baseSha }
  const nowMs = deps.now()
  const ts = new Date(nowMs).toISOString()
  const p0File = ledgerPath(deps.stateDir)
  const findings = new Map(foldLedger(readLedger(p0File).records).findings.map(f => [f.id, f]))
  const p0Of = (test: string, expiresAt: string): P0State => {
    const f = findings.get(flakyEscalationP0Id(test, expiresAt))
    return !f ? 'none' : f.status === 'open' ? 'open' : 'closed'
  }
  const rows = readFlakyRows(deps.stateDir)
  const mainQuarantine = deps.readQuarantine(baseSha)
  const gens = autoQuarantineGens(mainQuarantine)
  // Left-main generations whose P0 is still open (quarantineResolvedOnMain), to close it.
  const left = rows.flatMap(r =>
    r.kind === 'flaky_escalated' &&
    p0Of(r.test, r.expiresAt) === 'open' &&
    quarantineResolvedOnMain(
      { id: flakyEscalationP0Id(r.test, r.expiresAt), file: r.test },
      mainQuarantine,
    )
      ? [{ test: r.test, expiresAt: r.expiresAt }]
      : [],
  )
  const states = [
    ...gens.map(g => ({ test: g.test, expiresAt: g.expiresAt })),
    ...new Map(left.map(l => [`${l.test}\0${l.expiresAt}`, l])).values(),
  ].map(key =>
    classifyQuarantineGen({
      key,
      mainQuarantine,
      rows,
      p0: p0Of(key.test, key.expiresAt),
      nowMs,
      ownerLive: o => deps.ownerLive(ctx, o),
    }),
  )
  const reclaim: Array<Extract<SweepEntryState, { kind: 'reclaimable' }>> = []
  for (const st of states) {
    const tag = `test=${st.test} stream=${st.stream} expires=${st.expiresAt}`
    switch (st.kind) {
      case 'owned':
        deps.say(`FLAKY_SWEEP_OWNED ${tag} owner_pid=${st.owner.pid} attempts=${st.attempts}`)
        break
      case 'fixed': {
        // `fixed` = quarantineResolvedOnMain held on main @baseSha (classifyQuarantineGen).
        if (st.openP0)
          closeFinding(p0File, st.openP0, baseSha, {
            kind: 'quarantine_left_main',
            mainSha: baseSha,
          })
        deps.say(
          `FLAKY_SWEEP_FIXED ${tag} by=entry_removed@${baseSha.slice(0, 12)}` +
            `${st.openP0 ? ` closed_p0=${st.openP0}` : ''}`,
        )
        break
      }
      case 'escalated':
        if (st.filed.kind === 'filed') deps.say(`FLAKY_SWEEP_ESCALATED ${tag} p0=${st.p0Id}`)
        else await escalate(deps, st, st.filed.reason, baseSha, ts)
        break
      case 'reclaimable':
        if (st.deadOwner && !st.deadOwner.recorded) {
          const reason = oneLine(deps.ownerVerdict(st.deadOwner.log))
          appendFlakyRows(deps.stateDir, [
            {
              kind: 'flaky_dispatch_failed',
              test: st.test,
              stream: st.deadOwner.stream,
              pid: st.deadOwner.pid,
              reason,
              log: st.deadOwner.log,
              ts,
            },
          ])
          deps.say(
            `FLAKY_DISPATCH_FAILED ${tag} pid=${st.deadOwner.pid} reason=${reason} log=${st.deadOwner.log || '-'}`,
          )
        }
        reclaim.push(st)
        break
      default:
        assertNever(st)
    }
  }
  if (!reclaim.length) return states
  const outcomes = await deps.redispatch(
    ctx,
    reclaim.map(r => r.row),
  )
  const byTest = new Map(reclaim.map(r => [r.test, r]))
  for (const o of outcomes) {
    const st = byTest.get(o.test)
    if (!st || (o.action !== 'dispatch' && o.action !== 'error')) continue
    appendFlakyRows(deps.stateDir, [
      {
        kind: 'flaky_redispatch',
        test: st.test,
        stream: st.stream,
        expiresAt: st.expiresAt,
        attempt: st.attempts + 1,
        outcome: o.action,
        ts,
      },
    ])
    deps.say(
      `FLAKY_SWEEP_REDISPATCH test=${st.test} stream=${st.stream} attempt=${st.attempts + 1}/` +
        `${FLAKY_SWEEP_MAX_ATTEMPTS} outcome=${o.action}${o.reason ? ` reason=${o.reason}` : ''}`,
    )
  }
  return states
}

async function escalate(
  deps: QuarantineSweepDeps,
  st: Extract<SweepEntryState, { kind: 'escalated' }>,
  reason: EscalationReason,
  baseSha: string,
  ts: string,
): Promise<void> {
  const finding: FindingRecord = {
    kind: 'finding',
    id: st.p0Id,
    reviewId: `flaky-quarantine-${st.stream}`,
    severity: 'P0',
    ruleId: QUARANTINE_EXPIRY_RULE,
    file: st.test,
    line: null,
    edge: null,
    proof:
      `auto-quarantine entries of ${st.test} expire at ${st.expiresAt} (then every gate fails) and are still on ` +
      `main (${reason}); make the test deterministic and remove its tests/QUARANTINE.json entries`,
    branch: null,
    blame: `auto-quarantine ${st.test} expires ${st.expiresAt}`,
    landed: [],
    base: baseSha,
    head: baseSha,
    status: 'open',
    ts,
  }
  appendLedger(ledgerPath(deps.stateDir), [finding])
  appendFlakyRows(deps.stateDir, [
    { kind: 'flaky_escalated', test: st.test, expiresAt: st.expiresAt, p0Id: st.p0Id, reason, ts },
  ])
  deps.say(
    `FLAKY_SWEEP_ESCALATED test=${st.test} stream=${st.stream} expires=${st.expiresAt} p0=${st.p0Id} reason=${reason}`,
  )
  for (const line of await deps.dispatchP0(finding)) deps.say(line)
}

function assertNever(x: never): never {
  throw new Error(`unhandled sweep state: ${JSON.stringify(x)}`)
}

function revParse(repo: string, ref: string): string {
  const r = spawnSync('git', ['rev-parse', '--verify', `${ref}^{commit}`], {
    cwd: repo,
    encoding: 'utf8',
  })
  if (r.status !== 0) throw new Error(`git rev-parse ${ref} failed: ${r.stderr.trim()}`)
  return r.stdout.trim()
}

/** Production wiring: real git, claims, dispatchers. */
export function defaultQuarantineSweepDeps(base: {
  readonly repo: string
  readonly stateDir: string
  readonly baseRef: string
  readonly say: (line: string) => void
}): QuarantineSweepDeps {
  return {
    repo: base.repo,
    stateDir: base.stateDir,
    now: Date.now,
    say: base.say,
    baseSha: () => revParse(base.repo, base.baseRef),
    readQuarantine: sha => readQuarantineAt(base.repo, sha),
    ownerLive: (ctx, owner) => flakyOwnerLive(ctx, owner, pidAlive),
    ownerVerdict: log =>
      log
        ? readP0Stall({ kind: 'whole_log', file: log }, STALL_TAIL_CHARS).verdict
        : '(no dispatch log recorded)',
    redispatch: (ctx, rows) => dispatchFlakyFixes(ctx, rows, defaultFlakyDispatchDeps(base.say)),
    dispatchP0: async finding =>
      (
        await dispatchOpenP0s(
          { repo: base.repo, stateDir: base.stateDir, findings: [finding] },
          { say: base.say },
        )
      ).map(p0OutcomeLine),
  }
}

export interface QuarantineSweepTimer {
  /** One sweep; overlapping calls share the in-flight one. Never throws (errors are logged). */
  tick(): Promise<void>
  stop(): void
}

/** The standing consumer's sweep (merge-queue-daemon.mjs --daemon): first sweep at once, then every period. */
export function startQuarantineSweepTimer(
  deps: QuarantineSweepDeps,
  env: NodeJS.ProcessEnv,
): QuarantineSweepTimer {
  let inflight: Promise<void> | null = null
  const tick = (): Promise<void> => {
    inflight ??= runQuarantineSweep(deps)
      .then(
        () => {},
        (err: unknown) =>
          deps.say(`FLAKY_SWEEP_ERROR reason=${oneLine(String((err as Error)?.message ?? err))}`),
      )
      .finally(() => {
        inflight = null
      })
    return inflight
  }
  const { periodMs } = p0RetryBudgets(env)
  const timer = setInterval(() => void tick(), periodMs)
  timer.unref()
  deps.say(
    `FLAKY_SWEEP timer started period=${Math.round(periodMs / 1000)}s state=${deps.stateDir}`,
  )
  void tick()
  return { tick, stop: () => clearInterval(timer) }
}

/**
 * Post-merge P0 fix-forward ownership (P0-AUTO-OWN). Every open P0 the post-merge review ledgers gets exactly one
 * fix-forward worker, dispatched through scripts/kovo-dispatch.mjs (stream `fix-p0-<id>`):
 *
 *   1. claim   the shared single-owner pid-file claim (scripts/lib/pid-claim.mts, also ci-auto-heal's lock) at
 *              `<state>/post-merge-p0/<id>.pid`, then ledger `p0_claimed`. A live claim (or a dead claimant whose
 *              `agents/<stream>` branch already has commits) means the P0 is owned: no second dispatch. A dead
 *              claimant without branch progress is reclaimable once (`reclaim: true`).
 *   2. brief   `<state>/post-merge-p0/<id>.prompt.md`: file:line, blamed branch, landed range, quoted reviewer
 *              evidence and the mandatory `Fixes-post-merge: <id>` trailer. The generated template must pass
 *              scripts/check-worker-brief.mjs on its own; only the quoted reviewer evidence may add
 *              `--allow-raw-security-terms` (the ci-auto-heal quoted-evidence rule).
 *   3. spawn   detached `node scripts/kovo-dispatch.mjs ... --model opus --pool auto --auto-merge --auto-repair 1`
 *              (+ `--allow-kernel --kernel-review` for a scripts/kernel-manifest.json file; R3-05 stays mandatory),
 *              output to `<state>/merge-logs/post-merge-p0-dispatch-<id>.log`. Started = the dispatcher's
 *              `[kovo-dispatch] start` marker written by THIS attempt (bytes past the log size at spawn; the log
 *              is append-only across attempts) or exit 0; the claim then moves to the dispatcher pid (`p0_dispatched`).
 *   4. fail    any brief-lint / kernel-manifest / spawn / non-zero exit / missing start marker failure releases the
 *              claim, ledgers `p0_dispatch_error` and appends `POST_MERGE_P0_UNOWNED id=<id> reason=...` to
 *              `<state>/merge-logs/post-merge-p0.log`.
 *
 * Chain (AGENTS.md rule 6): a P0 blamed on another P0's owner branch `agents/fix-p0-<predecessor>` is the second
 * patch in that subsystem. Its brief adds a section demanding a fix of the shared state machine / contract (rule 8)
 * and quotes the predecessor's file, edge and proof in the evidence block; one `p0_chain` row is ledgered per id,
 * `POST_MERGE_P0_CHAIN` is printed and logged on every dispatch attempt, and `--status` shows `chain=<predecessor>`.
 * Dispatch itself is unchanged (a predecessor missing from the ledger still dispatches, flagged `(not in ledger)`).
 *
 * Grouping (one stream per shared root, post-merge-p0-group.mts): open P0s from one review that share a file or an
 * edge function are dispatched as ONE `fix-p0-<lead>` stream whose brief lists every grouped finding and demands one
 * `Fixes-post-merge:` line per id; each other id is ledgered `p0_grouped` (owner = the lead stream in `--status`,
 * printed `POST_MERGE_P0_GROUPED`) and never dispatched on its own while grouped.
 *
 * Landing (`closeLandedFixes`, called by startPostMergeReview for every merge-batch landing) closes each open finding
 * named by a `Fixes-post-merge: <id>` trailer in the landed range (`--by` = the trailer commit) or whose owner stream
 * `agents/fix-p0-<id>` is in the train's landed branch set (`--by` = that branch's landed sha), through the ledger close path. `KOVO_POST_MERGE_P0_AUTODISPATCH=0` disables dispatch (tests/offline only; default ON).
 *
 * Deferral (AGENTS.md rule 6: findings folded into a structural ticket): `<state>/post-merge-p0-defer.json`
 * `{ "rules": [{ "ticket", "pathPrefixes": [...], "reason", "until"? }] }`. An open P0 whose repo-relative file starts
 * with a live rule's prefix is never claimed or dispatched: `p0_deferred` is ledgered once per id + ticket and
 * `POST_MERGE_P0_DEFERRED` printed. The finding stays OPEN (still blocks `--fail-on-open`). Once no live rule covers a
 * deferred P0 (rule expired or removed), `p0_deferral_lifted` is ledgered before ownership is evaluated, so an
 * already-owned fix-forward stops being superseded even though no new `p0_claimed` follows. Absent file = no rules; a
 * malformed file fails closed to no rules with one warning; a rule past its `until` does not apply.
 */
import { type ChildProcess, spawn, spawnSync } from 'node:child_process'
import {
  appendFileSync,
  closeSync,
  fstatSync,
  mkdirSync,
  openSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { dirname, join } from 'node:path'
import { type BatchBranch } from './merge-batch-blame.mts'
import { ensureKovoTmpEnv } from './kovo-tmpdir.mjs'
import {
  type FoldedDeferral,
  type FoldedFinding,
  type FoldedGroup,
  type FoldedOwner,
  type P0ChainRecord,
  type P0OwnerRecord,
  appendLedger,
  closeFinding,
  foldLedger,
  groupBoundToLead,
  isOpenP0,
  ledgerPath,
  p0LogPath,
  readLedger,
} from './post-merge-review-ledger.mts'
import {
  type IsAlive,
  type PidLockPaths,
  acquirePidLock,
  pidAlive,
  readPidLockHolder,
  releasePidLock,
  transferPidLock,
} from './pid-claim.mts'
import { p0IdOfBranch, p0Stream } from './post-merge-p0-superseded.mts'
import { groupP0s } from './post-merge-p0-group.mts'
import { type P0Chain, buildP0Brief, p0ChainLine, p0ChainOf } from './post-merge-p0-brief.mts'

export { p0Stream }
export {
  FIXES_TRAILER,
  type P0Chain,
  buildP0Brief,
  p0ChainLine,
  p0ChainOf,
} from './post-merge-p0-brief.mts'

interface BriefLint {
  ok: boolean
  findings: Array<{ id: string; line: number }>
}
const sibling = (rel: string) => new URL(rel, import.meta.url).href
const { lintWorkerBrief, ALLOW_RAW_SECURITY_TERMS_FLAG } = (await import(
  sibling('../check-worker-brief.mjs')
)) as { lintWorkerBrief(text: string): BriefLint; ALLOW_RAW_SECURITY_TERMS_FLAG: string }
const { redact } = (await import(sibling('../ci-auto-heal.mjs'))) as { redact(s: string): string }

export const AUTODISPATCH_ENV = 'KOVO_POST_MERGE_P0_AUTODISPATCH'
export const START_MARKER = '[kovo-dispatch] start '
/** Dispatcher startup (arg parse, brief lint, pool plan) must print its start marker within this window. */
export const P0_START_TIMEOUT_MS = 120_000
const P0_START_POLL_MS = 250
const MAX_DISPATCH_LOG_TAIL_CHARS = 4 * 1024 // kovo-cap: render:lane=stderr-diagnostic
const MAX_RECLAIMS = 1

type Spawn = typeof spawn
export interface P0DispatchDeps {
  env?: NodeJS.ProcessEnv
  spawn?: Spawn
  isAlive?: IsAlive
  startTimeoutMs?: number
  pollMs?: number
  say?: (m: string) => void
}
export interface P0DispatchOutcome {
  id: string
  stream: string
  status: 'dispatched' | 'owned' | 'progressed' | 'error' | 'disabled' | 'deferred' | 'grouped'
  /** `grouped`: the lead P0 whose stream owns this one. */
  lead?: string
  pid?: number
  reason?: string
  argv?: string[]
}
type P0Finding = Pick<
  FoldedFinding,
  | 'id'
  | 'reviewId'
  | 'ruleId'
  | 'file'
  | 'line'
  | 'edge'
  | 'proof'
  | 'branch'
  | 'blame'
  | 'base'
  | 'head'
>

const message = (err: unknown): string => String((err as Error)?.message ?? err)
const nowIso = (): string => new Date().toISOString()
const oneLine = (s: string): string => s.replace(/\s+/g, ' ').trim()
const p0Dir = (stateDir: string): string => join(stateDir, 'post-merge-p0')
export const p0ClaimPaths = (stateDir: string, id: string): PidLockPaths => ({
  stateDir: p0Dir(stateDir),
  pidFile: join(p0Dir(stateDir), `${id}.pid`),
})
export const p0DispatchLogPath = (stateDir: string, id: string): string =>
  join(stateDir, 'merge-logs', `post-merge-p0-dispatch-${id}.log`)

function appendP0Log(stateDir: string, line: string): void {
  mkdirSync(dirname(p0LogPath(stateDir)), { recursive: true })
  appendFileSync(p0LogPath(stateDir), `${nowIso()} ${line}\n`)
}

/** kovo-dispatch argv (relative to the repo root, like ci-auto-heal's healDispatchArgv). */
export function p0DispatchArgv(
  stream: string,
  promptFile: string,
  { kernel, rawEvidence }: { kernel: boolean; rawEvidence: boolean },
): string[] {
  return [
    ...['scripts/kovo-dispatch.mjs', '--stream', stream, '--prompt-file', promptFile],
    ...[
      '--model',
      'opus',
      '--mode',
      'implement',
      '--pool',
      'auto',
      '--auto-merge',
      '--auto-repair',
      '1',
      // A P0 fix-forward repairs main: ride the merge train's critical lane ahead of feature branches.
      '--merge-priority',
      'critical',
    ],
    ...(kernel ? ['--allow-kernel', '--kernel-review'] : []),
    // Only the quoted reviewer evidence can trip the brief lint; the generated template must pass on its own.
    ...(rawEvidence ? [ALLOW_RAW_SECURITY_TERMS_FLAG] : []),
  ]
}

/** Is `file` in the repo's confirmation-kernel manifest? An unreadable manifest throws (fail closed). */
export function isKernelFile(repo: string, file: string): boolean {
  const manifest = JSON.parse(
    readFileSync(join(repo, 'scripts', 'kernel-manifest.json'), 'utf8'),
  ) as {
    files?: unknown
  }
  if (!Array.isArray(manifest.files)) throw new Error('scripts/kernel-manifest.json has no files[]')
  return manifest.files.includes(file)
}

/** Has the fix branch `agents/<stream>` moved past the finding's landed head (work in progress / awaiting merge)? */
function branchProgressed(repo: string, stream: string, head: string): boolean {
  const r = spawnSync('git', ['rev-list', '--count', `${head}..refs/heads/agents/${stream}`], {
    cwd: repo,
    encoding: 'utf8',
  })
  return r.status === 0 && Number(r.stdout.trim()) > 0
}

/** The per-id dispatch log is append-only across attempts: one attempt owns only the bytes past its spawn offset. */
export interface AttemptLog {
  file: string
  offset: number
}
const readAttempt = (log: AttemptLog): string =>
  readFileSync(log.file).subarray(log.offset).toString('utf8')

function logTail(log: AttemptLog): string {
  let text = ''
  try {
    text = readAttempt(log)
  } catch (err) {
    return `(dispatch log unreadable: ${message(err)})`
  }
  return oneLine(redact(text.slice(-MAX_DISPATCH_LOG_TAIL_CHARS))) || '(empty dispatch log)'
}

/** Resolve once THIS attempt's dispatcher printed its start marker / exited 0 (ok), or failed / timed out.
 * Shared with the flaky-test fix dispatch (scripts/lib/flaky-test-dispatch.mts). */
export function awaitStart(
  child: ChildProcess,
  attempt: AttemptLog,
  { timeoutMs, pollMs }: { timeoutMs: number; pollMs: number },
): Promise<{ ok: true } | { ok: false; reason: string }> {
  return new Promise(settle => {
    let done = false
    // The log file is created (append-open) before the spawn, so an unreadable log is a real failure.
    const checkMarker = () => {
      let text: string
      try {
        text = readAttempt(attempt)
      } catch (err) {
        return finish({ ok: false, reason: `dispatch log unreadable: ${message(err)}` })
      }
      if (text.includes(START_MARKER)) finish({ ok: true })
    }
    const finish = (r: { ok: true } | { ok: false; reason: string }) => {
      if (done) return
      done = true
      clearInterval(poll)
      clearTimeout(deadline)
      settle(r)
    }
    child.once('error', err => finish({ ok: false, reason: `spawn error: ${message(err)}` }))
    child.once('exit', (code, signal) => {
      if (code === 0) return finish({ ok: true })
      const how = code === null ? `killed by ${signal}` : `exit ${code}`
      finish({ ok: false, reason: `dispatcher ${how}: ${logTail(attempt)}` })
    })
    const poll = setInterval(checkMarker, pollMs)
    const deadline = setTimeout(() => {
      let killNote = ''
      try {
        if (child.pid) process.kill(-child.pid, 'SIGTERM')
      } catch (err) {
        killNote = ` (process-group kill failed: ${message(err)})`
      }
      finish({
        ok: false,
        reason: `no start marker within ${timeoutMs}ms${killNote}: ${logTail(attempt)}`,
      })
    }, timeoutMs)
  })
}

async function dispatchOne(
  f: P0Finding,
  members: readonly P0Finding[],
  owner: FoldedOwner | undefined,
  chain: { chain: P0Chain | null; recorded: boolean },
  ctx: {
    repo: string
    stateDir: string
    deps: Required<Omit<P0DispatchDeps, 'env'>>
    env: NodeJS.ProcessEnv
  },
): Promise<P0DispatchOutcome> {
  const { repo, stateDir, deps } = ctx
  const ledger = ledgerPath(stateDir)
  const stream = p0Stream(f.id)
  const paths = p0ClaimPaths(stateDir, f.id)
  const record = (r: P0OwnerRecord) => appendLedger(ledger, [r])
  const unowned = (reason: string): P0DispatchOutcome => {
    const clean = oneLine(reason)
    record({ kind: 'p0_dispatch_error', id: f.id, stream, reason: clean, ts: nowIso() })
    const line = `POST_MERGE_P0_UNOWNED id=${f.id} stream=${stream} reason=${clean}`
    appendP0Log(stateDir, line)
    deps.say(line)
    return { id: f.id, stream, status: 'error', reason: clean }
  }
  const holder = readPidLockHolder(paths.pidFile)
  const held = Number.isInteger(holder) && holder > 0
  if (held && deps.isAlive(holder)) return { id: f.id, stream, status: 'owned', pid: holder }
  if (held && branchProgressed(repo, stream, f.head))
    return { id: f.id, stream, status: 'progressed' }
  if (held && (owner?.reclaims ?? 0) >= MAX_RECLAIMS)
    return unowned(
      `claimant pid ${holder} is gone without branch progress; reclaim budget already spent`,
    )
  const alive: IsAlive = pid => deps.isAlive(pid) || branchProgressed(repo, stream, f.head)
  if (!acquirePidLock(paths, { pid: process.pid, isAlive: alive }))
    return { id: f.id, stream, status: 'owned', pid: readPidLockHolder(paths.pidFile) }
  record({ kind: 'p0_claimed', id: f.id, stream, pid: process.pid, reclaim: held, ts: nowIso() })
  const fail = (reason: string) => {
    releasePidLock(paths, { pid: process.pid })
    return unowned(reason)
  }
  let argv: string[]
  try {
    const kernel = [f, ...members].some(x => isKernelFile(repo, x.file))
    const brief = buildP0Brief(f, { kernel, chain: chain.chain, members })
    const templateLint = lintWorkerBrief(brief.template)
    if (!templateLint.ok)
      return fail(`brief lint: ${templateLint.findings.map(x => `${x.id}@${x.line}`).join(',')}`)
    if (chain.chain)
      announceChain(f, chain.chain, { stateDir, say: deps.say, record: !chain.recorded })
    const promptFile = join(p0Dir(stateDir), `${f.id}.prompt.md`)
    writeFileSync(promptFile, brief.text, { mode: 0o600 })
    argv = p0DispatchArgv(stream, promptFile, {
      kernel,
      rawEvidence: !lintWorkerBrief(brief.text).ok,
    })
  } catch (err) {
    return fail(`brief: ${message(err)}`)
  }
  const logFile = p0DispatchLogPath(stateDir, f.id)
  let child: ChildProcess
  let attemptLog: AttemptLog
  try {
    mkdirSync(dirname(logFile), { recursive: true })
    const fd = openSync(logFile, 'a', 0o600)
    try {
      attemptLog = { file: logFile, offset: fstatSync(fd).size }
      child = deps.spawn(process.execPath, argv, {
        cwd: repo,
        env: ensureKovoTmpEnv(ctx.env),
        detached: true,
        stdio: ['ignore', fd, fd],
      })
    } finally {
      closeSync(fd)
    }
  } catch (err) {
    return fail(`spawn error: ${message(err)}`)
  }
  const started = await awaitStart(child, attemptLog, {
    timeoutMs: deps.startTimeoutMs,
    pollMs: deps.pollMs,
  })
  child.unref()
  if (!started.ok) return fail(started.reason)
  const pid = child.pid
  if (!pid) return fail('dispatcher started without a pid')
  if (!transferPidLock(paths, { from: process.pid, to: pid }))
    return unowned(`claim file changed hands before transfer to dispatcher pid ${pid}`)
  record({ kind: 'p0_dispatched', id: f.id, stream, pid, log: logFile, ts: nowIso() })
  const line = `POST_MERGE_P0_OWNED id=${f.id} stream=${stream} pid=${pid}`
  appendP0Log(stateDir, line)
  deps.say(line)
  return { id: f.id, stream, status: 'dispatched', pid, argv }
}

/** Chained dispatch visibility: one `p0_chain` ledger row per id, the CHAIN line on every dispatch attempt. */
function announceChain(
  f: P0Finding,
  chain: P0Chain,
  { stateDir, say, record }: { stateDir: string; say: (m: string) => void; record: boolean },
): void {
  if (record) {
    const row: P0ChainRecord = {
      kind: 'p0_chain',
      id: f.id,
      predecessor: chain.predecessorId,
      predecessorInLedger: chain.predecessor !== null,
      ts: nowIso(),
    }
    appendLedger(ledgerPath(stateDir), [row])
  }
  const line = p0ChainLine(f.id, chain, f.file)
  appendP0Log(stateDir, line)
  say(line)
}

export const P0_DEFER_FILE = 'post-merge-p0-defer.json'
export const p0DeferPath = (stateDir: string): string => join(stateDir, P0_DEFER_FILE)
export interface P0DeferRule {
  ticket: string
  pathPrefixes: string[]
  reason: string
  /** Expiry instant (epoch ms); null = no expiry. */
  untilMs: number | null
}
export type P0DeferRules =
  | { kind: 'absent' }
  | { kind: 'loaded'; rules: P0DeferRule[] }
  | { kind: 'malformed'; error: string }

const nonEmptyString = (v: unknown): v is string => typeof v === 'string' && v.trim() !== ''

function parseDeferRule(raw: unknown, i: number): P0DeferRule {
  const r = (raw ?? {}) as Record<string, unknown>
  if (typeof raw !== 'object' || raw === null || Array.isArray(raw))
    throw new Error(`rules[${i}] is not an object`)
  if (!nonEmptyString(r.ticket)) throw new Error(`rules[${i}].ticket must be a non-empty string`)
  const prefixes = r.pathPrefixes
  if (!Array.isArray(prefixes) || !prefixes.length || !prefixes.every(nonEmptyString))
    throw new Error(`rules[${i}].pathPrefixes must be a non-empty string array`)
  if (typeof r.reason !== 'string') throw new Error(`rules[${i}].reason must be a string`)
  let untilMs: number | null = null
  if (r.until !== undefined) {
    untilMs = typeof r.until === 'string' ? Date.parse(r.until) : Number.NaN
    if (!Number.isFinite(untilMs)) throw new Error(`rules[${i}].until must be an ISO date`)
  }
  return { ticket: r.ticket, pathPrefixes: prefixes, reason: r.reason, untilMs }
}

/** Read + validate the deferral rules file (whole-file: one bad rule makes the file malformed). */
export function readP0DeferRules(stateDir: string): P0DeferRules {
  let text: string
  try {
    text = readFileSync(p0DeferPath(stateDir), 'utf8')
  } catch (err) {
    if ((err as NodeJS.ErrnoException)?.code === 'ENOENT') return { kind: 'absent' }
    return { kind: 'malformed', error: `unreadable: ${message(err)}` }
  }
  try {
    const doc = JSON.parse(text) as { rules?: unknown }
    if (!doc || typeof doc !== 'object' || !Array.isArray(doc.rules))
      throw new Error('top level must be { "rules": [...] }')
    return { kind: 'loaded', rules: doc.rules.map(parseDeferRule) }
  } catch (err) {
    return { kind: 'malformed', error: message(err) }
  }
}

const repoRelative = (file: string): string => file.replace(/^(?:\.\/)+/, '')

/** The first live (unexpired) rule whose prefix covers `file`, or null. */
export function matchP0DeferRule(
  rules: readonly P0DeferRule[],
  file: string,
  nowMs: number,
): P0DeferRule | null {
  const rel = repoRelative(file)
  for (const r of rules) {
    if (r.untilMs !== null && r.untilMs <= nowMs) continue
    if (r.pathPrefixes.some(p => rel.startsWith(repoRelative(p)))) return r
  }
  return null
}

/** Withhold auto-own for a P0 under a structural ticket: ledger once per id + ticket, print every pass. */
function deferOne(
  f: P0Finding,
  rule: P0DeferRule,
  prior: FoldedDeferral | undefined,
  { stateDir, say }: { stateDir: string; say: (m: string) => void },
): P0DispatchOutcome {
  if (prior?.ticket !== rule.ticket)
    appendLedger(ledgerPath(stateDir), [
      { kind: 'p0_deferred', id: f.id, ticket: rule.ticket, reason: rule.reason, ts: nowIso() },
    ])
  const line = `POST_MERGE_P0_DEFERRED id=${f.id} ticket=${rule.ticket} file=${f.file}`
  appendP0Log(stateDir, line)
  say(line)
  return {
    id: f.id,
    stream: p0Stream(f.id),
    status: 'deferred',
    reason: `${rule.ticket}: ${rule.reason}`,
  }
}

/** A deferred P0 no live rule covers any more: end the deferral in the ledger before ownership is evaluated. */
function liftDeferral(
  f: P0Finding,
  prior: FoldedDeferral,
  { stateDir, say }: { stateDir: string; say: (m: string) => void },
): void {
  appendLedger(ledgerPath(stateDir), [
    { kind: 'p0_deferral_lifted', id: f.id, ticket: prior.ticket, ts: nowIso() },
  ])
  const line = `POST_MERGE_P0_DEFERRAL_LIFTED id=${f.id} ticket=${prior.ticket} file=${f.file}`
  appendP0Log(stateDir, line)
  say(line)
}

/** Dispatch one fix-forward worker per still-open P0 in `findings` (sequential; per-finding failures are ledgered). */
export async function dispatchOpenP0s(
  { repo, stateDir, findings }: { repo: string; stateDir: string; findings: readonly P0Finding[] },
  deps: P0DispatchDeps = {},
): Promise<P0DispatchOutcome[]> {
  const env = deps.env ?? process.env
  if (env[AUTODISPATCH_ENV] === '0')
    return findings.map(f => ({ id: f.id, stream: p0Stream(f.id), status: 'disabled' }))
  const full = {
    spawn: deps.spawn ?? spawn,
    isAlive: deps.isAlive ?? pidAlive,
    startTimeoutMs: deps.startTimeoutMs ?? P0_START_TIMEOUT_MS,
    pollMs: deps.pollMs ?? P0_START_POLL_MS,
    say: deps.say ?? ((m: string) => process.stdout.write(`${m}\n`)),
  }
  const defer = readP0DeferRules(stateDir)
  if (defer.kind === 'malformed')
    full.say(
      `POST_MERGE_P0_DEFER_RULES_INVALID file=${p0DeferPath(stateDir)} error=${oneLine(defer.error)} ` +
        '(ignoring all deferral rules; every open P0 is dispatched)',
    )
  const rules = defer.kind === 'loaded' ? defer.rules : []
  const out: P0DispatchOutcome[] = []
  const live: P0Finding[] = []
  const fold = () => foldLedger(readLedger(ledgerPath(stateDir)).records)
  const before = fold()
  for (const f of findings) {
    if (!before.findings.some(x => x.id === f.id && isOpenP0(x))) continue
    const rule = matchP0DeferRule(rules, f.file, Date.now())
    const prior = before.deferrals.get(f.id)
    if (rule) out.push(deferOne(f, rule, prior, { stateDir, say: full.say }))
    else {
      if (prior) liftDeferral(f, prior, { stateDir, say: full.say })
      live.push(f)
    }
  }
  const ctx = { repo, stateDir, deps: full, env }
  const solo = async (f: P0Finding, members: readonly P0Finding[]) => {
    const folded = fold()
    const chain = { chain: p0ChainOf(f, folded.findings), recorded: folded.chains.has(f.id) }
    return dispatchOne(f, members, folded.owners.get(f.id), chain, ctx)
  }
  for (const { lead, members } of groupP0s(live, before.owners)) {
    const led = await solo(lead, members)
    out.push(led)
    const after = fold()
    const leadPid = led.status === 'dispatched' ? (led.pid ?? null) : null
    for (const m of members) {
      const prior = after.groups.get(m.id)
      const bound = groupBoundToLead(prior, after.owners)
      // A member folds into the lead's stream only when a lead brief actually named it: this pass's dispatch, or
      // the still-current dispatch a prior p0_grouped row is bound to. Otherwise (lead owned/progressed by a brief
      // that never listed it, or the lead failed) it is dispatched on its own so the open P0 is never orphaned.
      if (leadPid !== null) out.push(groupOne(m, lead.id, leadPid, prior, ctx))
      else if (bound?.lead === lead.id && bound.leadPid !== null)
        out.push(groupOne(m, lead.id, bound.leadPid, prior, ctx))
      else out.push(await solo(m, []))
    }
  }
  return out
}

/** A member named in the lead's dispatched brief: ledgered once per id + lead dispatch, printed every pass. */
function groupOne(
  m: P0Finding,
  lead: string,
  leadPid: number,
  prior: FoldedGroup | undefined,
  { stateDir, deps }: { stateDir: string; deps: { say: (m: string) => void } },
): P0DispatchOutcome {
  const stream = p0Stream(lead)
  if (prior?.lead !== lead || prior.leadPid !== leadPid)
    appendLedger(ledgerPath(stateDir), [
      { kind: 'p0_grouped', id: m.id, lead, stream, leadPid, ts: nowIso() },
    ])
  const line = `POST_MERGE_P0_GROUPED id=${m.id} lead=${lead} stream=${stream} file=${m.file}`
  appendP0Log(stateDir, line)
  deps.say(line)
  return { id: m.id, stream, status: 'grouped', lead }
}

/**
 * One `Fixes-post-merge: pmr-<12 hex>[, pmr-...]` line, anchored at line start (case-sensitive key). Matched per
 * message line rather than via `%(trailers)`: git only parses the LAST paragraph, so a Fixes line followed by a
 * separate `Co-Authored-By` paragraph would otherwise never close its finding.
 */
const FIXES_LINE_RE =
  /^Fixes-post-merge:[ \t]*(pmr-[0-9a-f]{12}(?:[ \t,]+pmr-[0-9a-f]{12})*)[ \t,]*$/

/** Deduped finding ids named by `Fixes-post-merge:` lines anywhere in one commit message. */
function parseFixesPostMergeIds(message: string): string[] {
  const ids = new Set<string>()
  for (const raw of message.split('\n')) {
    const m = FIXES_LINE_RE.exec(raw.trim())
    if (!m) continue
    for (const id of m[1]!.split(/[ \t,]+/)) ids.add(id)
  }
  return [...ids]
}

/**
 * Owner-branch binding: the dispatcher's `fix-p0-<id>` stream, matched against the train's own landed branch set
 * (fast-forward and merge-commit landings alike). Whole-name anchored, so a branch name that merely contains a pmr
 * id elsewhere never binds (`p0IdOfBranch`, post-merge-p0-superseded.mts).
 */
type CloseVia = 'trailer' | 'owner-branch'

/**
 * Close every open finding landed in `base..head`, bound either by a `Fixes-post-merge: <id>` line (`by` = that
 * commit) or by a landed branch named exactly `agents/fix-p0-<id>` (`by` = that branch's pinned landed sha) —
 * fallback/human commits on the owner branch need not carry the trailer. An id bound both ways closes once; the
 * trailer commit wins.
 */
export function closeLandedFixes(
  {
    repo,
    baseSha,
    headSha,
    branches,
    stateDir,
  }: {
    repo: string
    baseSha: string
    headSha: string
    branches: readonly BatchBranch[]
    stateDir: string
  },
  say: (m: string) => void,
): Array<{ id: string; by: string }> {
  const r = spawnSync('git', ['log', '--format=%H%x1f%B%x1e', `${baseSha}..${headSha}`], {
    cwd: repo,
    encoding: 'utf8',
    maxBuffer: 64 << 20,
  })
  if (r.status !== 0)
    throw new Error(`git log ${baseSha}..${headSha} failed: ${oneLine(r.stderr || '')}`)
  const bindings = new Map<string, { by: string; via: CloseVia }>()
  for (const entry of r.stdout.split('\x1e')) {
    const [sha, body] = entry.trim().split('\x1f')
    if (!sha || !body) continue
    for (const id of parseFixesPostMergeIds(body))
      if (!bindings.has(id)) bindings.set(id, { by: sha, via: 'trailer' })
  }
  for (const b of branches) {
    const owner = p0IdOfBranch(b.name)
    if (owner && !bindings.has(owner)) bindings.set(owner, { by: b.sha, via: 'owner-branch' })
  }
  const ledger = ledgerPath(stateDir)
  const closed: Array<{ id: string; by: string }> = []
  for (const [id, { by, via }] of bindings) {
    const f = foldLedger(readLedger(ledger).records).findings.find(x => x.id === id)
    if (!f || f.status !== 'open') {
      const reason = f ? f.status : 'unknown id'
      say(`POST_MERGE_P0_CLOSE_SKIPPED id=${id} by=${by} via=${via} reason=${reason}`)
      continue
    }
    closeFinding(ledger, id, by)
    rmSync(p0ClaimPaths(stateDir, id).pidFile, { force: true })
    const line = `POST_MERGE_P0_CLOSED id=${id} by=${by} via=${via}`
    appendP0Log(stateDir, line)
    say(line)
    closed.push({ id, by })
  }
  return closed
}

export interface P0Status {
  id: string
  ruleId: string
  file: string
  line: number | null
  branch: string | null
  ageSec: number
  owner: string | null
  claim: 'unclaimed' | 'claimed' | 'live' | 'dead' | 'unowned' | 'deferred'
  pid: number | null
  lastDispatchError: { reason: string; ts: string } | null
  /** Structural ticket the P0 is deferred under (latest p0_deferred not superseded by a claim), else null. */
  deferredTicket: string | null
  /** Predecessor P0 of a chained fix-forward (ledgered `p0_chain`), else null. */
  chain: { predecessor: string; predecessorInLedger: boolean } | null
  /** Lead P0 whose stream owns this grouped P0 (ledgered `p0_grouped`); owner/claim/pid are the lead's. */
  groupLead: string | null
}

/** Per open P0: age, owner stream, claim state, last dispatch error (merge-queue-daemon --status). */
export function collectP0Status(
  stateDir: string,
  { isAlive = pidAlive, now = Date.now() }: { isAlive?: IsAlive; now?: number } = {},
): P0Status[] {
  const { findings, owners, deferrals, chains, groups } = foldLedger(
    readLedger(ledgerPath(stateDir)).records,
  )
  return findings.filter(isOpenP0).map(f => {
    const group = groupBoundToLead(groups.get(f.id), owners)
    const o = owners.get(group?.lead ?? f.id)
    const deferred = deferrals.get(f.id)
    const claim: P0Status['claim'] = deferred
      ? 'deferred'
      : !o
        ? 'unclaimed'
        : o.state === 'error'
          ? 'unowned'
          : o.pid !== null && isAlive(o.pid)
            ? o.state === 'dispatched'
              ? 'live'
              : 'claimed'
            : 'dead'
    return {
      id: f.id,
      ruleId: f.ruleId,
      file: f.file,
      line: f.line,
      branch: f.branch,
      ageSec: Math.max(0, Math.round((now - Date.parse(f.ts)) / 1000)),
      owner: group?.stream ?? o?.stream ?? null,
      claim,
      pid: o?.pid ?? null,
      lastDispatchError: o?.lastError ?? null,
      deferredTicket: deferred?.ticket ?? null,
      chain: chainOf(chains.get(f.id)),
      groupLead: group?.lead ?? null,
    }
  })
}

const chainOf = (c: Omit<P0ChainRecord, 'kind'> | undefined): P0Status['chain'] =>
  c ? { predecessor: c.predecessor, predecessorInLedger: c.predecessorInLedger } : null
const chainText = (c: P0Status['chain']): string =>
  c ? ` chain=${c.predecessor}${c.predecessorInLedger ? '' : '(not-in-ledger)'}` : ''

/** Text lines for merge-queue-daemon --status. */
export function p0StatusLines(rows: readonly P0Status[]): string[] {
  if (!rows.length) return ['  post_merge_p0:       -']
  return rows.map(
    p =>
      `  post_merge_p0:       ${p.id} ${p.file}:${p.line ?? '-'} age=${Math.round(p.ageSec / 60)}m ` +
      `owner=${p.owner ?? '-'} claim=${p.claim}${p.deferredTicket ? ` ticket=${p.deferredTicket}` : ''}` +
      chainText(p.chain) +
      `${p.groupLead ? ` lead=${p.groupLead}` : ''}` +
      `${p.lastDispatchError ? ` last_error=${p.lastDispatchError.reason}` : ''}`,
  )
}

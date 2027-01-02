#!/usr/bin/env node
/**
 * regular-look: runs a script that looks at the outside world and opens a backlog item for its owner when it finds
 * something. The weekly timers in `scripts/host-control-plane.json` call it from the repository's root:
 *
 *   node scripts/regular-look.mts --owner <room> [--on-pool] [--now <iso>] <script>
 *
 * The script prints JSON with a `findings` list on stdout and a summary on stderr. Its exit code decides:
 *   0  nothing to report: nothing is filed.
 *   1  something to report: one item that names the findings no earlier item of this script names, done items included.
 *      What an item names is kept in its `ref`, one hash per finding (key order does not count). No new one: no item.
 *   2, any other exit, a signal, or JSON that cannot be read: not checked. The first time only the day is kept, in
 *      `<state>/regular-look/<script>.json`. A look seven or more calendar days later that was not checked either, with
 *      no good look in between, opens one item for the whole streak. A run by hand in between changes nothing.
 * With exit 0 or 1 the JSON may also have a `notChecked` list of sources that could not be read. When it is not empty the
 * findings are filed as above, and the look counts as not checked too: it starts or continues the streak, never ends it.
 *
 * An item is added and claimed by the owner in one write: the backlog drainer would start an open one as a coding job.
 * `--on-pool` runs the script on one pool node at `refs/heads/main`, for a script that needs npm packages: the merge host
 * has none, so none may be imported here either. No node, a lost node or an answer that does not decode is "not checked".
 * `--now` sets the time (tests).
 *
 * Exit 0: the outcome was handled, also when an item was filed; 1: this script could not do its own work (the backlog or
 * its state cannot be read or written), so the finding is filed by the next look; 2: usage.
 */
import { spawnSync } from 'node:child_process'
import { createHash } from 'node:crypto'
import { readFileSync, realpathSync, rmSync } from 'node:fs'
import { join, relative, resolve } from 'node:path'
import { parseArgs } from 'node:util'
import {
  addItem,
  type BacklogItem,
  claimItems,
  defaultBacklogPath,
  isConcreteRepoPath,
  mutateBacklog,
  validateInput,
  writeFileAtomic,
} from './lib/coord-backlog.mts'
import { framedRemoteArgv, nodeShellCommand, unframe } from './lib/heavy-script-offload.mts'
import { resolveKovoStateDir } from './lib/kovo-state-dir.mts'
import { hangCeilingMs } from './lib/lease-hang-policy.mts'
import { newPoolJobId } from './lib/pool-critical-waiter.mts'
import { offloadWithCapacityWait } from './lib/post-job-capacity-wait.mts'
import { wallClock } from './lib/post-job-placement.mts'
import {
  runOnPoolNodeAtRef,
  type RunResult,
  spawnPoolScheduler,
} from './lib/post-job-remote-offload.mts'

const SOURCE = 'regular-look'
const USAGE =
  'usage: node scripts/regular-look.mts --owner <room> [--on-pool] [--now <iso>] <script>\n'
/** As the other small checks that the merge host sends to a node (pool-op.mts). */
const POOL_JOB_KIND = 'merge-train-check'
const DAY_MS = 86_400_000

class UsageError extends Error {}

interface Asked {
  readonly owner: string
  readonly onPool: boolean
  readonly now: Date
  readonly repo: string
  /** Repo-relative. */
  readonly script: string
}
type Look =
  | {
      readonly kind: 'checked'
      readonly answer: unknown
      readonly findings: readonly unknown[]
      /** What the script could not read, in its own words; empty when it read everything. */
      readonly unread: readonly unknown[]
    }
  | { readonly kind: 'not_checked'; readonly reason: string }

const isRecord = (v: unknown): v is Record<string, unknown> =>
  typeof v === 'object' && v !== null && !Array.isArray(v)
const message = (err: unknown): string => (err instanceof Error ? err.message : String(err))

function parseAsked(argv: readonly string[]): Asked {
  const { values, positionals } = parseArgs({
    args: [...argv],
    allowPositionals: true,
    options: {
      owner: { type: 'string' },
      'on-pool': { type: 'boolean', default: false },
      now: { type: 'string' },
    },
  })
  const owner = values.owner?.trim()
  const [path, ...rest] = positionals
  if (!owner) throw new UsageError('--owner is required')
  if (path === undefined || rest.length > 0) throw new UsageError('exactly one script is required')
  const now = values.now === undefined ? new Date() : new Date(values.now)
  if (Number.isNaN(now.getTime())) throw new UsageError(`--now ${values.now} is not a time`)
  const repo = realpathSync(process.cwd())
  const script = relative(repo, realpathSync(resolve(path)))
  if (!isConcreteRepoPath(script)) throw new UsageError(`${path} is not a file below ${repo}`)
  return { owner, onPool: values['on-pool'], now, repo, script }
}

function runHere(a: Asked): RunResult {
  const r = spawnSync(process.execPath, [join(a.repo, a.script)], {
    cwd: a.repo,
    encoding: 'utf8',
    maxBuffer: Number.POSITIVE_INFINITY,
  })
  const ended = r.error?.message ?? (r.signal ? `ended by ${r.signal}` : '')
  return {
    status: r.status,
    stdout: r.stdout ?? '',
    stderr: [r.stderr, ended].filter(Boolean).join('\n'),
  }
}

/** Around the script's own stderr, which comes back in one stream with the lines of the transport. */
const STDERR_FROM = 'KOVO_REGULAR_LOOK_STDERR_FROM'
const STDERR_TO = 'KOVO_REGULAR_LOOK_STDERR_TO'
const nodeCommand = (script: string): string =>
  `echo ${STDERR_FROM} >&2; ${nodeShellCommand([script])}; rc=$?; echo ${STDERR_TO} >&2; exit "$rc"`
/** The lines between the two marks; the whole text when one is missing (the run was cut off). */
function ownStderr(text: string): string {
  const lines = text.split('\n')
  const [from, to] = [lines.indexOf(STDERR_FROM), lines.lastIndexOf(STDERR_TO)]
  return from < 0 || to < from ? text : lines.slice(from + 1, to).join('\n')
}

/** The script's run on a pool node; throws when no node gave an answer. */
function runOnPool(a: Asked): RunResult {
  const env = process.env
  const jobKind = POOL_JOB_KIND
  const timeoutMs = hangCeilingMs(jobKind)
  if (timeoutMs === null) throw new Error(`job kind ${jobKind} has no wall clock`)
  const label = SOURCE
  const say = (line: string): void => void process.stderr.write(`${line}\n`)
  const command = {
    label,
    cwd: a.repo,
    baseRef: 'refs/heads/main',
    argv: framedRemoteArgv(nodeCommand(a.script)),
    writes: [],
    jobKind,
    requiredCap: null,
    jobId: newPoolJobId(),
    timeoutMs,
    env,
    scheduler: spawnPoolScheduler,
    say,
  }
  const out = offloadWithCapacityWait(
    { label, cwd: a.repo, env, jobKind, timeoutMs, clock: wallClock, say },
    wait => runOnPoolNodeAtRef({ ...command, wait }),
  )
  switch (out.where) {
    case 'remote': {
      const run = unframe(out.result, a.script)
      return { ...run, stderr: ownStderr(run.stderr) }
    }
    case 'unplaced':
      throw new Error(`no answer from a pool node: ${out.reason}`)
    case 'local':
      throw new Error('the pool command ran on this host')
  }
}

/** What the exit code and the JSON say. An exit 1 without a finding is no answer: a crash of Node also exits 1. */
function judge(run: RunResult): Look {
  const notChecked = (why: string): Look => ({
    kind: 'not_checked',
    reason: `${why}: ${run.stderr.trim() || 'nothing on stderr'}`,
  })
  if (run.status === null) return notChecked('no exit code')
  if (run.status !== 0 && run.status !== 1) return notChecked(`exit ${run.status}`)
  let answer: unknown
  try {
    answer = JSON.parse(run.stdout)
  } catch (err) {
    return notChecked(`exit ${run.status}, but its JSON cannot be read (${message(err)})`)
  }
  if (!isRecord(answer) || !Array.isArray(answer.findings))
    return notChecked(`exit ${run.status}, but its JSON has no list of findings`)
  const { notChecked: unread = [] } = answer
  if (!Array.isArray(unread))
    return notChecked(`exit ${run.status}, but "notChecked" in its JSON is no list`)
  if (run.status === 0) return { kind: 'checked', answer, findings: [], unread }
  if (answer.findings.length === 0)
    return notChecked('exit 1, but its JSON has an empty list of findings')
  return { kind: 'checked', answer, findings: answer.findings, unread }
}

function look(a: Asked): Look {
  let run: RunResult
  try {
    run = a.onPool ? runOnPool(a) : runHere(a)
  } catch (err) {
    return { kind: 'not_checked', reason: message(err) }
  }
  if (run.stderr) process.stderr.write(run.stderr.endsWith('\n') ? run.stderr : `${run.stderr}\n`)
  return judge(run)
}

const sortKeys = (_key: string, v: unknown): unknown =>
  isRecord(v) ? Object.fromEntries(Object.entries(v).sort(([a], [b]) => (a < b ? -1 : 1))) : v
const findingHash = (finding: unknown): string =>
  createHash('sha256').update(JSON.stringify(finding, sortKeys)).digest('hex').slice(0, 16)

const FINDINGS_REF = 'findings:'
const hashesOf = (row: BacklogItem): string[] =>
  row.ref?.startsWith(FINDINGS_REF) ? row.ref.slice(FINDINGS_REF.length).split(',') : []

/** `items` with one new row, claimed by the owner. */
function withItem(items: readonly BacklogItem[], a: Asked, ref: string, summary: string) {
  const at = a.now.toISOString()
  const input = validateInput(
    {
      source: SOURCE,
      track: 'infra',
      priority: 'p2',
      urgency: 'pull',
      files: [a.script],
      summary,
      ref,
    },
    a.repo,
  )
  const added = addItem(items, input, at)
  const { id } = added.item
  return {
    items: claimItems(added.items, [id], a.owner, at).items,
    result: `filed ${id} for ${a.owner}`,
  }
}

/** One locked backlog write; `plan` sees every row an earlier look at this script filed, done ones too. */
function file(
  a: Asked,
  plan: (
    items: BacklogItem[],
    earlier: readonly BacklogItem[],
  ) => { items: BacklogItem[] | null; result: string },
): string {
  return mutateBacklog(defaultBacklogPath(process.env), items =>
    plan(
      items,
      items.filter(i => i.source === SOURCE && i.files.includes(a.script)),
    ),
  )
}

function fileFindings(a: Asked, answer: unknown, findings: readonly unknown[]): string {
  const byHash = new Map(findings.map(f => [findingHash(f), f]))
  return file(a, (items, earlier) => {
    const naming = earlier.filter(row => hashesOf(row).some(h => byHash.has(h))).map(row => row.id)
    const known = new Set(earlier.flatMap(hashesOf))
    const fresh = [...byHash].filter(([hash]) => !known.has(hash))
    if (fresh.length === 0) return { items: null, result: `known already (${naming.join(', ')})` }
    const said =
      naming.length === 0
        ? `The regular look ${a.script} has something to report.`
        : `The regular look ${a.script} has something new to report beside what ${naming.join(', ')} names: ` +
          `${JSON.stringify(fresh.map(([, finding]) => finding))}.`
    const ref = `${FINDINGS_REF}${fresh.map(([hash]) => hash).join(',')}`
    return withItem(items, a, ref, `${said} Its answer: ${JSON.stringify(answer)}`)
  })
}

const streakFile = (a: Asked): string =>
  join(resolveKovoStateDir(process.env), SOURCE, `${a.script.replaceAll('/', '__')}.json`)

/** Since when no look checked everything, or null outside such a streak. */
function readStreak(path: string): Date | null {
  let text: string
  try {
    text = readFileSync(path, 'utf8')
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === 'ENOENT') return null
    throw err
  }
  const state: unknown = JSON.parse(text)
  const since = new Date(isRecord(state) ? String(state.notCheckedSince) : '')
  if (Number.isNaN(since.getTime())) throw new Error(`${path} holds no time "notCheckedSince"`)
  return since
}

/** Local calendar days: a weekly timer may start some seconds earlier in its minute than the week before. */
const calendarDay = (d: Date): number =>
  Date.UTC(d.getFullYear(), d.getMonth(), d.getDate()) / DAY_MS

function noteNotChecked(a: Asked, reason: string): string {
  const path = streakFile(a)
  const since = readStreak(path)
  if (since === null) {
    writeFileAtomic(path, `${JSON.stringify({ notCheckedSince: a.now.toISOString() })}\n`)
    return 'first week not checked, nothing filed'
  }
  const from = since.toISOString()
  if (calendarDay(a.now) - calendarDay(since) < 7)
    return `first week not checked (since ${from}), nothing filed`
  const ref = `not-checked-since:${from}`
  return file(a, (items, earlier) => {
    const row = earlier.find(i => i.ref === ref)
    if (row) return { items: null, result: `not checked, known already (${row.id})` }
    const summary = `The regular look ${a.script} could not be checked in full, not once since ${from}. The reason now: ${reason}`
    return withItem(items, a, ref, summary)
  })
}

function handle(a: Asked): string {
  const seen = look(a)
  const notChecked = (reason: string): string => {
    process.stderr.write(`regular-look: ${a.script} not checked: ${reason}\n`)
    return noteNotChecked(a, reason)
  }
  if (seen.kind === 'not_checked') return notChecked(seen.reason)
  const { answer, findings, unread } = seen
  const report = (): string =>
    findings.length === 0 ? 'nothing to report' : fileFindings(a, answer, findings)
  if (unread.length === 0) {
    rmSync(streakFile(a), { force: true })
    return report()
  }
  // The streak first: a known finding from one source must not hide that another one is never read.
  const streak = notChecked(`some sources could not be read: ${JSON.stringify(unread)}`)
  return `${report()}; ${streak}`
}

function main(): number {
  let asked: Asked
  try {
    asked = parseAsked(process.argv.slice(2))
  } catch (err) {
    process.stderr.write(`regular-look: ${message(err)}\n${USAGE}`)
    return 2
  }
  try {
    process.stdout.write(`regular-look: ${asked.script}: ${handle(asked)}\n`)
    return 0
  } catch (err) {
    process.stderr.write(`regular-look: ${asked.script}: could not file: ${message(err)}\n`)
    return 1
  }
}

process.exitCode = main()

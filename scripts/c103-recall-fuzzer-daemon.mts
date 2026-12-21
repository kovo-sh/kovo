#!/usr/bin/env node
// @coord-callable: closed-loop $0 C103 recall fuzzer daemon (council dedup, P0 backlog rows, fix briefs)
/**
 * C103 closed-loop recall-fuzzer daemon (`$0`). One tick:
 *   1. skip unless the checkout's HEAD moved since the last conclusive run (`--force` overrides); state lives in
 *      `$KOVO_STATE_DIR/c103-fuzzer-daemon-state.json`;
 *   2. run `scripts/c103-recall-killer-fuzzer.mts --json` (pairwise by default; `--mutator` switches to an explicit
 *      list) or replay a retained fuzzer `--json` report (`--from-report <file>`);
 *   3. triage discoveries (`scripts/lib/c103-recall-fuzzer-triage.mts`): drop ones an open/claimed backlog row tracks
 *      or a still-unmerged council branch owns, group the rest by `(rejectCode, hop)`;
 *   4. per net-new family write a lint-clean fix brief to `$HOME/.cache/kovo/fuzzer-briefs/<slug>.md` and upsert one
 *      P0 `track: recall` coord-backlog row pointing at it; a clean-twin FP files a P0 soundness incident;
 *   5. publish `$HOME/runs/c103-recall-fuzzer-latest.md` atomically.
 *
 * Flags: `--force`, `--dry-run` (run + triage, write nothing), `--json`, `--pairwise` (the default plan, spelled out),
 *   `--sample <n>`, `--seed <int>`, `--mutator <spec>` (repeatable), `--scenario <stem>` (repeatable),
 *   `--registry-only`, `--workers <n>`, `--cell-timeout-ms <ms>`, `--from-report <file>`, `--council-rules <file>`
 *   (JSON `[{council, branch, rejectCodes}]`, replaces the built-in rules), `--main-ref <ref>` (default `origin/main`,
 *   else `main`). `--install-timer [--repo-dir <checkout>]` reconciles the hourly `kovo-c103-recall-fuzzer` systemd
 *   user timer through its single writer, `scripts/sync-host-control-plane.mts` (unit in host-control-plane.json).
 *
 * Placement: the fuzzer is a heavy multi-worker child (lib/heavy-script-offload.mts `runHeavyScript`). A host whose
 * compute-pool registry parks `local` (`disabled: true`) runs it on a pool node at the fuzzed HEAD commit
 * (`pool-scheduler.mjs remote-exec`), never here; an unplaced pick is an inconclusive run (exit 2, state kept).
 *
 * Exit: 0 ran clean / skipped (unchanged HEAD or another run holds the lock), 1 clean-twin FP (alert + incident row),
 *   2 usage, inconclusive fuzzer run, malformed report/state, or a generated brief failing the brief lint.
 */
import { fork, spawnSync, type ChildProcess } from 'node:child_process'
import { mkdirSync, readFileSync } from 'node:fs'
import { homedir, hostname } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import {
  addItem,
  defaultBacklogPath,
  mutateBacklog,
  readBacklog,
  validateInput,
  writeFileAtomic,
} from './lib/coord-backlog.mts'
import {
  COUNCIL_OWNERSHIP_RULES,
  type CleanTwinFp,
  type CouncilOwnershipRule,
  type Discovery,
  familyBacklogInput,
  type FiledFamily,
  fpIncidentInput,
  renderFixBrief,
  renderLiveReport,
  type RunOutcome,
  type StreamState,
  type SuppressedDiscovery,
  triageDiscoveries,
} from './lib/c103-recall-fuzzer-triage.mts'
import { currentOwner, ownerAlive, parseOwnerRecord } from './lib/boot-safe-lock.mts'
import { createLockFile, readLockFile, removeLockIf } from './lib/file-lock.mts'
import { runHeavyScript } from './lib/heavy-script-offload.mts'
import { spawnPoolScheduler } from './lib/post-job-remote-offload.mts'
import { resolveKovoStateDir } from './lib/kovo-state-dir.mts'

const { lintWorkerBrief, neutralizeSecurityBriefText } = (await import(
  new URL('./check-worker-brief.mjs', import.meta.url).href
)) as {
  lintWorkerBrief(text: string): { ok: boolean; findings: { id: string; line: number }[] }
  neutralizeSecurityBriefText(text: string): string
}

const NAME = 'c103-recall-fuzzer-daemon'
const REPO = dirname(import.meta.dirname)
const FUZZER_REL = 'scripts/c103-recall-killer-fuzzer.mts'
const FUZZER_CHILD = '--run-fuzzer-child'
/** pool-profiles kind of a remote fuzzer run: a multi-worker suite-sized job (`--workers` Node children). */
const FUZZER_JOB_KIND = 'worker-gate'
/** A remote fuzzer run's wall budget: inside the hourly timer period, so a hung remote never overlaps the next tick. */
const FUZZER_REMOTE_TIMEOUT_MS = 55 * 60_000
const SYNC = join(REPO, 'scripts', 'sync-host-control-plane.mts')
const STATE_FILE = 'c103-fuzzer-daemon-state.json'
const LOCK_FILE = 'c103-fuzzer-daemon.lock'
const STATE_SCHEMA = 'kovo.c103-fuzzer-daemon-state/v1'

interface Args {
  readonly force: boolean
  readonly dryRun: boolean
  readonly json: boolean
  readonly installTimer: boolean
  readonly repoDir: string | null
  readonly fuzzerArgs: readonly string[]
  readonly fromReport: string | null
  readonly councilRules: string | null
  readonly mainRef: string | null
}

function intArg(flag: string, raw: string, min: number): string {
  if (!/^-?\d+$/.test(raw) || Number(raw) < min)
    throw new Error(`${flag} needs an integer >= ${min}`)
  return raw
}

function parseArgs(argv: readonly string[]): Args {
  let force = false
  let dryRun = false
  let json = false
  let installTimer = false
  let repoDir: string | null = null
  let fromReport: string | null = null
  let councilRules: string | null = null
  let mainRef: string | null = null
  const mutators: string[] = []
  const pass: string[] = []
  const combo: string[] = []
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i]!
    const value = (): string => {
      const v = argv[++i]
      if (v === undefined) throw new Error(`${a} needs a value`)
      return v
    }
    if (a === '--force') force = true
    else if (a === '--dry-run') dryRun = true
    else if (a === '--json') json = true
    else if (a === '--install-timer') installTimer = true
    else if (a === '--repo-dir') repoDir = resolve(value())
    else if (a === '--from-report') fromReport = resolve(value())
    else if (a === '--council-rules') councilRules = resolve(value())
    else if (a === '--main-ref') mainRef = value()
    else if (a === '--pairwise') continue
    else if (a === '--sample') combo.push(a, intArg(a, value(), 1))
    else if (a === '--seed') combo.push(a, intArg(a, value(), Number.MIN_SAFE_INTEGER))
    else if (a === '--mutator') mutators.push(a, value())
    else if (a === '--scenario') pass.push(a, value())
    else if (a === '--registry-only') pass.push(a)
    else if (a === '--workers') pass.push(a, intArg(a, value(), 1))
    else if (a === '--cell-timeout-ms') pass.push(a, intArg(a, value(), 1))
    else throw new Error(`unknown argument ${a}`)
  }
  if (repoDir !== null && !installTimer) throw new Error('--repo-dir needs --install-timer')
  if (mutators.length > 0 && combo.length > 0)
    throw new Error('--mutator is exclusive with --sample / --seed')
  const plan = mutators.length > 0 ? mutators : ['--pairwise', ...combo]
  return {
    force,
    dryRun,
    json,
    installTimer,
    repoDir,
    fuzzerArgs: [...plan, ...pass],
    fromReport,
    councilRules,
    mainRef,
  }
}

// ---- git ------------------------------------------------------------------------------------------------------------

function git(args: readonly string[]): { status: number; out: string } {
  const r = spawnSync('git', args, { cwd: REPO, encoding: 'utf8' })
  if (r.error) throw new Error(`git ${args.join(' ')}: ${r.error.message}`)
  return { status: r.status ?? -1, out: r.stdout.trim() }
}

function refExists(ref: string): boolean {
  const r = git(['rev-parse', '--verify', '--quiet', `${ref}^{commit}`])
  if (r.status === 0) return true
  if (r.status === 1) return false
  throw new Error(`git rev-parse ${ref} exited ${r.status}`)
}

function resolveMainRef(explicit: string | null): string {
  if (explicit !== null) {
    if (!refExists(explicit)) throw new Error(`--main-ref ${explicit} does not resolve`)
    return explicit
  }
  const hit = ['origin/main', 'main'].find(refExists)
  if (hit === undefined) throw new Error('neither origin/main nor main resolves; pass --main-ref')
  return hit
}

function streamState(branch: string, mainRef: string): StreamState {
  const ref = [`refs/remotes/origin/${branch}`, `refs/heads/${branch}`].find(refExists)
  if (ref === undefined) return { kind: 'absent' }
  const r = git(['merge-base', '--is-ancestor', ref, mainRef])
  if (r.status === 0) return { kind: 'merged', ref }
  if (r.status === 1) return { kind: 'active', ref }
  throw new Error(`git merge-base --is-ancestor ${ref} ${mainRef} exited ${r.status}`)
}

// ---- inputs ---------------------------------------------------------------------------------------------------------

const isObj = (v: unknown): v is Record<string, unknown> =>
  typeof v === 'object' && v !== null && !Array.isArray(v)
const isStrList = (v: unknown): v is string[] =>
  Array.isArray(v) && v.every(x => typeof x === 'string' && x.length > 0)

function decodeCouncilRules(raw: unknown, file: string): CouncilOwnershipRule[] {
  if (!Array.isArray(raw)) throw new Error(`${file}: council rules must be a JSON array`)
  return raw.map((r, i) => {
    if (
      !isObj(r) ||
      typeof r.council !== 'string' ||
      typeof r.branch !== 'string' ||
      !isStrList(r.rejectCodes)
    )
      throw new Error(`${file}[${i}]: needs {council, branch, rejectCodes: string[]}`)
    return { council: r.council, branch: r.branch, rejectCodes: r.rejectCodes }
  })
}

interface FuzzerReport {
  readonly seeds: number
  readonly mutators: number
  readonly cells: number
  readonly elapsedMs: number
  readonly appliedCount: number
  readonly invalidCells: number
  readonly discoveries: readonly Discovery[]
  readonly cleanTwinFps: readonly CleanTwinFp[]
}

/** The fuzzer's `--json` report, decoded fail-closed (a malformed report is never read as "no discoveries"). */
function decodeFuzzerReport(text: string, origin: string): FuzzerReport {
  let v: unknown
  try {
    v = JSON.parse(text)
  } catch (err) {
    throw new Error(`${origin}: not JSON (${err instanceof Error ? err.message : String(err)})`)
  }
  const bad = (what: string): never => {
    throw new Error(`${origin}: malformed fuzzer report (${what})`)
  }
  if (!isObj(v)) return bad('not an object')
  if (!Array.isArray(v.seeds) || !Array.isArray(v.cells)) return bad('seeds/cells')
  if (typeof v.mutators !== 'number' || typeof v.elapsedMs !== 'number')
    return bad('mutators/elapsedMs')
  if (typeof v.appliedCount !== 'number' || !Array.isArray(v.invalid))
    return bad('appliedCount/invalid')
  if (!Array.isArray(v.discoveries) || !Array.isArray(v.cleanTwinFps))
    return bad('discoveries/cleanTwinFps')
  const discoveries = v.discoveries.map((d): Discovery => {
    if (
      !isObj(d) ||
      typeof d.mutation !== 'string' ||
      typeof d.rejectCode !== 'string' ||
      (d.hop !== 'kernel' && d.hop !== 'host') ||
      !isStrList(d.seeds)
    )
      return bad(`discovery ${JSON.stringify(d)}`)
    return { mutation: d.mutation, rejectCode: d.rejectCode, hop: d.hop, seeds: d.seeds }
  })
  const cleanTwinFps = v.cleanTwinFps.map((c): CleanTwinFp => {
    if (!isObj(c) || typeof c.seed !== 'string' || typeof c.mutation !== 'string')
      return bad(`clean-twin FP ${JSON.stringify(c)}`)
    return { seed: c.seed, mutation: c.mutation }
  })
  return {
    seeds: v.seeds.length,
    mutators: v.mutators,
    cells: v.cells.length,
    elapsedMs: v.elapsedMs,
    appliedCount: v.appliedCount,
    invalidCells: v.invalid.length,
    discoveries,
    cleanTwinFps,
  }
}

type FuzzRun =
  | { readonly kind: 'report'; readonly report: FuzzerReport }
  | { readonly kind: 'inconclusive'; readonly detail: string }

/**
 * The fuzzer's own verdict gate (c103-recall-killer-fuzzer.mts exit codes), applied to every decoded report whether
 * it came from a live child or `--from-report`: a clean-twin FP is a verdict (exit 1); otherwise unscorable cells or
 * a vacuous run (no seeds / no mutator applied) have no verdict (exit 2) and must never read as "clean".
 */
function fuzzRunOf(report: FuzzerReport): FuzzRun {
  if (report.cleanTwinFps.length > 0) return { kind: 'report', report }
  if (report.invalidCells > 0)
    return {
      kind: 'inconclusive',
      detail: `${report.invalidCells} mutant cell(s) could not be scored`,
    }
  if (report.seeds === 0 || report.appliedCount === 0)
    return {
      kind: 'inconclusive',
      detail: `VACUOUS seeds=${report.seeds} applied=${report.appliedCount}: nothing was fuzzed`,
    }
  return { kind: 'report', report }
}

/** The fuzzer's exit + stdout as a FuzzRun: exit 0 (clean) and 1 (clean-twin FP) carry a full report. */
function fuzzRunOfExit(r: { status: number | null; stdout: string; stderr: string }): FuzzRun {
  if (r.status !== 0 && r.status !== 1) {
    const tail = r.stderr.trim().split('\n').slice(-3).join(' | ')
    return { kind: 'inconclusive', detail: `fuzzer exit=${r.status ?? 'signal'}: ${tail}` }
  }
  try {
    return fuzzRunOf(decodeFuzzerReport(r.stdout, 'fuzzer'))
  } catch (e) {
    return { kind: 'inconclusive', detail: e instanceof Error ? e.message : String(e) }
  }
}

/** Run the fuzzer at `mainSha`: here (`local` enabled), else on a pool node (module doc "Placement"). */
function runFuzzerChild(args: readonly string[], mainSha: string): FuzzRun {
  const out = runHeavyScript({
    label: NAME,
    cwd: REPO,
    baseRef: mainSha,
    args: [FUZZER_REL, ...args, '--json'],
    writes: [],
    jobKind: FUZZER_JOB_KIND,
    timeoutMs: FUZZER_REMOTE_TIMEOUT_MS,
    env: process.env,
    runLocal: (argv, cwd) => {
      // stderr streams live (progress); a spawn error / signal leaves status null (inconclusive).
      const r = spawnSync(argv[0]!, argv.slice(1), {
        cwd,
        stdio: ['ignore', 'pipe', 'inherit'],
        encoding: 'utf8',
        maxBuffer: 256 << 20,
      })
      const why = r.error
        ? `fuzzer spawn: ${r.error.message}`
        : r.signal
          ? `signal ${r.signal}`
          : ''
      return { status: r.error ? null : r.status, stdout: r.stdout ?? '', stderr: why }
    },
    scheduler: spawnPoolScheduler,
    say: line => void process.stderr.write(`${line}\n`),
  })
  if (out.where === 'unplaced')
    return { kind: 'inconclusive', detail: `fuzzer not placed (${out.cause}): ${out.reason}` }
  if (out.where === 'remote') process.stderr.write(out.result.stderr)
  return fuzzRunOfExit(out.result)
}

let activeChild: ChildProcess | null = null

/** Keep the daemon's signal handler responsive while the placement lease covers the blocking pool command. */
function runFuzzer(args: readonly string[], mainSha: string): Promise<FuzzRun> {
  const child = fork(import.meta.filename, [FUZZER_CHILD, mainSha, ...args], {
    cwd: REPO,
    detached: true,
    stdio: ['ignore', 'ignore', 'inherit', 'ipc'],
  })
  activeChild = child
  return new Promise(done => {
    let result: FuzzRun | undefined
    let error: Error | undefined
    child.once('message', message => {
      result = message as FuzzRun
    })
    child.once('error', err => {
      error = err
    })
    child.once('close', (code, signal) => {
      activeChild = null
      done(
        code === 0 && result
          ? result
          : {
              kind: 'inconclusive',
              detail:
                error?.message ?? `fuzzer runner exited ${code ?? signal} without a usable result`,
            },
      )
    })
  })
}

// ---- state + lock ---------------------------------------------------------------------------------------------------

interface DaemonState {
  readonly lastMainSha: string
  readonly lastRunAt: string
}

function readState(file: string): DaemonState | null {
  let text: string
  try {
    text = readFileSync(file, 'utf8')
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === 'ENOENT') return null
    throw err
  }
  const v: unknown = JSON.parse(text)
  if (
    !isObj(v) ||
    v.schema !== STATE_SCHEMA ||
    typeof v.lastMainSha !== 'string' ||
    typeof v.lastRunAt !== 'string'
  )
    throw new Error(`${file}: malformed daemon state`)
  return { lastMainSha: v.lastMainSha, lastRunAt: v.lastRunAt }
}

type LockClaim =
  | { readonly kind: 'held'; readonly text: string }
  | { readonly kind: 'busy'; readonly holder: string }

function claimLock(lock: string): LockClaim {
  const text = JSON.stringify({ pid: process.pid, owner: currentOwner() })
  for (;;) {
    if (createLockFile(lock, text)) return { kind: 'held', text }
    const cur = readLockFile(lock)
    if (cur === null) continue
    // Fail closed: only a holder proven dead on this host is taken over. An unparseable record names no PID to
    // probe and another host's holder cannot be judged from here, so both stay busy (never take over a foreign lock).
    const holder = parseOwnerRecord(cur.text)
    if (holder === null) return { kind: 'busy', holder: cur.text }
    const foreign = holder.owner !== null && holder.owner.host !== hostname()
    if (foreign || ownerAlive(holder.pid, holder.owner)) return { kind: 'busy', holder: cur.text }
    removeLockIf(lock, now => now.text === cur.text)
  }
}

// ---- main -----------------------------------------------------------------------------------------------------------

function installTimer(repoDir: string | null): number {
  const r = spawnSync(
    process.execPath,
    [SYNC, ...(repoDir !== null ? ['--repo-dir', repoDir] : [])],
    { stdio: 'inherit' },
  )
  if (r.error) throw new Error(`sync-host-control-plane: ${r.error.message}`)
  return r.status ?? 2
}

/** The run summary: JSON on stdout under `--json`, one status line on stderr always. */
function emit(json: boolean, summary: Record<string, unknown>, line: string): void {
  if (json) process.stdout.write(`${JSON.stringify(summary, null, 2)}\n`)
  process.stderr.write(`${NAME}: ${line}\n`)
}

async function main(): Promise<number> {
  let args: Args
  try {
    args = parseArgs(process.argv.slice(2))
  } catch (err) {
    process.stderr.write(`${NAME}: ${err instanceof Error ? err.message : String(err)}\n`)
    return 2
  }
  if (args.installTimer) return installTimer(args.repoDir)

  const stateDir = resolveKovoStateDir(process.env)
  const stateFile = join(stateDir, STATE_FILE)
  const mainSha = git(['rev-parse', 'HEAD']).out
  const mainRef = resolveMainRef(args.mainRef)
  const prior = readState(stateFile)
  if (!args.force && prior?.lastMainSha === mainSha) {
    emit(
      args.json,
      { status: 'skipped_unchanged', mainSha },
      `SKIP main ${mainSha.slice(0, 12)} already fuzzed`,
    )
    return 0
  }
  const rules =
    args.councilRules === null
      ? COUNCIL_OWNERSHIP_RULES
      : decodeCouncilRules(JSON.parse(readFileSync(args.councilRules, 'utf8')), args.councilRules)

  const lock = join(stateDir, LOCK_FILE)
  mkdirSync(stateDir, { recursive: true, mode: 0o700 })
  // Arm the SIGTERM handler before the lock becomes visible: a signal that lands right after the claim must still
  // stop the fuzzer child, release the lock and exit 143 rather than die on the default action with the lock held.
  let held: string | null = null
  const release = (): void => {
    const text = held
    if (text !== null) removeLockIf(lock, cur => cur.text === text)
  }
  process.once('SIGTERM', () => {
    if (activeChild?.pid) {
      try {
        process.kill(-activeChild.pid, 'SIGTERM')
      } catch (err) {
        if ((err as NodeJS.ErrnoException).code !== 'ESRCH')
          process.stderr.write(`${NAME}: ${err}\n`)
      }
    }
    release()
    process.exit(143)
  })
  const claim = claimLock(lock)
  if (claim.kind === 'busy') {
    emit(
      args.json,
      { status: 'busy', holder: claim.holder },
      `BUSY another run holds ${LOCK_FILE} (${claim.holder})`,
    )
    return 0
  }
  held = claim.text
  try {
    return await tick(args, { mainSha, mainRef, rules, stateFile })
  } finally {
    release()
  }
}

async function tick(
  args: Args,
  ctx: {
    mainSha: string
    mainRef: string
    rules: readonly CouncilOwnershipRule[]
    stateFile: string
  },
): Promise<number> {
  const now = new Date().toISOString()
  const reportPath = join(homedir(), 'runs', 'c103-recall-fuzzer-latest.md')
  const briefDir = join(homedir(), '.cache', 'kovo', 'fuzzer-briefs')
  const backlogPath = defaultBacklogPath(process.env)
  const streams = new Map(
    ctx.rules.map(r => [r.branch, streamState(r.branch, ctx.mainRef)] as const),
  )
  const publish = (
    outcome: RunOutcome,
    counts: FuzzerReport | null,
    filed: readonly FiledFamily[],
    suppressed: readonly SuppressedDiscovery[],
  ): void => {
    if (args.dryRun) return
    const view = {
      now,
      mainSha: ctx.mainSha,
      mainRef: ctx.mainRef,
      counts,
      outcome,
      filed,
      suppressed,
      streams,
    }
    writeFileAtomic(reportPath, renderLiveReport(view))
  }

  const run: FuzzRun =
    args.fromReport !== null
      ? fuzzRunOf(decodeFuzzerReport(readFileSync(args.fromReport, 'utf8'), args.fromReport))
      : await runFuzzer(args.fuzzerArgs, ctx.mainSha)
  if (run.kind === 'inconclusive') {
    publish({ kind: 'inconclusive', detail: run.detail }, null, [], [])
    const line = `INCONCLUSIVE ${run.detail} (state not advanced)`
    emit(args.json, { status: 'inconclusive', detail: run.detail }, line)
    return 2
  }
  const report = run.report
  const activeStreams = new Set([...streams].flatMap(([b, s]) => (s.kind === 'active' ? [b] : [])))
  const triage = triageDiscoveries({
    discoveries: report.discoveries,
    existingBacklog: readBacklog(backlogPath),
    activeStreams,
    councilOwnershipRules: ctx.rules,
  })

  const briefs = triage.actionable.map(group => {
    // Machine-generated: auto-neutralize prose; a finding left in a verbatim span still fails closed below.
    const text = neutralizeSecurityBriefText(renderFixBrief(group, { mainSha: ctx.mainSha, now }))
    return { group, text, path: join(briefDir, `${group.slug}.md`), lint: lintWorkerBrief(text) }
  })
  const lintFailed = briefs.filter(b => !b.lint.ok)
  for (const b of lintFailed)
    process.stderr.write(
      `${NAME}: BRIEF_LINT_FAIL ${b.group.slug} ${b.lint.findings.map(f => `${f.id}@L${f.line}`).join(',')}\n`,
    )
  const ready = briefs.filter(b => b.lint.ok)
  const fp =
    report.cleanTwinFps.length > 0 ? fpIncidentInput(ctx.mainSha, report.cleanTwinFps) : null

  let filed: FiledFamily[]
  let incident = fp?.ref ?? ''
  if (args.dryRun) {
    filed = ready.map(b => ({ group: b.group, briefPath: b.path, backlog: { kind: 'dry_run' } }))
  } else {
    for (const b of ready) writeFileAtomic(b.path, b.text)
    const results = mutateBacklog(backlogPath, items => {
      let next = items
      const out: { id: string; action: string }[] = []
      for (const input of [
        ...ready.map(b => familyBacklogInput(b.group, b.path)),
        ...(fp ? [fp] : []),
      ]) {
        const added = addItem(next, validateInput(input, process.cwd()), now, {
          preserveTrack: true,
        })
        next = added.items
        out.push({ id: added.item.id, action: added.action })
      }
      return { items: next, result: out }
    })
    filed = ready.map((b, i) => ({
      group: b.group,
      briefPath: b.path,
      backlog: { kind: 'filed', id: results[i]!.id, action: results[i]!.action },
    }))
    if (fp) incident = results[ready.length]!.id
  }

  const outcome: RunOutcome =
    report.cleanTwinFps.length > 0
      ? { kind: 'fp_alert', fps: report.cleanTwinFps, incident }
      : { kind: 'clean' }
  if (!args.dryRun) {
    publish(outcome, report, filed, triage.suppressed)
    writeFileAtomic(
      ctx.stateFile,
      `${JSON.stringify({ schema: STATE_SCHEMA, lastMainSha: ctx.mainSha, lastRunAt: now }, null, 2)}\n`,
    )
  }
  const summary = {
    status: outcome.kind,
    dryRun: args.dryRun,
    mainSha: ctx.mainSha,
    mainRef: ctx.mainRef,
    seeds: report.seeds,
    mutators: report.mutators,
    cells: report.cells,
    elapsedMs: report.elapsedMs,
    fp: report.cleanTwinFps.length,
    discoveries: report.discoveries.length,
    netNew: filed.map(f => ({
      rejectCode: f.group.rejectCode,
      hop: f.group.hop,
      ref: f.group.ref,
      mutations: f.group.members.map(m => m.mutation),
      briefPath: f.briefPath,
      backlog: f.backlog,
    })),
    suppressed: triage.suppressed.map(s => ({
      key: s.key,
      hop: s.discovery.hop,
      reason: s.reason,
    })),
    briefLintFailures: lintFailed.map(b => b.group.slug),
    streams: Object.fromEntries(streams),
    ...(fp ? { incident } : {}),
    reportPath: args.dryRun ? null : reportPath,
  }
  emit(
    args.json,
    summary,
    `${outcome.kind === 'fp_alert' ? 'FP_ALERT' : 'OK'} main=${ctx.mainSha.slice(0, 12)} seeds=${report.seeds} ` +
      `cells=${report.cells} fp=${report.cleanTwinFps.length} discoveries=${report.discoveries.length} ` +
      `net_new_families=${filed.length} suppressed=${triage.suppressed.length}${args.dryRun ? ' (dry run)' : ''}`,
  )
  if (outcome.kind === 'fp_alert') return 1
  return lintFailed.length > 0 ? 2 : 0
}

// Any fault (git, malformed state/report/rules, fs) is exit 2.
async function entry(): Promise<number> {
  if (process.argv[2] !== FUZZER_CHILD) return main()
  const [, , , sha, ...args] = process.argv
  if (!process.send || !sha || !/^[0-9a-f]{40}$/.test(sha))
    throw new Error('fuzzer runner requires daemon IPC and a commit SHA')
  process.send(runFuzzerChild(args, sha))
  return 0
}

process.exitCode = await entry().catch((err: unknown) => {
  process.stderr.write(`${NAME}: ${err instanceof Error ? err.message : String(err)}\n`)
  return 2
})

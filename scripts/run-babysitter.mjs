#!/usr/bin/env node
/**
 * run-babysitter: two-layer ACTIVE babysitter for long-running benchmark / warm-farm race / KVM VM commands
 * (`arena-cluster-race.mjs`, `oss-dogfood-vm.sh`, `kovo-bench`, ...) so a doomed multi-cell run is never waited
 * on blindly after cell #1 already died or hit a clean-twin FP.
 *
 *   node scripts/run-babysitter.mjs [--tag <run-tag>] [--out <incident.json>] [--nodes <w1,w2,w3>] [--run-dir <dir>]
 *     [--auto-fix] [--babysit-cmd <shell-cmd>] [--fix-cmd <shell-cmd>] [--model sol|opus] [--grace-ms <ms>]
 *     -- <command> [args...]
 *
 * Layer 1 ($0 LLM): spawns <command> in its OWN process group (`detached: true`, so `-pid` is exactly the wrapped
 * tree) with a unique `KOVO_RUN_TAG`, tees stdout/stderr to the console and a per-attempt log under the kovo scratch dir
 * (`$KOVO_TMPDIR`, default `~/.cache/kovo/tmp`, never `/tmp`) and classifies every line as it streams:
 *   cell-done lines (`[cell-done] ...` or `arena-cluster-race.mjs`'s `[arena-cluster] cell-done ...`) with
 *   `status=fail|premature` or `fp=<n>=1+`, `SMOKE_PREFLIGHT_FAIL`, `FAIRNESS_VIOLATION`,
 *   `PREMATURE_NON_BUDGET_STOP`, `TARGET_LIVENESS_LOST`, `TWIN_CELL_FAILED`, and a non-zero child exit.
 *   Live `[cell-tick]` heartbeats (`scripts/lib/arena-cell-tick.ts`, every `KOVO_CELL_TICK_SEC`) catch a doomed
 *   cell mid-run: `fp>=1` (twin_fp), `exit127>=maxExit127` (sandbox_exit127), `t>=stallSec` with
 *   `turns>=stallTurns` and `prove=0` (zero_prove_stall), `rej>=rejectCliff` with `conf=0`
 *   (dominant_reject_cliff), thresholds from the shared CELL_TICK_THRESHOLDS. Each (cell, rule) is recorded once.
 * A run that exits 0 with zero anomalies writes `{ verdict: "GREEN", babysitterInvocations: 0 }` and never
 * invokes an LLM.
 *
 * Deterministic abort (still Layer 1, 0 s LLM wait): `twin_fp`, or a `[contract-trip] tag=.. nonce=.. run=.. sev=.. id=..`
 * line (`contract_hard_abort`), aborts the run at once and exits 3 (`TWIN_FP_OVERRIDDEN` / `CONTRACT_HARD_ABORT`), also
 * while a diagnosis of an earlier soft anomaly is in flight (it is cancelled). A trip line counts only at a line start
 * with this attempt's `KOVO_RUN_TAG` and `KOVO_TRIP_NONCE`. The nonce goes to the wrapped host coordinator only: it is
 * masked in the console tee, run log, brief and report, stripped from diagnosis / fix sessions, and a coordinator must
 * never forward it into a target or sandbox. Only `--auto-fix` diagnoses such a run, after the abort.
 *
 * Layer 2 (pinned dispatch model, default `sol` = gpt-6.2-sol, so triage never hits an Opus turn-1 exit 42):
 * on the FIRST other anomaly (cells still running) a read-only diagnostic session is dispatched (`node
 * scripts/kovo-dispatch.mjs --stream babysit-<tag> --mode research --model sol --pool auto --out <report>
 * --prompt-file <brief> --attach <run-snapshot.log>`, so it also runs on a remote pool node; `--babysit-cmd` replaces it in hermetic tests and gets
 * KOVO_BABYSIT_BRIEF / KOVO_BABYSIT_OUT / KOVO_BABYSIT_TAG / KOVO_BABYSIT_TRIGGER). The brief carries structured
 * metadata only (tag, argv, nodes, log path, the redacted trigger line), with the `os.homedir()` prefix rewritten
 * to `$HOME` (scripts/check-worker-brief.mjs rejects host home paths). Its report must hold one JSON verdict:
 *   { "verdict": "CONTINUE|ABORT_SYSTEMIC|ABORT_TWIN_FP", "rootCause", "fileLine", "isKernelFile",
 *     "recommendedFixLease": [..], "fixSummary" }
 * ABORT_* -> surgical abort (`scripts/lib/run-babysitter-abort.mts`): stop the run's `kovo-run-<tag>.scope` unit when the
 * babysitter is not inside it, then SIGTERM (SIGKILL after `--grace-ms`) the wrapped child's process group and every
 * process whose environment carries this exact `KOVO_RUN_TAG` (or, with `--run-dir`, an `arena-race.ts` cmdline naming
 * that run dir), on this host and on every `--nodes` host (ssh). A process the OS refuses to signal is reported.
 * The sweep never touches `kovo-dispatch`, `dispatch-worker` or `claude` processes. Nothing on disk is deleted:
 * `kovo.sqlite`, JSON reports, cassettes and the run log stay for forensics.
 *
 * `--auto-fix` (opt-in): an ABORT_* verdict with a non-empty `recommendedFixLease` + `fixSummary` that touches no
 * confirmation-kernel file (`isKernelFile !== false`, a `scripts/kernel-manifest.json` file, or `src/server/kernel/`
 * all count; an unreadable manifest fails closed) dispatches ONE `kovo-dispatch.mjs --stream babysit-fix-<tag>
 * --model opus --pool auto --auto-merge` fix stream (`--fix-cmd` in tests); on exit 0 the command is re-launched
 * once, babysat again, under a fresh `KOVO_RUN_TAG` (a single structured post-fix verification, no retry loop).
 * Kernel leases never auto-merge: `autoFixStatus: "requires_r305_review"` plus a `--kernel-review --hold` command.
 *
 * Infra error counters (`scripts/lib/infra-error-counters.mts`, always on, $0 LLM): every captured stdout/stderr line,
 * the readable artifact paths it mentions and `--run-dir` are scanned for tool-level infra failures (browser launch
 * unavailable, `/kovo-shared` / `/kovo-scratch` EACCES, missing core binary). Counts land in `infraErrors` (report +
 * each attempt) and the summary (`infraErrors=0` | `infraErrors=N(classes=...)`). `--fail-on-infra-errors` (smoke
 * gates) turns a clean exit into `INFRA_ERROR_GATE_FAIL` (exit 4) when `infraErrors.total > 0`. Dead worker shells
 * (`sandboxDeadShell`: `sandbox_dead_shell_mid_run` / `infra_dead_shell`) refuse GREEN in every mode (`INFRA_DEAD_SHELL`).
 * A skipped expected lab DB plant (`dbPlantSkipped`: `infra_db_plant_skipped`) likewise refuses GREEN
 * (`INFRA_DB_PLANT_SKIPPED`, exit 4).
 *
 * Operator SIGINT/SIGTERM forwards to the run, never wakes a diagnosis or auto-fix, and exits `INTERRUPTED`
 * with 128+signal (130 for Ctrl-C).
 *
 * The incident report JSON goes to `--out` (default `<scratch>/run-babysitter-<tag>.json`); stdout gets a <=8-line
 * summary. Exit: 0 green (or CONTINUE + child exit 0 + no twin FP), 3 aborted / twin FP / contract trip, 4 infra error gate,
 * 2 usage, 1 babysitter error, 128+signal interrupted, else child's code.
 */

import { randomBytes } from 'node:crypto'
import {
  appendFileSync,
  existsSync,
  mkdirSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import {
  createSecretMask,
  redactLine,
  sanitizeHomePaths,
  writeGeneratedBrief,
} from './lib/log-redact.mts'
import { basename, dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { formatWorkerBriefArgv } from './lib/worker-brief-argv.mts'
import { loadKernelManifest } from './lib/kovo-dispatch-kernel-review-lane.mts'
import { ensureKovoTmpEnv, resolveKovoTmpDir } from './lib/kovo-tmpdir.mjs'
import { createInfraErrorTracker } from './lib/infra-error-counters.mts'
import { CELL_TICK_THRESHOLDS, classifyLine } from './lib/run-babysitter-classify.mts'
import { loadPoolConfig } from './lib/pool-registry.mts'
import { sshExec } from './lib/pool-ssh-exec.mts'
import { ProcessGroupSet, reapGroup } from './lib/process-group-reaper.mts'
import { RUN_TAG_RE as TAG_RE, resolveSweepNodes } from './lib/pool-run-tag.mts'
import { abortRun, SIGKILL_GRACE_MS } from './lib/run-babysitter-abort.mts'
import { snapshotRunLog } from './lib/run-babysitter-log-snapshot.mts'
import { DISPATCH_STREAM_RE } from './lib/merge-train-stream-key.mts'
import { generatedRawFactsLine } from './lib/raw-facts-justification.mts'
import {
  ABORT_VERDICTS,
  attemptVerdict,
  BABYSIT_VERDICTS,
  BABYSITTER_ERROR_EXIT_CODE,
  infraErrorGate,
  interruptedGate,
  isAbortVerdict,
  isDeterministicAbort,
  parseVerdictReport,
  summarize,
  USAGE_EXIT_CODE,
} from './lib/run-babysitter-exit.mts'

export const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
export const REPORT_SCHEMA = 'kovo.run-babysitter/v1'
/** Shared with scripts/velocity-watchdog.mjs. */
export { redactLine } from './lib/log-redact.mts'
export { CELL_TICK_THRESHOLDS, classifyCellTick } from './lib/run-babysitter-classify.mts'
/** Verdict / exit-code authority (`scripts/lib/run-babysitter-exit.mts`). */
export {
  ABORT_EXIT_CODE,
  ABORT_VERDICTS,
  BABYSIT_VERDICTS,
  BABYSITTER_ERROR_EXIT_CODE,
  INFRA_ERROR_GATE_EXIT_CODE,
  infraErrorGate,
  parseVerdictReport,
  summarize,
  TWIN_FP_OVERRIDDEN,
  USAGE_EXIT_CODE,
} from './lib/run-babysitter-exit.mts'
/** kovo-dispatch's stream contract; derived babysit / fix stream names must satisfy it. */
const KERNEL_DIR_PREFIX = 'src/server/kernel/'
const KERNEL_MANIFEST_REL = 'scripts/kernel-manifest.json'

export const USAGE = `Usage: node scripts/run-babysitter.mjs [--tag <run-tag>] [--out <incident.json>] [--nodes <w1,w2>]
    [--run-dir <dir>] [--auto-fix] [--babysit-cmd <shell-cmd>] [--fix-cmd <shell-cmd>] [--model sol|opus]
    [--grace-ms <ms>] [--fail-on-infra-errors] -- <command> [args...]`

export class BabysitterUsageError extends Error {}

/** Diagnostic-session models (kovo-dispatch aliases); `sol` is the default, `--model` overrides it. */
export const DIAG_MODELS = Object.freeze(['sol', 'opus'])
export const DEFAULT_DIAG_MODEL = 'sol'

/** @param {string[]} argv */
export function parseArgs(argv) {
  const sep = argv.indexOf('--')
  if (sep < 0 || sep === argv.length - 1)
    throw new BabysitterUsageError('missing `-- <command> [args...]`')
  const opts = {
    tag: '',
    out: '',
    nodes: [],
    runDir: '',
    autoFix: false,
    failOnInfraErrors: false,
    babysitCmd: '',
    fixCmd: '',
    model: DEFAULT_DIAG_MODEL,
  }
  opts.graceMs = SIGKILL_GRACE_MS
  opts.tickThresholds = { ...CELL_TICK_THRESHOLDS }
  opts.command = argv.slice(sep + 1)
  const flags = argv.slice(0, sep)
  for (let i = 0; i < flags.length; i++) {
    const flag = flags[i]
    const take = () => {
      const v = flags[++i]
      if (v === undefined || v.startsWith('--'))
        throw new BabysitterUsageError(`${flag} needs a value`)
      return v
    }
    if (flag === '--auto-fix') opts.autoFix = true
    else if (flag === '--fail-on-infra-errors') opts.failOnInfraErrors = true
    else if (flag === '--tag') opts.tag = take()
    else if (flag === '--out') opts.out = resolve(take())
    else if (flag === '--nodes')
      opts.nodes = take()
        .split(',')
        .map(s => s.trim())
        .filter(Boolean)
    else if (flag === '--run-dir') opts.runDir = take()
    else if (flag === '--babysit-cmd') opts.babysitCmd = take()
    else if (flag === '--fix-cmd') opts.fixCmd = take()
    else if (flag === '--model') {
      opts.model = take()
      if (!DIAG_MODELS.includes(opts.model))
        throw new BabysitterUsageError(`--model must be ${DIAG_MODELS.join('|')}`)
    } else if (flag === '--grace-ms') {
      opts.graceMs = Number(take())
      if (!Number.isInteger(opts.graceMs) || opts.graceMs < 0)
        throw new BabysitterUsageError('--grace-ms must be a non-negative integer')
    } else throw new BabysitterUsageError(`unknown flag ${flag}`)
  }
  if (opts.tag) assertTag(opts.tag)
  // The post-fix relaunch derives its own tag: validate it up front, never after the fix merged.
  if (opts.tag && opts.autoFix) assertTag(relaunchTag(opts.tag))
  return opts
}

function assertTag(tag) {
  if (!TAG_RE.test(tag)) throw new BabysitterUsageError(`--tag must match ${TAG_RE}`)
  for (const s of [babysitStreamName(tag), fixStreamName(tag)]) {
    if (!DISPATCH_STREAM_RE.test(s))
      throw new BabysitterUsageError(
        `derived stream ${s} violates kovo-dispatch ${DISPATCH_STREAM_RE}`,
      )
  }
}

export const newRunTag = (now = Date.now(), pid = process.pid) =>
  `babysit-${now.toString(36)}-${pid}`
const tagCore = tag => tag.replace(/^babysit-/, '')
export const babysitStreamName = tag => `babysit-${tagCore(tag)}`
export const fixStreamName = tag => `babysit-fix-${tagCore(tag)}`
export const relaunchTag = tag => `${tag}-relaunch`

/** Lease paths that are confirmation-kernel files (manifest entries, the manifest itself, `src/server/kernel/**`). */
export function kernelLeaseHits(lease, kernelFiles) {
  const hit = p =>
    kernelFiles.has(p) || p === KERNEL_MANIFEST_REL || p.startsWith(KERNEL_DIR_PREFIX)
  return [...new Set(lease.filter(hit))].sort()
}

/** Env var handing the wrapped host coordinator its `[contract-trip]` nonce. */
const TRIP_NONCE_ENV = 'KOVO_TRIP_NONCE'

/** Environment of an aux (diagnosis / fix) session: never a trip nonce, not even an outer babysitter's. */
function auxEnv(extra) {
  const { [TRIP_NONCE_ENV]: _nonce, ...env } = ensureKovoTmpEnv(process.env)
  return { ...env, ...extra }
}

/**
 * Spawn a shell command / argv (own process group, tracked in `ctx.groups` so operator signals escalate
 * SIGTERM -> SIGKILL to it) with inherited-to-stderr output; resolves its exit code (127 on spawn error).
 */
function runAux(ctx, argv, env, onSpawn = () => {}) {
  return new Promise(res => {
    const child = ctx.groups.spawn(argv[0], argv.slice(1), {
      cwd: REPO_ROOT,
      env,
      stdio: ['ignore', 'pipe', 'pipe'],
    })
    onSpawn(child)
    child.stdout.on('data', c => process.stderr.write(c))
    child.stderr.on('data', c => process.stderr.write(c))
    child.on('error', err => {
      process.stderr.write(`[run-babysitter] spawn ${argv[0]} failed: ${err.code ?? err.message}\n`)
      res(127)
    })
    child.on('close', code => res(code ?? 1))
  })
}

export function buildBabysitBrief({
  tag,
  command,
  nodes,
  logPath,
  snapshot,
  event,
  model,
  aborted,
}) {
  return sanitizeHomePaths(`# Run babysitter diagnosis: ${tag}

A babysat long-running verification run hit its first structural anomaly. Diagnose it (read-only) and decide
whether the remaining cells are worth waiting for. ${
    aborted
      ? 'The run was already ABORTED on this deterministic anomaly.'
      : 'The run is still LIVE unless the anomaly is a non-zero exit.'
  }

## Structured metadata (secret-free)
- KOVO_RUN_TAG: \`${tag}\`
${formatWorkerBriefArgv(command.map(redactLine))}
- Nodes: ${nodes.length ? nodes.map(n => `\`${n}\``).join(', ') : '(local only)'}
- Run log (growing): \`${logPath}\` (on the babysitter host only)
- Run log copy for you: \`${basename(snapshot.path)}\`, taken at the anomaly${
    snapshot.omittedBytes ? ` (its first ${snapshot.omittedBytes} bytes are left out)` : ''
  }; its exact path is under "Attached Input Files"
- Trigger kind: \`${event.kind}\` (\`${event.code}\`)
- Trigger line: \`${redactLine(event.line).replace(/`/g, "'")}\`
- Diagnostic model: ${model}

## Rules
- Inspect the log and any \`kovo.sqlite\` / report JSON only through short structured queries (grep for
  \`cell-done\`, counters, reason codes, \`top_rejected_attempts\` tuples). Never print raw HTTP bodies, probe
  strings, tokens, cookies, or keys. Do not edit, kill, or delete anything.
- You may be on another node than the run: a \`kovo.sqlite\` / report path you cannot open is not an anomaly, so
  decide from the attached log copy.
- \`CONTINUE\`: an isolated flake (one transient cell, infra blip) that does not doom the remaining cells.
- \`ABORT_SYSTEMIC\`: a shared root cause that will fail the remaining cells too (pipeline bug, misconfiguration,
  dead target, broken image). \`ABORT_TWIN_FP\`: a clean-twin false positive (0-FP invariant broken).
- For ABORT_*, name the root cause at \`file:line\`, the minimal fix lease, and whether any leased file is a
  confirmation-kernel file (\`scripts/kernel-manifest.json\`).

## Required final answer
End with exactly one fenced \`json\` block:
\`\`\`json
{
  "verdict": "CONTINUE | ABORT_SYSTEMIC | ABORT_TWIN_FP",
  "rootCause": "...",
  "fileLine": "src/server/...:123",
  "isKernelFile": false,
  "recommendedFixLease": ["..."],
  "fixSummary": "..."
}
\`\`\`
`)
}

export function buildFixBrief({ tag, command, verdict, logPath }) {
  return sanitizeHomePaths(`# Babysitter auto-fix: ${tag}

${generatedRawFactsLine('repair')}

The babysat run (KOVO_RUN_TAG \`${tag}\`, log \`${logPath}\`) was aborted
with \`${verdict.verdict}\`. Fix the diagnosed root cause; the babysitter re-launches the run once after you merge.
${formatWorkerBriefArgv(command.map(redactLine))}

## Diagnosis
- Root cause: ${verdict.rootCause || '(not stated)'}
- Location: \`${verdict.fileLine || '(not stated)'}\`
- Fix summary: ${verdict.fixSummary}

## Strict File Lease
${verdict.recommendedFixLease.map(p => `- \`${p}\``).join('\n')}

Do NOT touch any file outside this lease or any \`scripts/kernel-manifest.json\` file.

## Verification Required Before Commit
1. Targeted \`node --test\` for the touched behavior, adding a fast class-level guard for this failure.
2. \`npx tsc --noEmit --incremental --tsBuildInfoFile .kovo/tsc.tsbuildinfo\`.
3. Commit cleanly (do NOT push).
`)
}

/**
 * Default diagnostic-session argv. Any pool node may run it (`--pool local` is refused where the registry parks
 * `local`), so the host-local input files the brief names travel with the job as `--attach`.
 */
export function babysitDispatchArgv({ tag, model, reportPath, briefPath, attach }) {
  return [
    'node',
    join(REPO_ROOT, 'scripts/kovo-dispatch.mjs'),
    '--stream',
    babysitStreamName(tag),
    '--mode',
    'research',
    '--model',
    model,
    '--pool',
    'auto',
    '--out',
    reportPath,
    '--prompt-file',
    briefPath,
    ...attach.flatMap(path => ['--attach', path]),
  ]
}

/** Write the brief, run the diagnostic session, parse its verdict. Never throws. */
async function consultBabysitter(ctx, attempt, event, aborted) {
  const briefPath = join(attempt.workDir, 'babysit-brief.md')
  const reportPath = join(attempt.workDir, 'babysit-report.json')
  rmSync(reportPath, { force: true }) // a cancelled earlier consult of this attempt may have left one
  const snapshot = snapshotRunLog(attempt.logPath, join(attempt.workDir, 'run-snapshot.log'))
  if (snapshot.omittedBytes)
    process.stderr.write(
      `[run-babysitter] RUN_LOG_SNAPSHOT_TRUNCATED: first ${snapshot.omittedBytes} bytes left out of ${snapshot.path}\n`,
    )
  const { runTag: tag, logPath } = attempt
  writeGeneratedBrief(
    briefPath,
    buildBabysitBrief({ ...ctx, tag, logPath, snapshot, event, aborted }),
  )
  const env = auxEnv({
    KOVO_BABYSIT_BRIEF: briefPath,
    KOVO_BABYSIT_OUT: reportPath,
    KOVO_BABYSIT_TAG: attempt.runTag,
    KOVO_BABYSIT_TRIGGER: event.kind,
  })
  const argv = ctx.babysitCmd
    ? ['bash', '-c', ctx.babysitCmd]
    : babysitDispatchArgv({
        tag,
        model: ctx.model,
        reportPath,
        briefPath,
        attach: [snapshot.path],
      })
  process.stderr.write(
    `[run-babysitter] ANOMALY ${event.kind} (${event.code}) -> waking ${ctx.model} babysitter (${attempt.runTag})\n`,
  )
  const exitCode = await runAux(ctx, argv, env, child => (attempt.consultPid = child.pid))
  attempt.consultPid = undefined
  const text = existsSync(reportPath) ? readFileSync(reportPath, 'utf8') : ''
  const verdict = text ? parseVerdictReport(text) : null
  const error = verdict
    ? null
    : exitCode !== 0
      ? `babysitter exited ${exitCode}`
      : `no valid verdict JSON in ${reportPath}`
  return {
    trigger: { kind: event.kind, code: event.code, line: event.line },
    exitCode,
    briefPath,
    reportPath,
    verdict,
    error,
  }
}

const delay = ms => new Promise(r => setTimeout(r, ms).unref())

/**
 * Fresh workDir bound to this attempt (run tag + start time + pid). Every consulted artifact (run.log, brief, verdict
 * report, fix brief) lives here, so a reused tag can never surface an earlier attempt's verdict; exclusive mkdir fails
 * closed (EEXIST) instead of adopting another attempt's directory.
 */
function createAttemptWorkDir(scratchDir, runTag, startedMs) {
  const stamp = new Date(startedMs).toISOString().replace(/[-:.]/g, '')
  const workDir = join(scratchDir, `run-babysitter-${runTag}-${stamp}-p${process.pid}`)
  mkdirSync(scratchDir, { recursive: true })
  mkdirSync(workDir)
  return workDir
}

/**
 * One babysat execution of the command under `runTag`: Layer 1 stream classification, an immediate abort on a
 * deterministic anomaly, and Layer 2 on the first other one.
 */
export async function superviseRun(ctx, runTag) {
  const started = Date.now()
  const workDir = createAttemptWorkDir(ctx.scratchDir, runTag, started)
  const logPath = join(workDir, 'run.log')
  writeFileSync(logPath, '')
  const attempt = {
    runTag,
    workDir,
    logPath,
    exited: false,
    anomalies: [],
    consult: null,
    consultPid: undefined,
    abort: null,
    infra: createInfraErrorTracker(),
  }
  const auth = { runTag, tripNonce: randomBytes(16).toString('hex') }
  const env = {
    ...ensureKovoTmpEnv(process.env),
    KOVO_RUN_TAG: runTag,
    [TRIP_NONCE_ENV]: auth.tripNonce,
  }
  const child = ctx.groups.spawn(ctx.command[0], ctx.command.slice(1), {
    env,
    stdio: ['ignore', 'pipe', 'pipe'],
  })
  attempt.child = child
  let spawnError = null
  attempt.exitPromise = new Promise(res => {
    child.on('error', err => {
      spawnError = err.code ?? err.message
      attempt.exited = true
      res({ code: 127, signal: null })
    })
    child.on('close', (code, signal) => {
      attempt.exited = true
      res({ code, signal })
    })
  })

  let consultPromise = null
  let abortPromise = null
  let fatalEvent = null
  const aborted = Promise.withResolvers()
  const abortOnce = (reason, beforeConsult) => {
    if (!abortPromise) {
      process.stderr.write(`[run-babysitter] ${reason}: surgical abort of ${runTag}\n`)
      const groupPid = attempt.exited ? null : (child.pid ?? null)
      abortPromise = abortRun({ ...ctx, runTag, groupPid, sshExec }).then(r => {
        attempt.abort = { ...r, beforeConsult }
      })
      aborted.resolve(abortPromise)
    }
    return abortPromise
  }
  /** Exit of the wrapped child once aborted: a survivor we may not signal never keeps the babysitter waiting. */
  const exitAfterAbort = async () => {
    await aborted.promise
    const exit = await Promise.race([attempt.exitPromise, delay(ctx.graceMs)])
    if (exit) return exit
    child.stdout.destroy()
    child.stderr.destroy()
    return { code: child.exitCode, signal: child.signalCode }
  }
  const seenTicks = new Set() // run-scoped: ticks repeat every period, record each (cell, rule) once
  const onAnomaly = raw => {
    const event = { ...raw, line: redactLine(raw.line) }
    if (event.cell) {
      const key = `${event.cell}\0${event.kind === 'twin_fp' ? event.kind : event.code}`
      if (seenTicks.has(key)) return
      seenTicks.add(key)
    }
    attempt.anomalies.push({
      kind: event.kind,
      code: event.code,
      line: event.line,
      ...(event.cell ? { cell: event.cell } : {}),
      atMs: Date.now() - started,
    })
    if (ctx.interrupted) return // operator stop: never wake a diagnosis for the teardown it caused
    if (isDeterministicAbort(event.kind)) {
      if (abortPromise) return
      fatalEvent = event
      void abortOnce(`${attemptVerdict(attempt)} ${event.code}`, true)
      void reapGroup(attempt.consultPid, ctx.graceMs) // an in-flight soft-anomaly diagnosis is moot
      return
    }
    if (consultPromise || abortPromise) return
    consultPromise = consultBabysitter(ctx, attempt, event, false).then(async res => {
      attempt.consult = fatalEvent ? { ...res, error: `cancelled by ${fatalEvent.kind}` } : res
      const verdict = attemptVerdict(attempt)
      if (isAbortVerdict(verdict)) await abortOnce(verdict, false)
      else if (res.error)
        process.stderr.write(`[run-babysitter] BABYSITTER_ERROR: ${res.error} (run left running)\n`)
    })
  }
  const pump = (stream, sink) => {
    let buf = ''
    const mask = createSecretMask(auth.tripNonce)
    const tee = text => {
      if (!text) return
      sink.write(text)
      appendFileSync(logPath, text) // on disk before the line is classified: a diagnosis copies the log at once
    }
    stream.setEncoding('utf8')
    stream.on('data', chunk => {
      tee(mask.push(chunk))
      buf += chunk
      const lines = buf.split('\n')
      buf = lines.pop() ?? ''
      for (const line of lines) {
        attempt.infra.line(line)
        const ev = classifyLine(line, ctx.tickThresholds, auth)
        if (ev) onAnomaly(ev)
      }
    })
    stream.on('end', () => {
      tee(mask.end())
      if (buf) attempt.infra.line(buf)
      const ev = buf ? classifyLine(buf, ctx.tickThresholds, auth) : null
      if (ev) onAnomaly(ev)
    })
  }
  pump(child.stdout, process.stdout)
  pump(child.stderr, process.stderr)

  const childExit = await Promise.race([attempt.exitPromise, exitAfterAbort()])
  if (childExit.code !== 0 && !abortPromise && !consultPromise && !ctx.interrupted) {
    onAnomaly({
      kind: 'child_exit_nonzero',
      code: `exit=${childExit.code ?? childExit.signal}`,
      line: `child exited ${childExit.code ?? childExit.signal}`,
    })
  }
  if (consultPromise) await consultPromise
  if (abortPromise) await abortPromise
  // Only --auto-fix needs a root cause for a run that is already down; every other abort exits now.
  if (fatalEvent && ctx.autoFix && !ctx.interrupted)
    attempt.consult = await consultBabysitter(ctx, attempt, fatalEvent, true)
  const verdict = attemptVerdict(attempt)
  return {
    runTag,
    logPath,
    workDir,
    verdict,
    childExit: { code: childExit.code, signal: childExit.signal, spawnError },
    anomalies: attempt.anomalies,
    babysitter: attempt.consult,
    abort: attempt.abort,
    infraErrors: attempt.infra.finish(ctx.runDir ? [ctx.runDir] : []),
    durationMs: Date.now() - started,
  }
}

/** Opt-in auto-fix decision + dispatch. Returns null when not applicable. */
export async function runAutoFix(ctx, attempt, deps = {}) {
  const v = attempt.babysitter?.verdict
  if (!ctx.autoFix || !v || !ABORT_VERDICTS.includes(v.verdict)) return null
  if (!v.recommendedFixLease.length || !v.fixSummary.trim())
    return { autoFixStatus: 'skipped_incomplete_verdict' }
  let kernelFiles
  try {
    kernelFiles = new Set((deps.loadKernelManifest ?? loadKernelManifest)(REPO_ROOT))
  } catch (err) {
    return { autoFixStatus: 'kernel_manifest_unreadable', error: String(err?.message ?? err) }
  }
  const hits = kernelLeaseHits(v.recommendedFixLease, kernelFiles)
  const fixBrief = join(attempt.workDir, 'fix-brief.md')
  writeGeneratedBrief(
    fixBrief,
    buildFixBrief({
      tag: attempt.runTag,
      command: ctx.command,
      verdict: v,
      logPath: attempt.logPath,
    }),
  )
  const dispatch = [
    'node',
    'scripts/kovo-dispatch.mjs',
    '--stream',
    fixStreamName(attempt.runTag),
    '--prompt-file',
    fixBrief,
    '--model',
    'opus',
    '--pool',
    'auto',
  ]
  if (v.isKernelFile || hits.length) {
    return {
      autoFixStatus: 'requires_r305_review',
      kernelFiles: hits,
      fixBrief,
      suggestedCommand: [...dispatch, '--kernel-review', '--hold'],
    }
  }
  const argv = ctx.fixCmd ? ['bash', '-c', ctx.fixCmd] : [...dispatch, '--auto-merge']
  process.stderr.write(
    `[run-babysitter] AUTO-FIX: dispatching ${fixStreamName(attempt.runTag)} (lease ${v.recommendedFixLease.join(', ')})\n`,
  )
  const env = auxEnv({ KOVO_BABYSIT_FIX_BRIEF: fixBrief, KOVO_BABYSIT_TAG: attempt.runTag })
  const exitCode = await runAux(ctx, argv, env)
  return {
    autoFixStatus: exitCode === 0 ? 'fixed' : 'fix_failed',
    fixExitCode: exitCode,
    fixBrief,
    lease: v.recommendedFixLease,
  }
}

/** `--nodes` -> pool-config ssh targets (logical node names resolve to their `host`); unknown nodes fail closed. */
function resolveNodes(names) {
  try {
    return resolveSweepNodes(names, names.length ? loadPoolConfig() : [])
  } catch (err) {
    throw new BabysitterUsageError(err?.message ?? String(err))
  }
}

export async function main(argv = process.argv.slice(2)) {
  let opts, sweepNodes
  try {
    opts = parseArgs(argv)
    sweepNodes = resolveNodes(opts.nodes)
  } catch (err) {
    if (!(err instanceof BabysitterUsageError)) throw err
    console.error(`run-babysitter: ${err.message}\n${USAGE}`)
    return USAGE_EXIT_CODE
  }
  const runTag = opts.tag || newRunTag()
  const scratchDir = resolveKovoTmpDir(process.env)
  const out = opts.out || join(scratchDir, `run-babysitter-${runTag}.json`)
  // Run + aux (babysit / fix) groups: operator signals forward, then SIGKILL after --grace-ms (unref'd timer).
  const ctx = {
    ...opts,
    sweepNodes,
    scratchDir,
    groups: new ProcessGroupSet(opts.graceMs),
    interrupted: null,
  }
  const forward = sig => () => {
    ctx.interrupted ??= sig
    ctx.groups.signalAll(sig)
  }
  process.on('SIGINT', forward('SIGINT'))
  process.on('SIGTERM', forward('SIGTERM'))

  const attempts = [await superviseRun(ctx, runTag)]
  const autoFix = ctx.interrupted ? null : await runAutoFix(ctx, attempts[0])
  if (autoFix?.autoFixStatus === 'fixed' && !ctx.interrupted) {
    const nextTag = opts.tag ? relaunchTag(opts.tag) : newRunTag()
    process.stderr.write(
      `[run-babysitter] fix merged; post-fix verification relaunch under ${nextTag}\n`,
    )
    attempts.push(await superviseRun(ctx, nextTag))
  }
  const last = attempts[attempts.length - 1]
  const gate = interruptedGate(infraErrorGate(opts.failOnInfraErrors, last), ctx.interrupted)
  const report = {
    schema: REPORT_SCHEMA,
    verdict: gate.verdict,
    exitCode: gate.exitCode,
    infraErrors: last.infraErrors,
    infraErrorGate: gate.status,
    runTag,
    command: opts.command.map(redactLine),
    nodes: opts.nodes,
    babysitterInvocations: attempts.filter(a => a.babysitter).length,
    autoFix,
    attempts,
    out,
  }
  mkdirSync(dirname(out), { recursive: true })
  writeFileSync(out, `${JSON.stringify(report, null, 2)}\n`)
  console.log(summarize(report))
  return report.exitCode
}

if (process.argv[1] && pathToFileURL(resolve(process.argv[1])).href === import.meta.url) {
  main().then(
    code => process.exit(code),
    err => {
      console.error(`run-babysitter: ${err?.stack ?? err}`)
      process.exit(BABYSITTER_ERROR_EXIT_CODE)
    },
  )
}

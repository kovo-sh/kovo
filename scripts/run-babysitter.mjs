#!/usr/bin/env node
/**
 * run-babysitter: two-layer ACTIVE babysitter for long-running benchmark / warm-farm race / KVM VM commands
 * (`arena-cluster-race.mjs`, `oss-dogfood-vm.sh`, `kovo-bench`, ...) so a doomed multi-cell run is never waited
 * on blindly after cell #1 already died or hit a clean-twin FP.
 *
 *   node scripts/run-babysitter.mjs [--tag <run-tag>] [--out <incident.json>] [--nodes <w1,w2,w3>] [--run-dir <dir>]
 *     [--auto-fix] [--babysit-cmd <shell-cmd>] [--fix-cmd <shell-cmd>] [--model sol|opus|fable] [--grace-ms <ms>]
 *     -- <command> [args...]
 *
 * Layer 1 ($0 LLM): spawns <command> in its OWN process group (`detached: true`, so `-pid` is exactly the wrapped
 * tree) with a unique `KOVO_RUN_TAG`, tees stdout/stderr to the console and a log under the kovo scratch dir
 * (`$KOVO_TMPDIR`, default `~/.cache/kovo/tmp`, never `/tmp`) and classifies every line as it streams:
 *   cell-done lines (`[cell-done] ...` or `arena-cluster-race.mjs`'s `[arena-cluster] cell-done ...`) with
 *   `status=fail|premature` or `fp=<n>=1+`, `SMOKE_PREFLIGHT_FAIL`, `FAIRNESS_VIOLATION`,
 *   `PREMATURE_NON_BUDGET_STOP`, `TARGET_LIVENESS_LOST`, `TWIN_CELL_FAILED`, and a non-zero child exit.
 *   Live `[cell-tick]` heartbeats (`scripts/lib/arena-cell-tick.ts`, every `KOVO_CELL_TICK_SEC`) catch a doomed
 *   cell mid-run: `fp>=1` (twin_fp), `exit127>=--max-exit127` (sandbox_exit127), `t>=--stall-sec` with
 *   `turns>=--stall-turns` and `prove=0` (zero_prove_stall), `rej>=--reject-cliff` with `conf=0`
 *   (dominant_reject_cliff). Each (cell, rule) is recorded once.
 * A run that exits 0 with zero anomalies writes `{ verdict: "GREEN", babysitterInvocations: 0 }` and never
 * invokes an LLM.
 *
 * Layer 2 (pinned dispatch model, default `sol` = local gpt-6.2-sol, so triage never hits an Opus turn-1 exit 42):
 * on the FIRST anomaly (cells still running) a read-only diagnostic session is dispatched (`node
 * scripts/kovo-dispatch.mjs --stream babysit-<tag> --mode research --model sol --pool local --out <report>
 * --prompt-file <brief>`; `--babysit-cmd` replaces it in hermetic tests and gets
 * KOVO_BABYSIT_BRIEF / KOVO_BABYSIT_OUT / KOVO_BABYSIT_TAG / KOVO_BABYSIT_TRIGGER). The brief carries structured
 * metadata only (tag, argv, nodes, log path, the redacted trigger line), with the `os.homedir()` prefix rewritten
 * to `$HOME` (scripts/check-worker-brief.mjs rejects host home paths). Its report must hold one JSON verdict:
 *   { "verdict": "CONTINUE|ABORT_SYSTEMIC|ABORT_TWIN_FP", "rootCause", "fileLine", "isKernelFile",
 *     "recommendedFixLease": [..], "fixSummary" }
 * ABORT_* -> surgical abort: when the run was launched in a `systemd-run --user --scope --unit=kovo-run-<tag>` unit
 * that does not contain the babysitter itself, `systemctl --user stop kovo-run-<tag>.scope` first; then SIGTERM (then SIGKILL after `--grace-ms`) to the wrapped child's process group only,
 * then a sweep that TERMs only processes whose environment carries this exact `KOVO_RUN_TAG` (or, with
 * `--run-dir`, an `arena-race.ts` cmdline naming that run dir) on this host and on every `--nodes` host (ssh).
 * The sweep never touches `kovo-dispatch`, `dispatch-worker` or `claude` processes. Nothing on disk is deleted:
 * `kovo.sqlite`, JSON reports, cassettes and the run log stay for forensics.
 *
 * `--auto-fix` (opt-in): an ABORT_* verdict with a non-empty `recommendedFixLease` + `fixSummary` that touches no
 * confirmation-kernel file (`isKernelFile !== false`, a `scripts/kernel-manifest.json` file, or `src/server/kernel/`
 * all count; an unreadable manifest fails closed) dispatches ONE `kovo-dispatch.mjs --stream babysit-fix-<tag>
 * --model opus --pool auto --auto-merge` fix stream (`--fix-cmd` in tests); on exit 0 the command is re-launched
 * once, babysat again, under a fresh `KOVO_RUN_TAG` (a single structured post-fix verification, no retry loop).
 * Kernel leases never auto-merge: `autoFixStatus: "requires_r305_review"` plus the `--kernel-review` command.
 *
 * Infra error counters (`scripts/lib/infra-error-counters.mts`, always on, $0 LLM): every captured stdout/stderr line,
 * the readable artifact paths it mentions and `--run-dir` are scanned for tool-level infra failures (browser launch
 * unavailable, `/kovo-shared` / `/kovo-scratch` EACCES, missing core binary). Counts land in `infraErrors` (report +
 * each attempt) and the summary (`infraErrors=0` | `infraErrors=N(classes=...)`). `--fail-on-infra-errors` (smoke
 * gates) turns a clean exit into `INFRA_ERROR_GATE_FAIL` (exit 4) when `infraErrors.total > 0`.
 *
 * The incident report JSON goes to `--out` (default `<scratch>/run-babysitter-<tag>.json`); stdout gets a <=8-line
 * summary. Exit: 0 green (or CONTINUE + child exit 0), 3 aborted, 4 infra error gate, 2 usage, 1 babysitter error,
 * else child's code.
 */

import { spawn, spawnSync } from 'node:child_process'
import {
  createWriteStream,
  existsSync,
  mkdirSync,
  readdirSync,
  readFileSync,
  writeFileSync,
} from 'node:fs'
import { homedir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { loadKernelManifest } from './lib/kovo-dispatch-kernel-review.mjs'
import { ensureKovoTmpEnv, resolveKovoTmpDir } from './lib/kovo-tmpdir.mjs'
import { createInfraErrorTracker, formatInfraErrors } from './lib/infra-error-counters.mts'
import { CELL_TICK_THRESHOLDS, classifyLine } from './lib/run-babysitter-classify.mts'
import { loadPoolConfig, sshExec } from './pool-scheduler.mjs'
import { RUN_TAG_RE as TAG_RE, resolveSweepNodes } from './lib/pool-run-tag.mts'

export const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
export const REPORT_SCHEMA = 'kovo.run-babysitter/v1'
/** Layer-1 line classifier (`scripts/lib/run-babysitter-classify.mts`). */
export {
  CELL_TICK_THRESHOLDS,
  classifyCellTick,
  classifyLine,
  STRUCTURAL_CODES,
} from './lib/run-babysitter-classify.mts'
export const BABYSIT_VERDICTS = Object.freeze(['CONTINUE', 'ABORT_SYSTEMIC', 'ABORT_TWIN_FP'])
export const ABORT_VERDICTS = Object.freeze(['ABORT_SYSTEMIC', 'ABORT_TWIN_FP'])
const TICK_THRESHOLD_FLAGS = Object.freeze({
  '--max-exit127': 'maxExit127',
  '--stall-sec': 'stallSec',
  '--stall-turns': 'stallTurns',
  '--reject-cliff': 'rejectCliff',
})
export const ABORT_EXIT_CODE = 3
export const INFRA_ERROR_GATE_EXIT_CODE = 4
export const USAGE_EXIT_CODE = 2
export const BABYSITTER_ERROR_EXIT_CODE = 1
/** SIGTERM -> SIGKILL escalation window for the wrapped process group (physical wall-clock guard). */
export const SIGKILL_GRACE_MS = 10_000
/** Processes the sweep never signals: coding workers and their dispatchers. */
export const PROTECTED_PROCESS_RE = /kovo-dispatch|dispatch-worker|claude/
/** Marker carried by the remote sweep script so the sweep never matches its own shell. */
export const SWEEP_MARKER = 'kovo-babysit-sweep'
/** kovo-dispatch's stream contract; derived babysit / fix stream names must satisfy it. */
const DISPATCH_STREAM_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/
const KERNEL_DIR_PREFIX = 'src/server/kernel/'
const KERNEL_MANIFEST_REL = 'scripts/kernel-manifest.json'

export const USAGE = `Usage: node scripts/run-babysitter.mjs [--tag <run-tag>] [--out <incident.json>] [--nodes <w1,w2>]
    [--run-dir <dir>] [--auto-fix] [--babysit-cmd <shell-cmd>] [--fix-cmd <shell-cmd>] [--model sol|opus|fable]
    [--grace-ms <ms>] [--max-exit127 <n>] [--stall-sec <s>] [--stall-turns <n>] [--reject-cliff <n>]
    [--fail-on-infra-errors] -- <command> [args...]`

export class BabysitterUsageError extends Error {}

/** Diagnostic-session models (kovo-dispatch aliases); `sol` is the default, `--model` overrides it. */
export const DIAG_MODELS = Object.freeze(['sol', 'opus', 'fable'])
export const DEFAULT_DIAG_MODEL = 'sol'

const PATH_CHAR_RE = /[A-Za-z0-9._-]/

/**
 * Rewrite the `home` prefix (default `os.homedir()`) to `$HOME` wherever it starts a path in a generated prompt:
 * worker nodes have different home directories and scripts/check-worker-brief.mjs rejects host home paths
 * (`hardcoded-home-repo-path`). Only whole path components match (`/home/u` never rewrites `/home/u2`).
 */
export function sanitizeHomePaths(text, home = homedir()) {
  const root = home.replace(/\/+$/, '')
  if (!root) return text
  let out = ''
  let from = 0
  for (let i = text.indexOf(root); i >= 0; i = text.indexOf(root, i + root.length)) {
    const prev = text[i - 1]
    const next = text[i + root.length]
    const startsPath = prev === undefined || !(prev === '/' || PATH_CHAR_RE.test(prev))
    const endsComponent = next === undefined || !PATH_CHAR_RE.test(next)
    if (!startsPath || !endsComponent) continue
    out += `${text.slice(from, i)}$HOME`
    from = i + root.length
  }
  return out + text.slice(from)
}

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
    } else if (Object.hasOwn(TICK_THRESHOLD_FLAGS, flag)) {
      const n = Number(take())
      if (!Number.isInteger(n) || n < 1)
        throw new BabysitterUsageError(`${flag} must be a positive integer`)
      opts.tickThresholds[TICK_THRESHOLD_FLAGS[flag]] = n
    } else throw new BabysitterUsageError(`unknown flag ${flag}`)
  }
  if (opts.tag) assertTag(opts.tag)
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

/** Mask credential-shaped values before a line leaves the run log (brief / report). */
export function redactLine(line) {
  return line
    .replace(/\b(bearer|basic)\s+[A-Za-z0-9._~+/=-]+/gi, '$1 <redacted>')
    .replace(
      /\b([\w-]*(?:token|secret|password|passwd|api[-_]?key|authorization|cookie|session)[\w-]*)=\S+/gi,
      '$1=<redacted>',
    )
    .replace(/\bsk-[A-Za-z0-9_-]{8,}/g, '<redacted>')
}

/** Extract + validate the verdict JSON from a babysitter report (raw JSON, or the last fenced/inline block). */
export function parseVerdictReport(text) {
  const candidates = [text]
  for (const m of text.matchAll(/```(?:json)?\s*\n([\s\S]*?)```/g)) candidates.push(m[1])
  for (const m of text.matchAll(/\{[^{}]*"verdict"[^{}]*(?:\[[^\]]*\][^{}]*)*\}/g))
    candidates.push(m[0])
  for (const raw of candidates.reverse()) {
    let obj
    try {
      obj = JSON.parse(raw.trim())
    } catch {
      continue // not this candidate; the next one may parse
    }
    if (typeof obj?.result === 'string' && obj.verdict === undefined) {
      const inner = parseVerdictReport(obj.result)
      if (inner) return inner
    }
    const v = normalizeVerdict(obj)
    if (v) return v
  }
  return null
}

function normalizeVerdict(obj) {
  if (!obj || typeof obj !== 'object' || !BABYSIT_VERDICTS.includes(obj.verdict)) return null
  const str = v => (typeof v === 'string' ? v : '')
  const lease = Array.isArray(obj.recommendedFixLease)
    ? obj.recommendedFixLease.filter(p => typeof p === 'string' && p.trim())
    : []
  return {
    verdict: obj.verdict,
    rootCause: str(obj.rootCause),
    fileLine: str(obj.fileLine),
    // Fail closed: anything but an explicit `false` is treated as a kernel file.
    isKernelFile: obj.isKernelFile !== false,
    recommendedFixLease: lease.map(p => p.trim().replace(/^\.\//, '')),
    fixSummary: str(obj.fixSummary),
  }
}

/** Lease paths that are confirmation-kernel files (manifest entries, the manifest itself, `src/server/kernel/**`). */
export function kernelLeaseHits(lease, kernelFiles) {
  const hit = p =>
    kernelFiles.has(p) || p === KERNEL_MANIFEST_REL || p.startsWith(KERNEL_DIR_PREFIX)
  return [...new Set(lease.filter(hit))].sort()
}

const shQuote = s => `'${String(s).replace(/'/g, `'\\''`)}'`

/** POSIX-sh sweep for a remote node: TERM only processes tagged with this exact run tag (or arena-race.ts + run dir). */
export function buildRemoteSweepScript(tag, runDir = '') {
  if (!TAG_RE.test(tag)) throw new BabysitterUsageError(`invalid run tag ${tag}`)
  return [
    `# ${SWEEP_MARKER}`,
    `tag=${shQuote(tag)}; rd=${shQuote(runDir)}; me=$$`,
    `systemctl --user stop ${shQuote(runScopeUnit(tag))} >/dev/null 2>&1`,
    'for d in /proc/[0-9]*; do p=${d#/proc/}; [ "$p" = "$me" ] && continue',
    'c=$(tr "\\000" " " < "$d/cmdline" 2>/dev/null) || continue',
    `case "$c" in *${SWEEP_MARKER}*|*kovo-dispatch*|*dispatch-worker*|*claude*) continue;; esac`,
    'hit=0; tr "\\000" "\\n" < "$d/environ" 2>/dev/null | grep -qxF "KOVO_RUN_TAG=$tag" && hit=1',
    'if [ "$hit" = 0 ] && [ -n "$rd" ]; then case "$c" in *arena-race.ts*"$rd"*|*"$rd"*arena-race.ts*) hit=1;; esac; fi',
    '[ "$hit" = 1 ] && kill -TERM "$p" 2>/dev/null && echo "$p"; done; exit 0',
  ].join('\n')
}

/** Transient `systemd-run --user --scope --unit=kovo-run-<tag>` unit a run may be launched in. */
export const runScopeUnit = tag => `kovo-run-${tag}.scope`

/**
 * Stop the run's `kovo-run-<tag>.scope` unit when it is active and does NOT contain this babysitter (stopping our
 * own scope would kill us before the incident report is written). Absent unit / no user bus / non-Linux ->
 * `{ stopped: false, reason }` and the caller falls back to the PGID + tag sweep.
 */
export function stopRunScope(tag, deps = {}) {
  const unit = runScopeUnit(tag)
  const run =
    deps.run ?? ((cmd, args) => spawnSync(cmd, args, { encoding: 'utf8', timeout: 10_000 }))
  const readSelfCgroup =
    deps.readSelfCgroup ??
    (() => (existsSync('/proc/self/cgroup') ? readFileSync('/proc/self/cgroup', 'utf8') : ''))
  const active = run('systemctl', ['--user', 'is-active', '--quiet', unit])
  if (active?.error || active?.status !== 0) return { unit, stopped: false, reason: 'not_active' }
  if (
    readSelfCgroup()
      .split('\n')
      .some(l => l.endsWith(`/${unit}`))
  )
    return { unit, stopped: false, reason: 'babysitter_inside_scope' }
  const stop = run('systemctl', ['--user', 'stop', unit])
  if (stop?.error || stop?.status !== 0)
    return { unit, stopped: false, reason: `stop_failed:${stop?.error?.code ?? stop?.status}` }
  return { unit, stopped: true, reason: 'stopped' }
}

/** Local twin of `buildRemoteSweepScript` over `/proc` (absent off Linux: no-op). Returns the TERMed pids. */
export function sweepLocalTagged(tag, runDir = '', deps = {}) {
  const procDir = deps.procDir ?? '/proc'
  const kill = deps.kill ?? ((pid, sig) => process.kill(pid, sig))
  if (!existsSync(procDir)) return []
  const killed = []
  for (const name of readdirSync(procDir)) {
    const pid = Number(name)
    if (!Number.isInteger(pid) || pid === process.pid) continue
    let cmd
    let env
    try {
      cmd = readFileSync(join(procDir, name, 'cmdline'), 'utf8').replace(/\0/g, ' ')
      env = readFileSync(join(procDir, name, 'environ'), 'utf8').split('\0')
    } catch {
      continue // exited mid-scan or owned by another user: never ours to signal
    }
    if (PROTECTED_PROCESS_RE.test(cmd) || cmd.includes(SWEEP_MARKER)) continue
    const tagged = env.includes(`KOVO_RUN_TAG=${tag}`)
    const raceDir = Boolean(runDir) && cmd.includes('arena-race.ts') && cmd.includes(runDir)
    if (!tagged && !raceDir) continue
    try {
      kill(pid, 'SIGTERM')
      killed.push(pid)
    } catch (err) {
      if (err?.code !== 'ESRCH') throw err
    }
  }
  return killed
}

function killGroup(pid, signal) {
  try {
    process.kill(-pid, signal)
    return true
  } catch (err) {
    if (err?.code === 'ESRCH') return false
    throw err
  }
}

/** Spawn a shell command / argv with inherited-to-stderr output; resolves its exit code (127 on spawn error). */
function runAux(argv, env) {
  return new Promise(res => {
    const child = spawn(argv[0], argv.slice(1), {
      cwd: REPO_ROOT,
      env,
      stdio: ['ignore', 'pipe', 'pipe'],
    })
    child.stdout.on('data', c => process.stderr.write(c))
    child.stderr.on('data', c => process.stderr.write(c))
    child.on('error', err => {
      process.stderr.write(`[run-babysitter] spawn ${argv[0]} failed: ${err.code ?? err.message}\n`)
      res(127)
    })
    child.on('close', code => res(code ?? 1))
  })
}

export function buildBabysitBrief({ tag, command, nodes, logPath, event, model }) {
  return sanitizeHomePaths(`# Run babysitter diagnosis: ${tag}

A babysat long-running verification run hit its first structural anomaly. Diagnose it (read-only) and decide
whether the remaining cells are worth waiting for. The run is still LIVE unless the anomaly is a non-zero exit.

## Structured metadata (secret-free)
- KOVO_RUN_TAG: \`${tag}\`
- Command argv: \`${JSON.stringify(command.map(redactLine))}\`
- Nodes: ${nodes.length ? nodes.map(n => `\`${n}\``).join(', ') : '(local only)'}
- Run log (growing): \`${logPath}\`
- Trigger kind: \`${event.kind}\` (\`${event.code}\`)
- Trigger line: \`${redactLine(event.line).replace(/`/g, "'")}\`
- Diagnostic model: ${model}

## Rules
- Inspect the log and any \`kovo.sqlite\` / report JSON only through short structured queries (grep for
  \`cell-done\`, counters, reason codes, \`top_rejected_attempts\` tuples). Never print raw HTTP bodies, probe
  strings, tokens, cookies, or keys. Do not edit, kill, or delete anything.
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

The babysat run \`${JSON.stringify(command.map(redactLine))}\` (KOVO_RUN_TAG \`${tag}\`, log \`${logPath}\`) was aborted
with \`${verdict.verdict}\`. Fix the diagnosed root cause; the babysitter re-launches the run once after you merge.

## Diagnosis
- Root cause: ${verdict.rootCause || '(not stated)'}
- Location: \`${verdict.fileLine || '(not stated)'}\`
- Fix summary: ${verdict.fixSummary}

## Strict File Lease
${verdict.recommendedFixLease.map(p => `- \`${p}\``).join('\n')}
- Do NOT touch any file outside this lease or any \`scripts/kernel-manifest.json\` file.

## Verification Required Before Commit
1. Targeted \`node --test\` for the touched behavior, adding a fast class-level guard for this failure.
2. \`npx tsc --noEmit --incremental --tsBuildInfoFile .kovo/tsc.tsbuildinfo\` and \`bash scripts/sim-gate.sh\`.
3. Commit cleanly (do NOT push).
`)
}

/**
 * Default diagnostic-session argv. Pinned to `--pool local`: the brief points at the host-local `run.log`
 * (and run workDir), which a remote pool node cannot read.
 */
export function babysitDispatchArgv({ tag, model, reportPath, briefPath }) {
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
    'local',
    '--out',
    reportPath,
    '--prompt-file',
    briefPath,
  ]
}

/** Write the brief, run the diagnostic session, parse its verdict. Never throws. */
async function consultBabysitter(ctx, attempt, event) {
  const briefPath = join(attempt.workDir, 'babysit-brief.md')
  const reportPath = join(attempt.workDir, 'babysit-report.json')
  writeFileSync(
    briefPath,
    buildBabysitBrief({ ...ctx, tag: attempt.runTag, logPath: attempt.logPath, event }),
  )
  const env = {
    ...ensureKovoTmpEnv(process.env),
    KOVO_BABYSIT_BRIEF: briefPath,
    KOVO_BABYSIT_OUT: reportPath,
    KOVO_BABYSIT_TAG: attempt.runTag,
    KOVO_BABYSIT_TRIGGER: event.kind,
  }
  const argv = ctx.babysitCmd
    ? ['bash', '-c', ctx.babysitCmd]
    : babysitDispatchArgv({ tag: attempt.runTag, model: ctx.model, reportPath, briefPath })
  process.stderr.write(
    `[run-babysitter] ANOMALY ${event.kind} (${event.code}) -> waking ${ctx.model} babysitter (${attempt.runTag})\n`,
  )
  const exitCode = await runAux(argv, env)
  const text = existsSync(reportPath) ? readFileSync(reportPath, 'utf8') : ''
  const verdict = text ? parseVerdictReport(text) : null
  const error = verdict
    ? null
    : exitCode !== 0
      ? `babysitter exited ${exitCode}`
      : `no valid verdict JSON in ${reportPath}`
  return {
    trigger: { kind: event.kind, code: event.code, line: redactLine(event.line) },
    exitCode,
    briefPath,
    reportPath,
    verdict,
    error,
  }
}

/** Surgical abort: TERM -> KILL the wrapped group, then tag-scoped sweeps locally and on every `--nodes` host. */
async function abortRun(ctx, attempt) {
  const pid = attempt.child.pid
  const scope = stopRunScope(attempt.runTag)
  if (scope.stopped) process.stderr.write(`[run-babysitter] stopped ${scope.unit}\n`)
  const groupSignals = []
  if (!attempt.exited && pid && killGroup(pid, 'SIGTERM')) groupSignals.push('SIGTERM')
  if (!attempt.exited && pid) {
    const exited = await Promise.race([
      attempt.exitPromise.then(() => true),
      delay(ctx.graceMs).then(() => false),
    ])
    if (!exited && killGroup(pid, 'SIGKILL')) groupSignals.push('SIGKILL')
  }
  const localSwept = sweepLocalTagged(attempt.runTag, ctx.runDir)
  const nodes = []
  const script = buildRemoteSweepScript(attempt.runTag, ctx.runDir)
  for (const { node, host } of ctx.sweepNodes) {
    const r = await sshExec(host, script)
    const killed = r.stdout
      .split('\n')
      .map(s => s.trim())
      .filter(s => /^\d+$/.test(s))
      .map(Number)
    nodes.push({ node, host, exitCode: r.code, error: r.error ?? null, killed })
  }
  return { scope, groupSignals, localSwept, nodes, artifactsPreserved: true }
}

const delay = ms => new Promise(r => setTimeout(r, ms).unref())

/** One babysat execution of the command under `runTag`: Layer 1 stream classification + Layer 2 on first anomaly. */
export async function superviseRun(ctx, runTag) {
  const started = Date.now()
  const workDir = join(ctx.scratchDir, `run-babysitter-${runTag}`)
  mkdirSync(workDir, { recursive: true })
  const logPath = join(workDir, 'run.log')
  const log = createWriteStream(logPath, { flags: 'a' })
  const attempt = {
    runTag,
    workDir,
    logPath,
    exited: false,
    anomalies: [],
    consult: null,
    abort: null,
    infra: createInfraErrorTracker(),
  }
  const env = { ...ensureKovoTmpEnv(process.env), KOVO_RUN_TAG: runTag }
  const child = spawn(ctx.command[0], ctx.command.slice(1), {
    env,
    detached: process.platform !== 'win32',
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
  ctx.activeChildren.add(child)

  let consultPromise = null
  const seenTicks = new Set() // run-scoped: ticks repeat every period, record each (cell, rule) once
  const onAnomaly = event => {
    if (event.cell) {
      const key = `${event.cell}\0${event.kind === 'twin_fp' ? event.kind : event.code}`
      if (seenTicks.has(key)) return
      seenTicks.add(key)
    }
    attempt.anomalies.push({
      kind: event.kind,
      code: event.code,
      line: redactLine(event.line),
      ...(event.cell ? { cell: event.cell } : {}),
      atMs: Date.now() - started,
    })
    if (consultPromise) return
    consultPromise = consultBabysitter(ctx, attempt, event).then(async res => {
      attempt.consult = res
      if (res.verdict && ABORT_VERDICTS.includes(res.verdict.verdict)) {
        process.stderr.write(
          `[run-babysitter] ${res.verdict.verdict}: surgical abort of ${runTag}\n`,
        )
        attempt.abort = await abortRun(ctx, attempt)
      } else if (res.error)
        process.stderr.write(`[run-babysitter] BABYSITTER_ERROR: ${res.error} (run left running)\n`)
    })
  }
  const pump = (stream, sink) => {
    let buf = ''
    stream.setEncoding('utf8')
    stream.on('data', chunk => {
      sink.write(chunk)
      log.write(chunk)
      buf += chunk
      const lines = buf.split('\n')
      buf = lines.pop() ?? ''
      for (const line of lines) {
        attempt.infra.line(line)
        const ev = classifyLine(line, ctx.tickThresholds)
        if (ev) onAnomaly(ev)
      }
    })
    stream.on('end', () => {
      if (buf) attempt.infra.line(buf)
      const ev = buf ? classifyLine(buf, ctx.tickThresholds) : null
      if (ev) onAnomaly(ev)
    })
  }
  pump(child.stdout, process.stdout)
  pump(child.stderr, process.stderr)

  const childExit = await attempt.exitPromise
  ctx.activeChildren.delete(child)
  if (childExit.code !== 0 && !attempt.abort && !consultPromise) {
    onAnomaly({
      kind: 'child_exit_nonzero',
      code: `exit=${childExit.code ?? childExit.signal}`,
      line: `child exited ${childExit.code ?? childExit.signal}`,
    })
  }
  if (consultPromise) await consultPromise
  await new Promise(r => log.end(r))
  const verdict = attempt.consult
    ? (attempt.consult.verdict?.verdict ?? 'BABYSITTER_ERROR')
    : 'GREEN'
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

/** `--fail-on-infra-errors`: infra failures turn an otherwise clean exit into INFRA_ERROR_GATE_FAIL (exit 4). */
export function infraErrorGate(enabled, attempt) {
  const exitCode = exitCodeFor(attempt)
  const status = !enabled ? 'off' : attempt.infraErrors.total > 0 ? 'fail' : 'pass'
  if (status !== 'fail') return { status, verdict: attempt.verdict, exitCode }
  process.stderr.write(
    `[run-babysitter] INFRA_ERROR_GATE_FAIL ${formatInfraErrors(attempt.infraErrors)}\n`,
  )
  if (exitCode !== 0) return { status, verdict: attempt.verdict, exitCode }
  return { status, verdict: 'INFRA_ERROR_GATE_FAIL', exitCode: INFRA_ERROR_GATE_EXIT_CODE }
}

function exitCodeFor(attempt) {
  if (ABORT_VERDICTS.includes(attempt.verdict)) return ABORT_EXIT_CODE
  if (attempt.childExit.code !== 0) return attempt.childExit.code ?? BABYSITTER_ERROR_EXIT_CODE
  return attempt.verdict === 'BABYSITTER_ERROR' ? BABYSITTER_ERROR_EXIT_CODE : 0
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
  writeFileSync(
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
      suggestedCommand: [...dispatch, '--kernel-review'],
    }
  }
  const argv = ctx.fixCmd ? ['bash', '-c', ctx.fixCmd] : [...dispatch, '--auto-merge']
  process.stderr.write(
    `[run-babysitter] AUTO-FIX: dispatching ${fixStreamName(attempt.runTag)} (lease ${v.recommendedFixLease.join(', ')})\n`,
  )
  const env = {
    ...ensureKovoTmpEnv(process.env),
    KOVO_BABYSIT_FIX_BRIEF: fixBrief,
    KOVO_BABYSIT_TAG: attempt.runTag,
  }
  const exitCode = await runAux(argv, env)
  return {
    autoFixStatus: exitCode === 0 ? 'fixed' : 'fix_failed',
    fixExitCode: exitCode,
    fixBrief,
    lease: v.recommendedFixLease,
  }
}

export function summarize(report) {
  const last = report.attempts[report.attempts.length - 1]
  const first = report.attempts[0]
  const lines = [
    `[run-babysitter] ${report.verdict} exit=${report.exitCode} tag=${report.runTag} ` +
      `invocations=${report.babysitterInvocations} ${formatInfraErrors(report.infraErrors)}`,
    `  first anomaly: ${first.anomalies[0] ? `${first.anomalies[0].kind} (${first.anomalies[0].code})` : 'none'}`,
  ]
  const v = first.babysitter?.verdict
  if (v) lines.push(`  root cause: ${v.rootCause || '(none)'} @ ${v.fileLine || '?'}`)
  if (first.abort)
    lines.push(
      `  abort: scope=${first.abort.scope?.reason ?? 'n/a'} group=${first.abort.groupSignals.join('+') || 'already-exited'} swept=${first.abort.localSwept.length} nodes=${first.abort.nodes.length}`,
    )
  if (report.autoFix) lines.push(`  auto-fix: ${report.autoFix.autoFixStatus}`)
  if (report.attempts.length > 1)
    lines.push(`  relaunch: ${last.runTag} -> ${last.verdict} (exit ${last.childExit.code})`)
  lines.push(`  log: ${last.logPath}`, `  report: ${report.out}`)
  return lines.join('\n')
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
  const ctx = { ...opts, sweepNodes, scratchDir, activeChildren: new Set() }
  const forward = sig => () => {
    for (const c of ctx.activeChildren) if (c.pid) killGroup(c.pid, sig)
    process.exitCode = 130
  }
  process.on('SIGINT', forward('SIGINT'))
  process.on('SIGTERM', forward('SIGTERM'))

  const attempts = [await superviseRun(ctx, runTag)]
  const autoFix = await runAutoFix(ctx, attempts[0])
  if (autoFix?.autoFixStatus === 'fixed') {
    const relaunchTag = opts.tag ? `${opts.tag}-relaunch` : newRunTag()
    process.stderr.write(
      `[run-babysitter] fix merged; post-fix verification relaunch under ${relaunchTag}\n`,
    )
    attempts.push(await superviseRun(ctx, relaunchTag))
  }
  const last = attempts[attempts.length - 1]
  const gate = infraErrorGate(opts.failOnInfraErrors, last)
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

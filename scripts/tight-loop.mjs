#!/usr/bin/env node
/**
 * tight-loop: autonomous closed-loop sync -> live canary -> diagnose -> (cassette-guided fix) -> re-canary driver.
 *
 *   node scripts/tight-loop.mjs [--target formbricks] [--host kovo-worker-1]
 *     [--engines coding-swarm-minimal,coding-swarm-high-coord,coding-swarm-accelerated]
 *     [--timeout-sec 180] [--budget-usd 0.35] [--auto-fix] [--fast-diag] [--out <loop.json>] [--dry-run]
 *
 * Steps (each one a separate, injectable runner so the hermetic test drives the whole loop at $0):
 *   1. sync      `node scripts/kovo-pool-sync.mjs --nodes <host>` (skipped for `--host local`); a failed sync stops
 *                the loop (`sync_failed`): a canary on a stale tree measures nothing.
 *   2. canary    `node scripts/recall-canary.mjs ... --record-cassettes --out <canary.json>`; PASS prints
 *                `TIGHT_LOOP_GREEN` and exits 0.
 *   3. diagnose  on FAIL: ONE read-only `kovo-dispatch.mjs --mode research --model opus` session (`--fast-diag` ->
 *                `--model fable`, the fast pinned model kovo-dispatch supports) whose brief carries ONLY the
 *                canary JSON path, its structured `failures[]` / `top_rejected_attempts` and `cassetteDir`, and
 *                must answer one JSON object `{ rootCause, fileLine, isKernelFile, fixLease, fixSummary }`.
 *   4. fix       only with `--auto-fix`. A diagnosis that is not explicitly `isKernelFile: false`, or whose
 *                `fixLease` hits `scripts/kernel-manifest.json` / `src/server/kernel/` (unreadable manifest = fail
 *                closed), stops with `status: "requires_r305_review"` and never auto-merges. Otherwise ONE
 *                `kovo-dispatch.mjs --mode implement --model opus --auto-merge` fix stream runs; its brief carries
 *                the `cassetteDir` so the worker proves the fix in ~3s at $0 via `--playback-cassettes` first.
 *                On exit 0 the host is re-synced and the canary re-runs ONCE (no retry loop).
 * The loop report goes to `--out` (default `~/.cache/kovo/canaries/<loop-id>/loop.json`).
 * Exit: 0 TIGHT_LOOP_GREEN, 1 any other status, 2 usage.
 */
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs'
import { join, resolve } from 'node:path'
import { pathToFileURL } from 'node:url'
import {
  CANARY_DEFAULTS,
  CanaryUsageError,
  REPO_ROOT,
  USAGE_EXIT_CODE,
  canaryRoot,
  newCanaryRunId,
  normalizeCanaryOpts,
  parseFlags,
  runArgv,
} from './recall-canary.mjs'
import { loadKernelManifest } from './lib/kovo-dispatch-kernel-review.mjs'
import { kernelLeaseHits } from './run-babysitter.mjs'

export const LOOP_SCHEMA = 'kovo.tight-loop/v1'
export const LOOP_STATUSES = Object.freeze([
  'green',
  'sync_failed',
  'diagnosed',
  'diagnosis_failed',
  'requires_r305_review',
  'fix_failed',
  'still_red',
])
export const USAGE = `Usage: node scripts/tight-loop.mjs [--target <app>] [--host <ssh-host|local>] [--engines <csv>]
    [--timeout-sec <s>] [--budget-usd <usd>] [--auto-fix] [--fast-diag] [--out <loop.json>] [--dry-run]`

export function parseLoopArgs(argv) {
  const opts = parseFlags(
    argv,
    {
      values: {
        '--target': 'target',
        '--host': 'host',
        '--engines': 'engines',
        '--timeout-sec': 'timeoutSec',
        '--budget-usd': 'budgetUsd',
        '--out': 'out',
      },
      bools: {
        '--auto-fix': ['autoFix', true],
        '--fast-diag': ['fastDiag', true],
        '--dry-run': ['dryRun', true],
      },
    },
    {
      ...CANARY_DEFAULTS,
      engines: [...CANARY_DEFAULTS.engines],
      autoFix: false,
      fastDiag: false,
      dryRun: false,
      out: null,
    },
  )
  return opts.help ? opts : normalizeCanaryOpts(opts)
}

const isLocal = host => host === 'local' || host === 'localhost'

/** Pure plan: loop id, every path, and the argv of each step (attempt 1 and the single post-fix attempt). */
export function buildLoopPlan(opts, env = process.env) {
  const loopId = newCanaryRunId().replace(/^canary-/, 'loop-')
  const dir = join(canaryRoot(env), loopId)
  const node = process.execPath
  const script = name => join(REPO_ROOT, 'scripts', name)
  const canary = attempt => {
    const out = join(dir, `canary-${attempt}.json`)
    return {
      out,
      argv: [
        node,
        script('recall-canary.mjs'),
        '--target',
        opts.target,
        '--host',
        opts.host,
        '--engines',
        opts.engines.join(','),
        '--timeout-sec',
        String(opts.timeoutSec),
        '--budget-usd',
        String(opts.budgetUsd),
        '--record-cassettes',
        '--run-id',
        `${loopId}-a${attempt}`,
        '--out',
        out,
      ],
    }
  }
  const dispatch = (stream, mode, model, promptFile, out, extra = []) => [
    node,
    script('kovo-dispatch.mjs'),
    '--stream',
    stream,
    '--mode',
    mode,
    '--model',
    model,
    '--pool',
    'auto',
    '--prompt-file',
    promptFile,
    ...(out ? ['--out', out] : []),
    ...extra,
  ]
  const diagOut = join(dir, 'diagnosis.md')
  return {
    schema: LOOP_SCHEMA,
    loopId,
    dir,
    outPath: opts.out ? resolve(opts.out) : join(dir, 'loop.json'),
    autoFix: opts.autoFix,
    diagModel: opts.fastDiag ? 'fable' : 'opus',
    sync: isLocal(opts.host) ? null : [node, script('kovo-pool-sync.mjs'), '--nodes', opts.host],
    canary: [canary(1), canary(2)],
    diagnose: {
      brief: join(dir, 'diagnose-brief.md'),
      out: diagOut,
      argv: dispatch(
        `${loopId}-diag`,
        'research',
        opts.fastDiag ? 'fable' : 'opus',
        join(dir, 'diagnose-brief.md'),
        diagOut,
      ),
    },
    fix: {
      brief: join(dir, 'fix-brief.md'),
      argv: dispatch(`${loopId}-fix`, 'implement', 'opus', join(dir, 'fix-brief.md'), null, [
        '--auto-merge',
      ]),
    },
  }
}

/** Read-only diagnostic brief: structured canary metadata only (no raw bodies, logs or probe strings). */
export function buildDiagnoseBrief(canaryReport, canaryPath) {
  const digest = {
    canaryJson: canaryPath,
    runId: canaryReport?.runId ?? null,
    target: canaryReport?.target ?? null,
    twin: canaryReport?.twin ?? null,
    failures: canaryReport?.failures ?? [],
    rows: (canaryReport?.rows ?? []).map(({ topRejects, ...r }) => r),
    top_rejected_attempts: canaryReport?.top_rejected_attempts ?? [],
    cassetteDir: canaryReport?.cassetteDir ?? null,
    warnings: canaryReport?.warnings ?? [],
  }
  return [
    '# tight-loop diagnosis (read-only)',
    'A live recall canary failed its fail-closed gate. Find the single systemic root cause (failure class, not the',
    'symptom) from the structured digest below, the canary JSON, and the repo source. Do not read raw logs, HTTP',
    'bodies or transcript message text; query structured fields only. Do not edit files.',
    '',
    '```json',
    JSON.stringify(digest, null, 2),
    '```',
    '',
    'Answer with exactly ONE JSON object (fenced ```json) and nothing after it:',
    '{ "rootCause": "<one sentence>", "fileLine": "<path:line>", "isKernelFile": <true|false>,',
    '  "fixLease": ["<repo-relative path>", ...], "fixSummary": "<what to change>" }',
    '`isKernelFile` must be true when any fixLease path is a confirmation-kernel file (scripts/kernel-manifest.json).',
  ].join('\n')
}

/** Parse the diagnosis report: the last JSON object carrying the required keys (fail closed on anything else). */
export function parseDiagnosis(text) {
  const src = String(text ?? '')
  const candidates = [src, ...[...src.matchAll(/```(?:json)?\s*\n([\s\S]*?)```/g)].map(m => m[1])]
  for (const raw of candidates.reverse()) {
    let obj
    try {
      obj = JSON.parse(raw.trim())
    } catch {
      continue // not this candidate; an earlier fenced block may parse
    }
    if (typeof obj?.result === 'string' && obj.rootCause === undefined) {
      const inner = parseDiagnosis(obj.result)
      if (inner) return inner
      continue
    }
    if (!obj || typeof obj !== 'object' || typeof obj.rootCause !== 'string') continue
    const lease = Array.isArray(obj.fixLease)
      ? obj.fixLease
          .filter(p => typeof p === 'string' && p.trim())
          .map(p => p.trim().replace(/^\.\//, ''))
      : []
    return {
      rootCause: obj.rootCause,
      fileLine: typeof obj.fileLine === 'string' ? obj.fileLine : '',
      // Fail closed: anything but an explicit `false` is treated as a kernel file.
      isKernelFile: obj.isKernelFile !== false,
      fixLease: lease,
      fixSummary: typeof obj.fixSummary === 'string' ? obj.fixSummary : '',
    }
  }
  return null
}

/** Kernel gate: the explicit flag, or any lease path in the kernel manifest / kernel dir; unreadable = kernel. */
export function kernelGate(diagnosis, loadKernelFiles) {
  let files
  try {
    files = loadKernelFiles()
  } catch {
    return { kernel: true, hits: [], reason: 'kernel_manifest_unreadable' }
  }
  const hits = kernelLeaseHits(diagnosis.fixLease, files)
  if (diagnosis.isKernelFile) return { kernel: true, hits, reason: 'diagnosis_flags_kernel_file' }
  return hits.length > 0
    ? { kernel: true, hits, reason: 'fix_lease_hits_kernel_manifest' }
    : { kernel: false, hits }
}

export function buildFixBrief(diagnosis, canaryReport) {
  const cassetteDir = canaryReport?.cassetteDir ?? null
  return [
    `# tight-loop fix: ${diagnosis.rootCause}`,
    '',
    `Root cause at \`${diagnosis.fileLine || 'unknown'}\`. ${diagnosis.fixSummary}`,
    '',
    '## Strict File Lease',
    ...diagnosis.fixLease.map(p => `- \`${p}\``),
    '- Never touch a confirmation-kernel file (scripts/kernel-manifest.json).',
    '',
    '## Verification before commit',
    `1. Prove the fix at $0 in ~3s first: \`kovo-bench run --suite mechanism-kit --target ${canaryReport?.target}` +
      ` --mode agentic --playback-cassettes ${cassetteDir}\` (cassetteDir from the failing canary).`,
    '   If that dir holds no cassette, say so and add a fast class-level regression test instead.',
    '2. Add a fast (<5s) class-level guard for this failure class; targeted `node --test` + `npx tsc --noEmit`.',
    `3. The failing structured gate failures: ${JSON.stringify(canaryReport?.failures ?? [])}`,
  ].join('\n')
}

const readJsonOrNull = path => {
  try {
    return JSON.parse(readFileSync(path, 'utf8'))
  } catch {
    return null
  }
}

export const defaultLoopSteps = () => ({
  sync: async plan => (plan.sync ? (await runArgv(plan.sync, { stream: true })).code : 0),
  canary: async (plan, attempt) => {
    const c = plan.canary[attempt - 1]
    const r = await runArgv(c.argv, { stream: true })
    return { code: r.code, report: readJsonOrNull(c.out), path: c.out }
  },
  diagnose: async (plan, canary) => {
    writeFileSync(plan.diagnose.brief, buildDiagnoseBrief(canary.report, canary.path), {
      mode: 0o600,
    })
    const r = await runArgv(plan.diagnose.argv, { stream: true })
    let text = ''
    try {
      text = readFileSync(plan.diagnose.out, 'utf8')
    } catch {
      text = '' // no report: parseDiagnosis returns null and the loop records diagnosis_failed
    }
    return { code: r.code, diagnosis: r.code === 0 ? parseDiagnosis(text) : null }
  },
  writeFixBrief: (plan, diagnosis, canary) =>
    writeFileSync(plan.fix.brief, buildFixBrief(diagnosis, canary.report), { mode: 0o600 }),
  fix: async plan => (await runArgv(plan.fix.argv, { stream: true })).code,
  loadKernelFiles: () => loadKernelManifest(REPO_ROOT),
})

/** The closed loop. `steps` is injectable; every branch ends in exactly one LOOP_STATUSES value. */
export async function runTightLoop(plan, steps = defaultLoopSteps()) {
  mkdirSync(plan.dir, { recursive: true, mode: 0o700 })
  const report = {
    schema: LOOP_SCHEMA,
    loopId: plan.loopId,
    status: null,
    attempts: [],
    fixDispatches: 0,
  }
  const done = status => ((report.status = status), report)
  const syncAndCanary = async attempt => {
    const syncCode = await steps.sync(plan)
    if (syncCode !== 0) return { syncCode }
    const c = await steps.canary(plan, attempt)
    report.attempts.push({
      attempt,
      code: c.code,
      verdict: c.report?.verdict ?? null,
      canaryJson: c.path,
      cassetteDir: c.report?.cassetteDir ?? null,
      failures: c.report?.failures ?? [
        { engine: null, reason: 'canary_report_missing', detail: `exit=${c.code}` },
      ],
    })
    return { syncCode, canary: c, green: c.code === 0 && c.report?.verdict === 'PASS' }
  }
  const first = await syncAndCanary(1)
  if (first.syncCode !== 0) return done('sync_failed')
  if (first.green) return done('green')
  const d = await steps.diagnose(plan, first.canary)
  report.diagnosis = d.diagnosis
  if (!d.diagnosis) return done('diagnosis_failed')
  if (!plan.autoFix) return done('diagnosed')
  const gate = kernelGate(d.diagnosis, steps.loadKernelFiles)
  report.kernelGate = gate
  if (d.diagnosis.fixLease.length === 0 || !d.diagnosis.fixSummary) return done('diagnosis_failed')
  steps.writeFixBrief(plan, d.diagnosis, first.canary)
  if (gate.kernel) {
    // Never auto-merged: the operator runs the R3-05 independent review lane on the same brief.
    report.kernelReview = {
      suggestedCommand: [...plan.fix.argv.filter(a => a !== '--auto-merge'), '--kernel-review'],
    }
    return done('requires_r305_review')
  }
  report.fixDispatches += 1
  const fixCode = await steps.fix(plan, d.diagnosis, first.canary)
  report.fixExit = fixCode
  if (fixCode !== 0) return done('fix_failed')
  const second = await syncAndCanary(2)
  if (second.syncCode !== 0) return done('sync_failed')
  return done(second.green ? 'green' : 'still_red')
}

export async function main(argv = process.argv.slice(2), steps) {
  const opts = parseLoopArgs(argv)
  if (opts.help) {
    console.log(USAGE)
    return 0
  }
  const plan = buildLoopPlan(opts)
  if (opts.dryRun) {
    console.log(JSON.stringify({ dryRun: true, plan }, null, 2))
    return 0
  }
  const report = await runTightLoop(plan, steps)
  mkdirSync(plan.dir, { recursive: true, mode: 0o700 })
  writeFileSync(plan.outPath, `${JSON.stringify(report, null, 2)}\n`, { mode: 0o600 })
  if (report.status === 'green') console.log(`TIGHT_LOOP_GREEN out=${plan.outPath}`)
  else console.log(`TIGHT_LOOP_${report.status.toUpperCase()} out=${plan.outPath}`)
  return report.status === 'green' ? 0 : 1
}

if (import.meta.url === pathToFileURL(process.argv[1] ?? '').href) {
  main().then(
    code => process.exit(code),
    err => {
      if (err instanceof CanaryUsageError) {
        console.error(`tight-loop: ${err.message}\n${USAGE}`)
        process.exit(USAGE_EXIT_CODE)
      }
      console.error(`tight-loop: ${err?.message ?? err}`)
      process.exit(1)
    },
  )
}

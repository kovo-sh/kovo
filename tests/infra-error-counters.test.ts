/**
 * Infra error counters (`scripts/lib/infra-error-counters.mts`) + their `scripts/run-babysitter.mjs` wiring.
 * Unit cases pin each class and its near-miss twins; real-process cases spawn the actual babysitter around a
 * synthetic child that prints infra failures and exits 0 (no LLM: no anomaly ever fires). Hermetic, < 5s.
 */
import { describe, it, after } from 'node:test'
import assert from 'node:assert/strict'
import { spawn } from 'node:child_process'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import {
  classifyInfraLine,
  createInfraErrorTracker,
  extractArtifactPaths,
  formatInfraErrors,
  scanInfraErrors,
  scanRunDirInfraErrors,
} from '../scripts/lib/infra-error-counters.mts'
import {
  classifySwarmRunFailure,
  SwarmRunFailedError,
} from '../src/server/engine/coding-swarm/run-failure-settlement.ts'
import {
  WORKER_SANDBOX_STARTUP_CODES,
  WorkerSandboxStartupError,
} from '../src/server/runtime/sandbox/worker-sandbox-startup-error.ts'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const SCRIPT = join(REPO_ROOT, 'scripts/run-babysitter.mjs')

const roots: string[] = []
after(() => {
  for (const d of roots) rmSync(d, { recursive: true, force: true })
})
const tmp = () => {
  const d = mkdtempSync(join(tmpdir(), 'kovo-infra-errors-test-'))
  roots.push(d)
  return d
}

const BROWSER = 'BrowserLaunchUnavailableError: chromium could not be launched'
const PLAYWRIGHT =
  "Error: browserType.launch: Executable doesn't exist at /ms-playwright/chromium_headless_shell-1169/chrome-linux/headless_shell"
const SHARED = "Error: EACCES: permission denied, open '/kovo-shared/leads/lead-1.json'"
const SCRATCH = 'mkdir: cannot create directory /kovo-scratch/spill: Permission denied'
const MISSING = 'bash: line 1: rg: command not found'
/** Real producer output: the engine's failed-run message for a worker sandbox that never started. */
const SANDBOX = (() => {
  const failures = [new WorkerSandboxStartupError('ROOTLESS_DOCKER_MOUNT_IDENTITY', 'no mapping')]
  const settlement = classifySwarmRunFailure(failures, { provesRun: 2, confirmed: 1 })
  return new SwarmRunFailedError(failures, settlement, 'coding-swarm').message
})()

describe('classifyInfraLine', () => {
  it('maps each infra failure class', () => {
    assert.deepEqual(classifyInfraLine(BROWSER), ['browserLaunchUnavailable'])
    assert.deepEqual(classifyInfraLine(PLAYWRIGHT), ['browserLaunchUnavailable'])
    assert.deepEqual(classifyInfraLine(SHARED), ['sharedMountEacces'])
    assert.deepEqual(classifyInfraLine(SCRATCH), ['scratchSpillEacces'])
    for (const line of [
      MISSING,
      'sh: 1: jq: not found',
      'zsh: command not found: python3',
      'OCI runtime exec failed: exec: "kovo-run": executable file not found in $PATH',
      'Error: spawn /usr/bin/curl ENOENT',
      'sandbox: kovo-run --prove exited with code 127',
      'node scripts/probe.js exit=127',
    ])
      assert.deepEqual(classifyInfraLine(line), ['missingCoreBinary'], line)
    assert.deepEqual(classifyInfraLine('EACCES /kovo-shared/a and /kovo-scratch/b'), [
      'sharedMountEacces',
      'scratchSpillEacces',
    ])
  })

  it('maps a worker sandbox that never started (real producer messages, every typed code)', () => {
    assert.match(SANDBOX, /sandbox_unavailable:ROOTLESS_DOCKER_MOUNT_IDENTITY/)
    assert.deepEqual(classifyInfraLine(SANDBOX), ['workerSandboxUnavailable'])
    for (const code of WORKER_SANDBOX_STARTUP_CODES) {
      const line = `bash: sandbox error: ${new WorkerSandboxStartupError(code, 'x').message}`
      assert.deepEqual(classifyInfraLine(line), ['workerSandboxUnavailable'], line)
    }
    assert.deepEqual(classifyInfraLine('counter coding_swarm.run_failure.sandbox_unavailable=1'), [
      'workerSandboxUnavailable',
    ])
  })

  it('ignores near-miss twins', () => {
    for (const line of [
      '[cell-tick] c1 t=30 turns=4 prove=1 exit127=3 fp=0',
      "ENOENT: no such file or directory, open '/app/node/config.json'",
      'curl: (22) The requested URL returned error: 404 Not Found',
      'wrote /kovo-shared/leads/lead-1.json',
      'EACCES on /kovo-shared-backup/x.json',
      'make: exit 127 in unrelated-tool',
      'bash: ripgrep-helper: command not found',
      'browser launched OK in 120ms',
      'XROOTLESS_DOCKER_MOUNT_IDENTITY',
      'WORKER_IMAGE_MISSING_HINT=1',
      'sandbox_unavailable_rate 0',
    ])
      assert.deepEqual(classifyInfraLine(line), [], line)
  })
})

describe('scanInfraErrors / scanRunDirInfraErrors', () => {
  it('counts per class in first-seen order over text or lines', () => {
    const r = scanInfraErrors([SHARED, 'ok', BROWSER, SHARED, MISSING].join('\n'))
    assert.deepEqual(r, {
      total: 4,
      counts: {
        browserLaunchUnavailable: 1,
        sharedMountEacces: 2,
        scratchSpillEacces: 0,
        missingCoreBinary: 1,
        workerSandboxUnavailable: 0,
        sandboxDeadShell: 0,
        dbPlantSkipped: 0,
        personaAuthFailed: 0,
      },
      firstSeenClasses: ['sharedMountEacces', 'browserLaunchUnavailable', 'missingCoreBinary'],
    })
    assert.deepEqual(scanInfraErrors([SCRATCH, SCRATCH]).counts.scratchSpillEacces, 2)
    assert.equal(
      formatInfraErrors(r),
      'infraErrors=4(classes=sharedMountEacces,browserLaunchUnavailable,missingCoreBinary)',
    )
    assert.equal(formatInfraErrors(scanInfraErrors('clean\n')), 'infraErrors=0')
  })

  it('walks a run dir for text artifacts, skips binary stores, reports unreadable paths', () => {
    const dir = tmp()
    mkdirSync(join(dir, 'cell-1'))
    writeFileSync(join(dir, 'cell-1', 'transcript.jsonl'), `${JSON.stringify({ out: SCRATCH })}\n`)
    writeFileSync(join(dir, 'run.log'), `${BROWSER}\nclean\n`)
    writeFileSync(join(dir, 'kovo.sqlite'), SHARED)
    const missing = join(dir, 'gone.json')
    const r = scanRunDirInfraErrors([dir, missing])
    assert.equal(r.total, 2)
    assert.deepEqual(r.firstSeenClasses, ['scratchSpillEacces', 'browserLaunchUnavailable'])
    assert.equal(r.counts.sharedMountEacces, 0)
    assert.deepEqual(r.scannedPaths, [
      join(dir, 'cell-1', 'transcript.jsonl'),
      join(dir, 'run.log'),
    ])
    assert.deepEqual(r.unreadablePaths, [{ path: missing, code: 'ENOENT' }])
  })

  it('tracker merges stream lines with the artifacts they mention', () => {
    const dir = tmp()
    const score = join(dir, 'scorecard.json')
    writeFileSync(score, JSON.stringify({ err: MISSING }))
    assert.deepEqual(extractArtifactPaths(`scorecard: ${score}, log=${dir}/x.log`), [
      score,
      `${dir}/x.log`,
    ])
    const t = createInfraErrorTracker()
    t.line(BROWSER)
    t.line(`scorecard: ${score}`)
    const r = t.finish([])
    assert.equal(r.total, 2)
    assert.equal(r.stream.total, 1)
    assert.equal(r.artifacts.counts.missingCoreBinary, 1)
    assert.deepEqual(r.firstSeenClasses, ['browserLaunchUnavailable', 'missingCoreBinary'])
  })
})

/** Synthetic child: prints CHILD_LINES (JSON array), half on stderr, writes an optional scorecard, exits 0. */
const CHILD = `
const fs = require('node:fs')
if (process.env.CHILD_SCORE) fs.writeFileSync(process.env.CHILD_SCORE, JSON.stringify({ note: process.env.CHILD_SCORE_LINE }))
JSON.parse(process.env.CHILD_LINES).forEach((l, i) => (i % 2 ? process.stderr : process.stdout).write(l + '\\n'))
`

function runBabysitter(
  dir: string,
  lines: string[],
  extra: string[] = [],
  env: Record<string, string> = {},
) {
  const out = join(dir, 'incident.json')
  writeFileSync(join(dir, 'child.cjs'), CHILD)
  const args = [SCRIPT, '--out', out, ...extra, '--', process.execPath, join(dir, 'child.cjs')]
  return new Promise<{
    code: number | null
    stdout: string
    stderr: string
    report: Record<string, any>
  }>(res => {
    const child = spawn(process.execPath, args, {
      env: { ...process.env, KOVO_TMPDIR: dir, CHILD_LINES: JSON.stringify(lines), ...env },
      stdio: ['ignore', 'pipe', 'pipe'],
    })
    let stdout = ''
    let stderr = ''
    child.stdout.on('data', c => (stdout += c))
    child.stderr.on('data', c => (stderr += c))
    child.on('close', code =>
      res({ code, stdout, stderr, report: JSON.parse(readFileSync(out, 'utf8')) }),
    )
  })
}

/** Lines of the babysitter's own summary (child output is teed to stdout before it). */
const summaryLines = (stdout: string) =>
  stdout.slice(stdout.lastIndexOf('[run-babysitter] ')).trim().split('\n').length

describe('run-babysitter infra error counters (real process)', () => {
  it('clean child: exit 0, infraErrors.total 0, gate passes', async () => {
    const r = await runBabysitter(
      tmp(),
      ['[cell-done] cell=1 status=pass fp=0'],
      ['--fail-on-infra-errors'],
    )
    assert.equal(r.code, 0)
    assert.equal(r.report.verdict, 'GREEN')
    assert.equal(r.report.infraErrors.total, 0)
    assert.equal(r.report.infraErrorGate, 'pass')
    assert.match(r.stdout, /GREEN exit=0 .* infraErrors=0\n/)
    assert.ok(summaryLines(r.stdout) <= 8)
  })

  it('--fail-on-infra-errors: browser + /kovo-shared EACCES (+ scorecard artifact) fail a clean exit with 4', async () => {
    const dir = tmp()
    const score = join(dir, 'scorecard.json')
    const r = await runBabysitter(
      dir,
      [BROWSER, SHARED, 'ok', `scorecard: ${score}`],
      ['--fail-on-infra-errors'],
      {
        CHILD_SCORE: score,
        CHILD_SCORE_LINE: SCRATCH,
      },
    )
    assert.equal(r.code, 4)
    assert.equal(r.report.exitCode, 4)
    assert.equal(r.report.verdict, 'INFRA_ERROR_GATE_FAIL')
    assert.equal(r.report.infraErrorGate, 'fail')
    assert.equal(r.report.attempts[0].childExit.code, 0)
    const infra = r.report.infraErrors
    assert.deepEqual(infra.counts, {
      browserLaunchUnavailable: 1,
      sharedMountEacces: 1,
      scratchSpillEacces: 1,
      missingCoreBinary: 0,
      workerSandboxUnavailable: 0,
      sandboxDeadShell: 0,
      dbPlantSkipped: 0,
      personaAuthFailed: 0,
    })
    assert.equal(infra.total, 3)
    assert.equal(infra.stream.total, 2)
    assert.deepEqual(infra.artifacts.scannedPaths, [score])
    assert.deepEqual(infra.firstSeenClasses, [
      'browserLaunchUnavailable',
      'sharedMountEacces',
      'scratchSpillEacces',
    ])
    assert.match(r.stderr, /INFRA_ERROR_GATE_FAIL infraErrors=3/)
    assert.doesNotMatch(readFileSync(join(dir, 'incident.json'), 'utf8'), /permission denied, open/)
  })

  it('--fail-on-infra-errors: a dead worker sandbox behind a clean child exit fails with 4', async () => {
    const r = await runBabysitter(
      tmp(),
      ['[cell-done] cell=1 status=pass', SANDBOX],
      ['--fail-on-infra-errors'],
    )
    assert.equal(r.code, 4)
    assert.equal(r.report.verdict, 'INFRA_ERROR_GATE_FAIL')
    assert.equal(r.report.infraErrors.counts.workerSandboxUnavailable, 1)
    assert.deepEqual(r.report.infraErrors.firstSeenClasses, ['workerSandboxUnavailable'])
  })

  it('default mode: records infraErrors and surfaces them in the summary without failing', async () => {
    const r = await runBabysitter(tmp(), [MISSING, SHARED])
    assert.equal(r.code, 0)
    assert.equal(r.report.verdict, 'GREEN')
    assert.equal(r.report.infraErrorGate, 'off')
    assert.equal(r.report.infraErrors.total, 2)
    assert.equal(r.report.infraErrors.counts.missingCoreBinary, 1)
    assert.equal(r.report.infraErrors.counts.sharedMountEacces, 1)
    assert.match(r.stdout, /infraErrors=2\(classes=missingCoreBinary,sharedMountEacces\)/)
    assert.ok(summaryLines(r.stdout) <= 8)
  })
})

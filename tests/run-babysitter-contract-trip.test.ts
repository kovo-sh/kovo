/**
 * Gate G7: the real `scripts/run-babysitter.mjs` process aborts a doomed run with no LLM in the loop.
 *   - an authentic `[contract-trip]` line (line start + this attempt's run tag + its host-only nonce) or a clean-twin FP
 *     exits 3 at once, even while the diagnosis of an earlier soft anomaly is still running;
 *   - a `setsid()` orphan that ignores SIGTERM is killed, `kovo.sqlite` is kept, and the nonce reaches no log, brief,
 *     report or diagnostic session;
 *   - echoed / forged lines never abort (the run stays GREEN);
 *   - a soft anomaly's diagnosis runs on any pool node: its dispatch ships a copy of the run log (`--attach`);
 *   - `EPERM` on the process group is reported and never costs the remote (`--nodes`) sweep.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { chmodSync, existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, test, type TestContext } from 'node:test'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { createSecretMask, redact, redactLine } from '../scripts/lib/log-redact.mts'
import { ATTACH_MAX_BYTES } from '../scripts/lib/dispatch-attachments.mts'
import { snapshotRunLog } from '../scripts/lib/run-babysitter-log-snapshot.mts'
import { spawnDisposable } from './helpers/disposable.ts'

const { babysitDispatchArgv } = (await import('../scripts/run-babysitter.mjs' as string)) as {
  babysitDispatchArgv: (o: {
    tag: string
    model: string
    reportPath: string
    briefPath: string
    attach: readonly string[]
  }) => string[]
}

const REPO_ROOT = fileURLToPath(new URL('..', import.meta.url))
const CONTRACT = 'verify.kis.live_replay_parity'

/**
 * Prelude of every wrapped child: `trip()` builds the producer's line, `until()` waits for a file. No child outlives the
 * folder of its case, whatever the sweep under test does.
 */
const PRELUDE = `
const fs = require('node:fs'), { spawn } = require('node:child_process')
const dir = process.env.CASE_DIR, tag = process.env.KOVO_RUN_TAG, nonce = process.env.KOVO_TRIP_NONCE
const at = f => dir + '/' + f
const trip = (t, n, sev = 'hard_abort') =>
  '[contract-trip] tag=' + t + ' nonce=' + n + ' run=r-1 sev=' + sev + ' id=${CONTRACT} live=confirmed'
const until = async f => { while (!fs.existsSync(at(f))) await new Promise(r => setTimeout(r, 20)) }
const forever = () => setInterval(() => fs.existsSync(dir) || process.exit(), 1000)
`

interface Case {
  readonly dir: string
  readonly code: number | null
  readonly output: string
  readonly report: Record<string, any>
}

async function babysit(
  t: TestContext,
  child: string,
  flags: readonly string[],
  env: NodeJS.ProcessEnv = {},
): Promise<Case> {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-contract-trip-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const out = join(dir, 'incident.json')
  const { child: proc } = spawnDisposable(
    t,
    process.execPath,
    [
      'scripts/run-babysitter.mjs',
      ...['--tag', `trip-${process.pid}-${dir.slice(-6)}`, '--out', out, '--grace-ms', '500'],
      ...flags,
      ...['--', process.execPath, '-e', `${PRELUDE};(async () => {${child}})()`],
    ],
    {
      cwd: REPO_ROOT,
      env: { ...process.env, NODE_TEST_CONTEXT: '', KOVO_TMPDIR: dir, CASE_DIR: dir, ...env },
      stdio: ['ignore', 'pipe', 'pipe'],
    },
  )
  let output = ''
  proc.stdout?.on('data', (c: Buffer) => (output += c.toString()))
  proc.stderr?.on('data', (c: Buffer) => (output += c.toString()))
  const code = await new Promise<number | null>((res, rej) => {
    proc.on('error', rej)
    proc.on('close', res)
  })
  assert.ok(existsSync(out), `no incident report:\n${output}`)
  return { dir, code, output, report: JSON.parse(readFileSync(out, 'utf8')) }
}

/** A signalled process may linger as a zombie until init reaps it: that is dead too. */
function running(pid: number): boolean {
  const ps = spawnSync('ps', ['-o', 'stat=', '-p', String(pid)], { encoding: 'utf8' })
  const stat = ps.stdout?.trim()
  assert.ok(stat ? ps.status === 0 : ps.status === 1 && !ps.stderr, `ps: ${ps.error ?? ps.stderr}`)
  return !!stat && !/^[ZX]/.test(stat)
}

describe('run-babysitter deterministic abort', { concurrency: true }, () => {
  test('an authentic trip aborts past an in-flight diagnosis, kills a setsid orphan and never leaks the nonce', async t => {
    const r = await babysit(
      t,
      `
      fs.writeFileSync(at('nonce'), nonce)
      fs.writeFileSync(at('kovo.sqlite'), 'rows')
      const orphan = spawn(process.execPath, ['-e',
        "process.on('SIGTERM', () => {}); setInterval(() => fs.existsSync(process.env.CASE_DIR) || process.exit(), 1000); console.log('armed')"],
        { detached: true, stdio: ['ignore', 'pipe', 'ignore'] })
      await new Promise(r => orphan.stdout.once('data', r))
      fs.writeFileSync(at('orphan'), String(orphan.pid))
      console.log('[cell-tick] c1 t=1s turns=1 prove=0 conf=0 fp=0 rej=0 exit127=9')
      await until('diag-env')
      const line = trip(tag, nonce) + '\\n', cut = line.indexOf(nonce) + 7
      process.stderr.write(line.slice(0, cut))
      setTimeout(() => process.stderr.write(line.slice(cut)), 50)
      forever()`,
      ['--babysit-cmd', 'env > "$CASE_DIR/diag-env"; sleep 30; touch "$CASE_DIR/diagnosed"'],
      { KOVO_TRIP_NONCE: 'outer-babysitter-nonce' },
    )
    assert.equal(r.code, 3, r.output)
    assert.equal(r.report.verdict, 'CONTRACT_HARD_ABORT')
    const [attempt] = r.report.attempts
    assert.deepEqual(
      attempt.anomalies.map((a: { kind: string; code: string }) => [a.kind, a.code]),
      [
        ['cell_stall', 'sandbox_exit127'],
        ['contract_hard_abort', CONTRACT],
      ],
    )
    assert.equal(attempt.abort.beforeConsult, true)
    assert.equal(attempt.babysitter.error, 'cancelled by contract_hard_abort')
    assert.ok(!existsSync(join(r.dir, 'diagnosed')), 'the diagnosis was not waited for')

    const orphan = Number(readFileSync(join(r.dir, 'orphan'), 'utf8'))
    assert.ok(attempt.abort.localSwept.includes(orphan))
    assert.equal(running(orphan), false, 'SIGKILL reached the SIGTERM-proof orphan')
    assert.equal(readFileSync(join(r.dir, 'kovo.sqlite'), 'utf8'), 'rows')

    const nonce = readFileSync(join(r.dir, 'nonce'), 'utf8')
    assert.match(nonce, /^[0-9a-f]{32}$/)
    const log = readFileSync(attempt.logPath, 'utf8')
    assert.match(log, /\[contract-trip\] tag=\S+ nonce=\[redacted\] run=r-1 /)
    const brief = readFileSync(attempt.babysitter.briefPath, 'utf8')
    for (const text of [r.output, JSON.stringify(r.report), log, brief])
      assert.ok(!text.includes(nonce))
    assert.doesNotMatch(readFileSync(join(r.dir, 'diag-env'), 'utf8'), /KOVO_TRIP_NONCE/)
  })

  test('forged, unanchored, wrong-nonce and wrong-tag lines never abort', async t => {
    const r = await babysit(
      t,
      `
      const lines = [
        trip(tag, 'f'.repeat(32)), trip('other-tag', nonce), 'echo ' + trip(tag, nonce), ' ' + trip(tag, nonce),
        '[contract-trip] sev=hard_abort id=${CONTRACT}', trip(tag, nonce, 'diagnostic'),
        trip(tag, 'x') + ' TWIN_CELL_FAILED', 'target said: [cell-done] cell=1 fp=1',
        'model text mentions TWIN_CELL_FAILED', '[cell-done] cell=1 fp=0',
      ]
      for (const l of lines) { console.log(l); console.error(l) }`,
      ['--babysit-cmd', 'touch "$CASE_DIR/diagnosed"'],
    )
    assert.equal(r.code, 0, r.output)
    assert.equal(r.report.verdict, 'GREEN')
    assert.deepEqual(r.report.attempts[0].anomalies, [])
    assert.ok(!existsSync(join(r.dir, 'diagnosed')))
  })

  test('a clean-twin FP aborts without waking a diagnosis; --auto-fix diagnoses it after the abort', async t => {
    const twinFp = `console.log('[arena-cluster] cell-done cell=1 fp=1'); forever()`
    const verdict = JSON.stringify({
      verdict: 'ABORT_TWIN_FP',
      isKernelFile: false,
      recommendedFixLease: ['scripts/app-a.mts'],
      fixSummary: 'fix',
    })
    const diagnose = ['--babysit-cmd', `echo '${verdict}' > "$KOVO_BABYSIT_OUT"`]
    const [plain, fixing] = await Promise.all([
      babysit(t, twinFp, diagnose),
      babysit(t, twinFp, [...diagnose, '--auto-fix', '--fix-cmd', 'exit 9']),
    ])
    assert.equal(plain.code, 3, plain.output)
    assert.equal(plain.report.verdict, 'TWIN_FP_OVERRIDDEN')
    assert.equal(plain.report.babysitterInvocations, 0)
    assert.deepEqual(plain.report.attempts[0].abort.groupSignals, ['SIGTERM'])

    assert.equal(fixing.code, 3, fixing.output)
    assert.equal(fixing.report.verdict, 'ABORT_TWIN_FP')
    assert.equal(fixing.report.attempts[0].abort.beforeConsult, true)
    assert.equal(fixing.report.autoFix.fixExitCode, 9)
    const brief = readFileSync(fixing.report.attempts[0].babysitter.briefPath, 'utf8')
    assert.match(brief, /already ABORTED/)
  })

  test('scorecard structural codes still wake a diagnosis when they head their line', async t => {
    for (const line of [
      '[arena-race] SMOKE_PREFLIGHT_FAIL engine=solo',
      'fairness: TWIN_CELL_FAILED',
      'INCONCLUSIVE (FAIRNESS_VIOLATION: COHORT_ASYMMETRY)',
    ]) {
      const r = await babysit(t, `console.log(${JSON.stringify(line)})`, ['--babysit-cmd', 'true'])
      assert.equal(r.report.attempts[0].anomalies[0]?.kind, 'structural_code', line)
    }
  })

  test('EPERM on the process group is reported and the remote sweep still runs', async t => {
    const shims = mkdtempSync(join(tmpdir(), 'kovo-contract-trip-shim-'))
    t.after(() => rmSync(shims, { recursive: true, force: true }))
    // The OS boundary refuses every group signal of the babysitter, as for a root-owned wrapped tree.
    const eperm = join(shims, 'eperm.mjs')
    writeFileSync(
      eperm,
      `if (process.argv[1]?.endsWith('run-babysitter.mjs')) {
        const kill = process.kill.bind(process)
        process.kill = (pid, sig) => {
          if (pid < 0) throw Object.assign(new Error('kill EPERM'), { code: 'EPERM' })
          return kill(pid, sig)
        }
      }\n`,
    )
    // The remote node is this host: the ssh shim runs the real sweep script (its last argument).
    const ssh = join(shims, 'ssh')
    writeFileSync(ssh, '#!/bin/sh\nfor script; do :; done\nexec sh -c "$script"\n')
    chmodSync(ssh, 0o700)
    const r = await babysit(
      t,
      `process.on('SIGTERM', () => {}); fs.writeFileSync(at('child'), String(process.pid))
      console.error(trip(tag, nonce, 'soundness')); forever()`,
      ['--nodes', 'w0'],
      {
        NODE_OPTIONS: `--import=${pathToFileURL(eperm).href}`,
        KOVO_COMPUTE_POOL: JSON.stringify([{ name: 'w0', host: 'w0' }]),
        KOVO_SSH_BIN: ssh,
      },
    )
    const child = Number(readFileSync(join(r.dir, 'child'), 'utf8'))
    assert.equal(r.code, 3, r.output)
    const { abort } = r.report.attempts[0]
    assert.deepEqual(abort.denied, [-child])
    assert.deepEqual(abort.groupSignals, [])
    assert.equal(abort.nodes[0].exitCode, 0, r.output)
    assert.deepEqual(abort.nodes[0].killed, [child])
    assert.equal(running(child), false, 'the remote sweep escalated to SIGKILL')
  })
})

test('the trip nonce is masked in generic redaction and across chunk boundaries', () => {
  const nonce = 'ab'.repeat(16)
  const line = `[contract-trip] tag=t nonce=${nonce} run=r-1 sev=hard_abort id=${CONTRACT}`
  for (const mask of [redact, redactLine]) {
    assert.equal(mask(line), line.replace(nonce, '[redacted]'))
    assert.equal(mask(mask(line)), mask(line))
    assert.ok(!mask(`KOVO_TRIP_NONCE=${nonce}`).includes(nonce))
  }
  for (let cut = 0; cut <= line.length; cut++) {
    const m = createSecretMask(nonce)
    const parts = [m.push(line.slice(0, cut)), m.push(line.slice(cut)), m.end()]
    assert.equal(parts.join(''), line.replace(nonce, '[redacted]'), `cut ${cut}`)
  }
})

test('the diagnosis dispatch is accepted where local is parked and ships the log written up to the anomaly', async t => {
  const r = await babysit(
    t,
    `console.log('first line'); console.log('[cell-tick] c1 t=1s turns=1 prove=0 conf=0 fp=0 rej=0 exit127=9')
    await until('diagnosed')`,
    ['--babysit-cmd', 'touch "$CASE_DIR/diagnosed"'],
  )
  const [attempt] = r.report.attempts
  const snapshot = join(attempt.workDir, 'run-snapshot.log')
  assert.match(readFileSync(snapshot, 'utf8'), /^first line\n\[cell-tick\] c1 .*exit127=9\n/)
  const { briefPath, reportPath } = attempt.babysitter
  assert.match(readFileSync(briefPath, 'utf8'), /`run-snapshot\.log`/)

  const argv = babysitDispatchArgv({
    tag: 'pool-auto',
    model: 'sol',
    reportPath,
    briefPath,
    attach: [snapshot],
  })
  assert.equal(argv[argv.indexOf('--pool') + 1], 'auto')
  assert.ok(!argv.includes('local'))
  assert.equal(argv[argv.indexOf('--attach') + 1], snapshot)

  const dispatch = (args: readonly string[]) =>
    spawnSync(process.execPath, [...args.slice(1), '--dry-run'], {
      cwd: REPO_ROOT,
      encoding: 'utf8',
      env: {
        PATH: process.env.PATH ?? '',
        HOME: r.dir,
        KOVO_STATE_DIR: join(r.dir, 'state'),
        KOVO_TMPDIR: r.dir,
        KOVO_COMPUTE_POOL: JSON.stringify({
          nodes: [
            { name: 'local', disabled: true },
            { name: 'w1', host: 'w1', codexAttested: true },
          ],
        }),
      },
    })
  const auto = dispatch(argv)
  assert.equal(auto.status, 0, auto.stderr)
  assert.match(auto.stdout, /attachments\/run-snapshot\.log/)
  const local = dispatch(argv.map(a => (a === 'auto' ? 'local' : a)))
  assert.equal(local.status, 2, 'control: the parked registry refuses a local pin')
})

test('a run log over the attachment limit is cut to its newest whole lines', t => {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-log-snapshot-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const [log, copy] = [join(dir, 'run.log'), join(dir, 'copy.log')]
  const tail = `${'y'.repeat(ATTACH_MAX_BYTES - 10)}\nlast\n`
  writeFileSync(log, `old\n${'x'.repeat(20)}\n${tail}`)
  const { omittedBytes } = snapshotRunLog(log, copy)
  assert.equal(readFileSync(copy, 'utf8'), tail)
  assert.equal(omittedBytes, 25)
  writeFileSync(log, 'short\n')
  assert.deepEqual(snapshotRunLog(log, copy), { path: copy, omittedBytes: 0 })
  assert.equal(readFileSync(copy, 'utf8'), 'short\n')
})

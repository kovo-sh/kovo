/**
 * The preflight gate module (`scripts/lib/kovo-dispatch-preflight-gate.mts`), run as real processes over a stand-in
 * `scripts/worker-gate.sh`: exit 0 / 1 are the only verdicts, every other end of the child is `infra` (no verdict on
 * the branch), and only `deferUnwired` may set KOVO_GATE_DEFER_UNWIRED.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { type TestContext, test } from 'node:test'
import {
  PREFLIGHT_GATE_CMD_ENV,
  PREFLIGHT_GATE_TIMEOUT_SEC,
  preflightGateSpec,
  runPreflightGate,
  runVerdict,
  unplacedGate,
} from '../scripts/lib/kovo-dispatch-preflight-gate.mts'

/** A worktree whose worker-gate.sh is `script`. */
function worktree(t: TestContext, script: string) {
  const root = mkdtempSync(join(tmpdir(), 'kovo-pfgate-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  mkdirSync(join(root, 'scripts'))
  writeFileSync(join(root, 'scripts/worker-gate.sh'), script)
  const env: Record<string, string | undefined> = {
    ...process.env,
    KOVO_TMPDIR: join(root, 'tmp'),
    KOVO_GATE_DEFER_UNWIRED: '1',
  }
  delete env[PREFLIGHT_GATE_CMD_ENV]
  return { root, env }
}

test('the default gate runs worker-gate.sh --preflight in the worktree against the base', t => {
  const { root, env } = worktree(
    t,
    'echo "$1 base=$KOVO_GATE_BASE_REF defer=${KOVO_GATE_DEFER_UNWIRED-unset}"; pwd -P',
  )
  const run = (deferUnwired?: boolean) =>
    runPreflightGate({ worktree: root, base: 'b1', env, deferUnwired })
  const strict = run()
  assert.deepEqual([strict.ok, strict.infra], [true, null])
  const [line, cwd] = strict.output.split('\n')
  // An ambient KOVO_GATE_DEFER_UNWIRED=1 never defers check-unwired by itself.
  assert.equal(line, '--preflight base=b1 defer=unset')
  assert.equal(cwd, spawnSync('pwd', ['-P'], { cwd: root, encoding: 'utf8' }).stdout.trim())
  assert.match(run(true).output, /defer=1$/m)
})

test('exit 1 is the branch FAIL: the full output, and its last 20 lines as the tail', t => {
  const { root, env } = worktree(t, 'seq 1 40; exit 1')
  const r = runPreflightGate({ worktree: root, base: 'main', env })
  assert.deepEqual([r.ok, r.infra], [false, null])
  assert.equal(r.output.split('\n').length, 40)
  assert.deepEqual(
    r.tail.split('\n'),
    Array.from({ length: 20 }, (_, i) => String(i + 21)),
  )
})

for (const end of ['exit 2', 'exit 75', 'exit 76', 'exit 124', 'exit 127', 'kill -9 $$'])
  test(`a gate that ends with \`${end}\` names no verdict`, t => {
    const { root, env } = worktree(t, `echo ran; ${end}`)
    const r = runPreflightGate({ worktree: root, base: 'main', env })
    assert.equal(r.ok, false)
    assert.equal(r.output, 'ran')
    assert.ok(r.infra?.startsWith('preflight gate'), String(r.infra))
  })

test('a gate that could not start or hit its wall clock names no verdict', t => {
  const { root, env } = worktree(t, 'exit 0')
  const gone = runPreflightGate({ worktree: join(root, 'absent'), base: 'main', env })
  assert.deepEqual([gone.ok, gone.infra], [false, 'preflight gate: spawn failed: ENOENT'])
  const slow = spawnSync('sleep', ['5'], { timeout: 50, encoding: 'utf8' })
  assert.equal(runVerdict(slow, 'x').infra, 'x: timed out (ETIMEDOUT)')
  // `spawnAllSync` reports a child error as a string, beside a status that must not win.
  const wire = runVerdict({ status: 0, signal: null, error: 'ENOBUFS' })
  assert.deepEqual([wire.ok, wire.infra], [false, 'preflight gate: spawn failed: ENOBUFS'])
})

test('an unplaced gate is infra, never a FAIL', () => {
  const r = unplacedGate('no node')
  assert.equal(r.ok, false)
  assert.equal(r.infra, 'preflight gate unplaced: no node')
})

test('a custom gate command runs through bash -c under the same wall clock', () => {
  const env = { ...process.env, [PREFLIGHT_GATE_CMD_ENV]: 'true && true' }
  const s = preflightGateSpec({ worktree: '/w', base: 'main', env, deferUnwired: false })
  assert.deepEqual([s.cmd, s.args], ['bash', ['-c', 'true && true']])
  assert.deepEqual([s.opts.cwd, s.opts.timeout], ['/w', PREFLIGHT_GATE_TIMEOUT_SEC * 1000])
})

/**
 * How an exited orphan-repair dispatch ended, read from its log slice: a scope starter that passed its probe but was
 * refused at launch writes its error into the log before node runs, and must read as an infra fault, never as `ran`.
 * The refusal is a real child behind a PATH `systemd-run` shim.
 */
import assert from 'node:assert/strict'
import { chmodSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { setTimeout as delay } from 'node:timers/promises'
import { test, type TestContext } from 'node:test'
import { dispatchEnd, dispatchFault } from '../scripts/lib/merge-train-orphan-dispatch-log.mts'
import { spawnDetachedDispatch } from '../scripts/lib/merge-train-orphan-dispatch.mts'

const EARLIER = '[kovo-dispatch] DAG_START id=earlier\n'
const REFUSAL = 'Failed to start transient scope unit: Connection timed out'

function tempDir(t: TestContext): string {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-dispatch-log-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

/** The end of a dispatch that wrote `output` after an earlier launch's lines in the shared stream log. */
function endOf(t: TestContext, output: string, headUnmoved = true) {
  const logFile = join(tempDir(t), 'app-x.log')
  writeFileSync(logFile, EARLIER + output)
  return dispatchEnd(logFile, EARLIER.length, () => headUnmoved)
}

test('a systemd-run refused after its probe passed is an infra fault naming its error', async t => {
  const dir = tempDir(t)
  mkdirSync(join(dir, 'bin'))
  const shim = join(dir, 'bin/systemd-run')
  writeFileSync(shim, `#!/bin/sh\necho '${REFUSAL}' >&2\nexit 1\n`)
  chmodSync(shim, 0o755)
  const logFile = join(dir, 'app-x.log')
  writeFileSync(logFile, EARLIER)
  const env = { ...process.env, PATH: `${join(dir, 'bin')}:${process.env.PATH}` }
  const launch = { stream: 'app-x', repo: dir, args: [], env, logFile, say: () => {} }
  const got = spawnDetachedDispatch(launch, {
    scopeProbe: {
      env: { KOVO_WORKER_MEM_CAP: '1' },
      run: () => ({ status: 0, stdout: '', stderr: '' }),
      platform: 'linux',
    },
  })
  assert.ok(got)
  while (!readFileSync(logFile, 'utf8').endsWith(`${REFUSAL}\n`))
    await delay(10, undefined, { signal: t.signal })
  const end = dispatchEnd(logFile, got.logOffset, () => true)
  assert.deepEqual(end, { kind: 'never_started', output: REFUSAL })
  const reason = `dispatch_never_started ${REFUSAL}`
  assert.deepEqual(dispatchFault(end), { reason, printed: JSON.stringify(reason) })
})

test('a silent death keeps its bare reason code', t => {
  const reason = 'dispatch_died_before_output'
  assert.deepEqual(dispatchFault(endOf(t, '')), { reason, printed: reason })
})

test('control: launcher noise before a dispatcher line, or a moved head, is a dispatch that ran', t => {
  const ran = { kind: 'ran' }
  assert.deepEqual(endOf(t, '(node:1) Warning: x\n[kovo-dispatch] DAG_START id=app-x\n'), ran)
  assert.deepEqual(endOf(t, `${REFUSAL}\n`, false), ran)
  assert.equal(dispatchFault(endOf(t, `${REFUSAL}\n`, false)), null)
})

test('control: a dispatcher rejection still wins over launcher noise', t => {
  const out =
    'noise\n[kovo-dispatch] error: bad lease\n[kovo-dispatch] DISPATCH_REJECTED stream=app-x reason=usage\n'
  assert.deepEqual(endOf(t, out), { kind: 'rejected', reason: 'usage', error: 'error: bad lease' })
})

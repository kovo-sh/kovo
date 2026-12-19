/**
 * Staged-file limit unit parity (shift-left `worker/bridge.ts:stageFile:limit-unit-drift`): the host `jobSchema` and
 * the worker bridge's `stageFile` cap `files[].content` in ONE unit (UTF-8 bytes) from ONE registered budget
 * (`WORKER_BRIDGE_BUDGETS`), so a job the host accepts always stages inside the bridge and a job the bridge would
 * reject never leaves the host. Hermetic, <5s: the real `jobSchema` feeds a real `node worker/bridge.ts` one-shot
 * child (no Docker), with ASCII + exact-boundary multibyte clean twins.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'

import { WORKER_BRIDGE_BUDGETS } from '../src/server/core/budgets/run-safety-budgets-worker-bridge.ts'
import { jobSchema } from '../src/server/runtime/sandbox/worker-backend-types.ts'
import { BRIDGE_WORKER_LIMITS } from '../worker/bridge.ts'
import { spawnDisposable } from './helpers/disposable.ts'

const BRIDGE = join(import.meta.dirname, '..', 'worker', 'bridge.ts')
const CAP = WORKER_BRIDGE_BUDGETS.maxStagedFileBytes

function rawJob(content: string) {
  return {
    assignmentId: randomUUID(),
    files: [{ name: 'a.txt', content }],
    command: 'wc -c < /evidence/a.txt',
    outputs: [],
    timeoutMs: 5_000,
  }
}

/** Exactly what `WorkerBackend.run` sends: the job JSON-encoded onto the bridge's stdin (host validation skipped). */
async function runOneShot(
  t: TestContext,
  job: unknown,
): Promise<{ code: number | null; stdout: string; stderr: string }> {
  const tmp = mkdtempSync(join(tmpdir(), 'kovo-bridge-limit-parity-'))
  t.after(() => rmSync(tmp, { recursive: true, force: true }))
  const { child } = spawnDisposable(t, process.execPath, [BRIDGE], {
    env: {
      PATH: process.env.PATH,
      HOME: tmp,
      TMPDIR: tmp,
      KOVO_SCRATCH: join(tmp, 'scratch'),
      KOVO_IPC_DIR: join(tmp, 'ipc'),
    },
    stdio: ['pipe', 'pipe', 'pipe'],
  })
  let stdout = ''
  let stderr = ''
  child.stdout!.on('data', chunk => (stdout += String(chunk)))
  child.stderr!.on('data', chunk => (stderr += String(chunk)))
  const exited = new Promise<number | null>(resolve => child.once('close', resolve))
  child.stdin!.end(JSON.stringify(job))
  return { code: await exited, stdout, stderr }
}

/** '€' is 3 UTF-8 bytes / 1 UTF-16 code unit; pads with ASCII to land on exactly `bytes`. */
function multibyteOfBytes(bytes: number): string {
  return '€'.repeat(Math.floor(bytes / 3)) + 'a'.repeat(bytes % 3)
}

test('the bridge mirror is byte-identical to the registered host budget', () => {
  assert.deepEqual({ ...BRIDGE_WORKER_LIMITS }, { ...WORKER_BRIDGE_BUDGETS })
})

test(
  'clean twin: a host-accepted 1 MB ASCII input stages and runs in the bridge',
  { timeout: 15_000 },
  async t => {
    const { code, stdout, stderr } = await runOneShot(
      t,
      jobSchema.parse(rawJob('a'.repeat(1_000_000))),
    )
    assert.equal(code, 0, stderr)
    assert.equal((JSON.parse(stdout) as { exitCode: number }).exitCode, 0)
  },
)

test(
  'clean twin: multibyte input at exactly the byte cap is host-accepted and stages',
  { timeout: 15_000 },
  async t => {
    const content = multibyteOfBytes(CAP)
    assert.equal(Buffer.byteLength(content), CAP)
    const { code, stdout, stderr } = await runOneShot(t, jobSchema.parse(rawJob(content)))
    assert.equal(
      code,
      0,
      `host jobSchema accepted the job but the bridge rejected it: ${stderr.trim()}`,
    )
    const result = JSON.parse(stdout) as { exitCode: number; stdout: string }
    assert.equal(result.exitCode, 0)
    assert.equal(result.stdout.trim(), String(CAP))
  },
)

test('a 1M-char multibyte input (3 MB UTF-8) is rejected by the host, never deferred to the bridge', async t => {
  const content = '€'.repeat(1_000_000)
  assert.ok(content.length <= CAP, 'precondition: within a code-unit reading of the cap')
  assert.ok(Buffer.byteLength(content) > CAP, 'precondition: above the UTF-8 byte cap')
  const parsed = jobSchema.safeParse(rawJob(content))
  assert.equal(parsed.success, false, 'host jobSchema accepted a job the bridge cannot stage')
  // The bridge enforces the same bytes cap on the same job (fail-closed at both ends).
  const { code } = await runOneShot(t, rawJob(content))
  assert.equal(code, 1)
})

test('one byte over the cap is rejected by the host and by the bridge', async t => {
  const content = multibyteOfBytes(CAP + 1)
  assert.equal(jobSchema.safeParse(rawJob(content)).success, false)
  const { code } = await runOneShot(t, rawJob(content))
  assert.equal(code, 1)
})

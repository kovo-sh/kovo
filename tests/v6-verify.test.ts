/**
 * A worker reply above 48 KiB goes through a file that the container writes and the host reads, on a real engine.
 *
 * Gate: only with `KOVO_REQUIRE_DOCKER_TESTS=1`, where a missing daemon or worker image fails the test.
 */
import assert from 'node:assert/strict'
import { execFile as execFileCb } from 'node:child_process'
import { randomUUID } from 'node:crypto'
import test, { before } from 'node:test'
import { promisify } from 'node:util'
import { LinuxWorkerBackend } from '../src/server/runtime/sandbox/worker-backend.ts'

const execFile = promisify(execFileCb)

const REQUIRE_DOCKER = process.env.KOVO_REQUIRE_DOCKER_TESTS === '1'
const skip = REQUIRE_DOCKER ? false : 'live Docker contract: set KOVO_REQUIRE_DOCKER_TESTS=1 to run'

before(async () => {
  // Rejects with the engine's own words when the daemon or the image is missing.
  if (REQUIRE_DOCKER) await execFile('docker', ['image', 'inspect', new LinuxWorkerBackend().workerImage], { timeout: 5_000 })
})

test('chunked IPC: one-shot output >64 KiB hydrates through a tmpfs pointer', { skip }, async () => {
  const backend = new LinuxWorkerBackend({ runId: 'run-v6-verify-ipc-oneshot' })
  const res = await backend.run({
    assignmentId: randomUUID(),
    files: [{ name: 'big.txt', content: 'b'.repeat(120_000) }],
    command: 'cat /evidence/big.txt',
    outputs: [],
    timeoutMs: 30_000,
  }, AbortSignal.timeout(60_000))
  assert.equal(res.exitCode, 0, res.stderr)
  assert.equal(res.stdout.length, 120_000)
})

import assert from 'node:assert/strict'
import type { ChildProcess } from 'node:child_process'
import { PassThrough } from 'node:stream'
import { mock, test } from 'node:test'
import { REPO_STAGE_BYTES_ENV_CEILING_BYTES } from '../src/server/run-safety-budgets.ts'
import {
  DEFAULT_MAX_STAGE_BYTES,
  resolveStageLimits,
} from '../src/server/runtime/sandbox/worker-backend-helpers.ts'
import { requestInBandScratchReset } from '../src/server/runtime/sandbox/worker-backend-session.ts'

type Pending = Map<
  string,
  { resolve: (value: Record<string, unknown>) => void; reject: (err: Error) => void }
>

function fakeCli(): { cli: ChildProcess; written: string[] } {
  const stdin = new PassThrough()
  const written: string[] = []
  stdin.on('data', chunk => written.push(String(chunk)))
  return { cli: { stdin } as unknown as ChildProcess, written }
}

test('warm-container scratch reset fails closed when the bridge never replies', async () => {
  mock.timers.enable({ apis: ['setTimeout'] })
  try {
    const pending: Pending = new Map()
    const { cli } = fakeCli()
    const result = requestInBandScratchReset(cli, pending)
    assert.equal(pending.size, 1)
    mock.timers.tick(60_000)
    assert.equal(await result, false)
    assert.equal(pending.size, 0)
  } finally {
    mock.timers.reset()
  }
})

test('warm-container scratch reset succeeds only on an explicit bridge reply', async () => {
  const pending: Pending = new Map()
  const { cli, written } = fakeCli()
  const result = requestInBandScratchReset(cli, pending)
  await new Promise(resolve => setImmediate(resolve))
  const sent = JSON.parse(written.join('').trim()) as {
    id: string
    op: string
    resetScratch: boolean
  }
  assert.equal(sent.op, 'shutdown')
  assert.equal(sent.resetScratch, true)
  pending.get(sent.id)?.resolve({})
  assert.equal(await result, true)
  assert.equal(pending.size, 0)
})

test('stage byte limit: default stays 1 GiB when the env override is unset', () => {
  assert.equal(DEFAULT_MAX_STAGE_BYTES, 1024 ** 3)
  assert.equal(resolveStageLimits({ env: {} }).maxBytes, 1024 ** 3)
})

test('stage byte limit: a 2 GiB env override is honored verbatim', () => {
  const env = { KOVO_MAX_STAGE_REPO_BYTES: '2147483648' }
  assert.equal(resolveStageLimits({ env }).maxBytes, 2 * 1024 ** 3)
})

test('stage byte limit: env overrides above 8 GiB clamp to the registered physical ceiling', () => {
  assert.equal(REPO_STAGE_BYTES_ENV_CEILING_BYTES, 8 * 1024 ** 3)
  const env = { KOVO_MAX_STAGE_REPO_BYTES: String(64 * 1024 ** 3) }
  assert.equal(resolveStageLimits({ env }).maxBytes, REPO_STAGE_BYTES_ENV_CEILING_BYTES)
  const atCeiling = { KOVO_MAX_STAGE_REPO_BYTES: String(8 * 1024 ** 3) }
  assert.equal(resolveStageLimits({ env: atCeiling }).maxBytes, REPO_STAGE_BYTES_ENV_CEILING_BYTES)
})

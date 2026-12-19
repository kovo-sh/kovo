/**
 * Merge-train tickets carry their landing options (`landing: { push, remoteGate, syncWarmFarm }`): the consumer
 * lands each ticket as its producer asked, and one cycle never mixes incompatible landings (LANDING_SPLIT).
 * Hermetic: in-process queue and cycle-landing wiring, temp queue files.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import { fileURLToPath, pathToFileURL } from 'node:url'
import {
  DEFAULT_LANDING,
  createCycleLanding,
  ticketLanding,
  withCycleLanding,
} from '../scripts/lib/merge-batch-ticket-landing.mts'

const scripts = fileURLToPath(new URL('../scripts/', import.meta.url))
const { enqueueBranch } = await import(
  pathToFileURL(join(scripts, 'lib', 'merge-train-queue.mjs')).href
)
const NO_PUSH_LOCAL = { push: 'no-push', remoteGate: 'local', syncWarmFarm: false } as const

test('ticketLanding: legacy tickets are defaults, malformed landings throw', () => {
  assert.deepEqual(ticketLanding(undefined), DEFAULT_LANDING)
  assert.deepEqual(ticketLanding(NO_PUSH_LOCAL), NO_PUSH_LOCAL)
  assert.throws(() => ticketLanding({ ...NO_PUSH_LOCAL, push: 'maybe' }), /landing\.push/)
  assert.throws(
    () => ticketLanding({ ...NO_PUSH_LOCAL, remoteGate: 'host1' }),
    /landing\.remoteGate/,
  )
  assert.throws(() => ticketLanding({ push: 'push', remoteGate: 'auto' }), /syncWarmFarm/)
})

test('cycle landing: first claim fixes it, incompatible claims are released, passes get resolved options', async () => {
  const lines: string[] = []
  const consumer = { push: true, remoteGate: 'auto', syncWarmFarm: false }
  const claims = [
    { branch: 'a', sha: 'a'.repeat(40), landing: NO_PUSH_LOCAL },
    { branch: 'b', sha: 'b'.repeat(40), landing: undefined },
    { branch: 'c', sha: 'c'.repeat(40), landing: { ...NO_PUSH_LOCAL } },
  ]
  const released: string[] = []
  const passes: Record<string, unknown>[] = []
  const landing = createCycleLanding(consumer, l => lines.push(l), { localCeiling: 8 })
  assert.throws(() => landing.resolved(), /before any ticket was claimed/)
  const io = withCycleLanding(
    {
      runMergeBatch: async (po: Record<string, unknown>, _pd: Record<string, unknown>) => (
        passes.push(po),
        {}
      ),
      queue: {
        dequeueReadyBatch: (_qo: Record<string, unknown>) => claims,
        releaseClaims: (c: readonly { branch: string }[], _qo: Record<string, unknown>) =>
          released.push(...c.map(x => x.branch)),
      },
    },
    landing,
  )
  assert.deepEqual(
    io.queue.dequeueReadyBatch({}).map(c => c.branch),
    ['a', 'c'],
  )
  assert.deepEqual(released, ['b'])
  io.queue.dequeueReadyBatch({}) // a speculative re-claim of the same deferred ticket logs once per cycle
  assert.equal(lines.filter(l => l.startsWith('LANDING_SPLIT')).length, 1)
  assert.match(
    lines[0],
    /cycle=push=no-push,remote-gate=local.* deferred=b\(push=default,remote-gate=auto/,
  )
  await io.runMergeBatch({ branches: ['a', 'c'] }, {})
  assert.deepEqual(passes[0], {
    branches: ['a', 'c'],
    push: false,
    remoteGate: 'off',
    syncWarmFarm: false,
  })
  // Defaults defer to the consumer; a consumer-wide `off` placement stays off for an `auto` ticket.
  const dflt = createCycleLanding({ push: true, remoteGate: 'off', syncWarmFarm: true }, () => {}, {
    localCeiling: 8,
  })
  dflt.claim([claims[1]], () => {})
  assert.deepEqual(dflt.resolved(), { push: true, remoteGate: 'off', syncWarmFarm: true })
  assert.throws(
    () =>
      createCycleLanding(consumer, () => {}, { localCeiling: 8 }).claim(
        [{ ...claims[0], landing: 7 }],
        c => released.push(...c.map(x => x.branch)),
      ),
    /landing must be an object/,
  )
  assert.equal(released.at(-1), 'a', 'a malformed batch is released before the throw')
})

test('enqueueBranch records landing; a landing-less re-enqueue keeps it', t => {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-mt-landing-q-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const file = join(dir, 'q.json')
  const sha = 'd'.repeat(40)
  assert.deepEqual(enqueueBranch({ branch: 'x', sha }, { file }).landing, DEFAULT_LANDING)
  enqueueBranch({ branch: 'x', sha, landing: NO_PUSH_LOCAL }, { file })
  assert.deepEqual(enqueueBranch({ branch: 'x', sha }, { file }).landing, NO_PUSH_LOCAL)
  assert.deepEqual(
    enqueueBranch({ branch: 'x', sha: 'e'.repeat(40) }, { file }).landing,
    NO_PUSH_LOCAL,
  )
  assert.throws(
    () => enqueueBranch({ branch: 'y', sha, landing: { push: 'x' } }, { file }),
    /landing\.push/,
  )
})

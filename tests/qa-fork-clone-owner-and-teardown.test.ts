/**
 * Fork clone teardown (hermetic, < 5s, scripted engine edge, real attach router + supervisor):
 *   - a clone volume the engine made although its `volume create` rejected (abort or lost CLI) is still removed, for an
 *     app mount, a cloned server and a frozen `S_0`;
 *   - a clone helper whose CLI was cut off, by its own timeout or the caller's abort, is force-removed by name before
 *     its volume; the timeout is the typed `fork_volume_clone_failed`, the abort stays the caller's;
 *   - a caller's abort ends its wait at once; the boot nobody wants any more is torn down behind it, before the run ends;
 *   - a cold fork whose live stack changed while it booted is re-admitted once healthy, and refused.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import {
  ATTACH_RUN,
  attachedStack,
  DATA_MOUNT,
  isForkRun,
  isOwnCopy,
  isStateCopy,
  isVolumeCreate,
  nameOfRun,
} from './helpers/attach-fork-primary-engine.ts'
import type { PgForkEngineHost } from './helpers/pg-fork-server-engine.ts'
import { bareRefusal } from './helpers/bare-refusal.ts'
import { FRESH_STATE } from './helpers/fork-db-ports.ts'
import { readLabRunRecord } from './helpers/lab-run-record.ts'

type Stack = Awaited<ReturnType<typeof attachedStack>>

const signal = (): AbortSignal => AbortSignal.timeout(4_000)
/** A cancelled boot's teardown outlives the caller's rejection, never the run's own disposal. */
const REAPED = { interval: 5, timeout: 4_000 }
const isContainerRm = (argv: readonly string[], name: string): boolean =>
  argv[0] === 'container' && argv[1] === 'rm' && argv.includes('--force') && argv.includes(name)

async function assertNothingLeaks(h: Stack): Promise<void> {
  await h.router.disposeRun(ATTACH_RUN)
  assert.ok(h.pg.volumes.length > 0)
  assert.deepEqual([...h.pg.removedVolumes].sort(), [...h.pg.volumes].sort(), '0 leaked volumes')
  assert.equal(readLabRunRecord(h.stateDir, ATTACH_RUN), null, 'the run record is settled')
}

for (const [label, prefix] of [
  ['app mount clone', 'kovo-lab-vol-'],
  ['cloned server volume', 'kovo-lab-forkpgvol-'],
] as const)
  test(`an abort after the engine created the ${label} still removes it`, async t => {
    const caller = new AbortController()
    let aborted = ''
    const h = await attachedStack(t, {
      user: '0:0',
      around: async (argv, answer) => {
        const out = answer()
        if (!isVolumeCreate(argv, prefix)) return out
        aborted = argv.at(-1) ?? ''
        caller.abort(new Error('caller gone'))
        throw caller.signal.reason
      },
    })
    await assert.rejects(h.port.fork(caller.signal, FRESH_STATE), /caller gone/)
    assert.ok(aborted !== '' && h.pg.volumes.includes(aborted), 'the engine did create it')
    await t.waitFor(() => assert.ok(h.pg.removedVolumes.includes(aborted)), REAPED)
    await assertNothingLeaks(h)
  })

test('an S_0 volume the engine created before its CLI failed is removed with the failed freeze', async t => {
  let made = ''
  const h = await attachedStack(t, {
    user: '0:0',
    around: async (argv, answer) => {
      const out = answer()
      if (!isVolumeCreate(argv, 'kovo-lab-pgs0-')) return out
      made = argv.at(-1) ?? ''
      throw new Error('engine: connection lost')
    },
  })
  assert.deepEqual(await h.port.fork(signal(), FRESH_STATE), {
    ...{ kind: 'unavailable', reason: 'fork_volume_clone_failed' },
    detail: `lab volume clone create ${made} failed: engine: connection lost`,
  })
  assert.ok(made !== '' && h.pg.removedVolumes.includes(made))
  await assertNothingLeaks(h)
})

// The run's `S_0` copy belongs to every fork, so only its own bound ends it; a caller ends the copy of its own fork.
for (const [cutBy, isCut] of [
  ['timeout', isStateCopy],
  ['caller', isOwnCopy],
] as const)
  test(`a clone helper cut off by its ${cutBy} is force-removed by name before its volume`, async t => {
    t.mock.method(console, 'warn', () => undefined)
    // Only the helper's own two-minute bound is shortened; every other timeout keeps its real length.
    const realTimeout = AbortSignal.timeout.bind(AbortSignal)
    t.mock.method(AbortSignal, 'timeout', (ms: number) =>
      realTimeout(cutBy === 'timeout' && ms === 120_000 ? 20 : ms),
    )
    const caller = new AbortController()
    const gone = Promise.withResolvers<void>()
    const h = await attachedStack(t, {
      user: '0:0',
      around: async (argv, answer, bound) => {
        if (argv[0] === 'container' && argv[1] === 'rm') gone.resolve()
        if (!isCut(argv)) return answer()
        assert.ok(bound, 'the copy is bounded')
        if (cutBy === 'caller') setImmediate(() => caller.abort(new Error('caller gone')))
        // As the real CLI: it ends once its container is gone, or when it is cut off itself.
        return new Promise((_, reject) => {
          bound.addEventListener('abort', () => reject(bound.reason), { once: true })
          void gone.promise.then(() => reject(new Error('the helper was removed')))
        })
      },
    })
    const forked = h.port.fork(caller.signal, FRESH_STATE)
    if (cutBy === 'timeout')
      assert.deepEqual(bareRefusal(await forked), {
        kind: 'unavailable',
        reason: 'fork_volume_clone_failed',
      })
    else await assert.rejects(forked, /caller gone/)
    const helper = nameOfRun(h.calls.find(isCut) ?? [])
    const volume = helper.slice('kovo-lab-volclone-'.length)
    assert.ok(h.pg.volumes.includes(volume), `${helper} is named after its volume`)
    await t.waitFor(() => assert.ok(h.pg.removedVolumes.includes(volume)), REAPED)
    const removed = h.calls.findIndex(a => isContainerRm(a, helper))
    const dropped = h.calls.findIndex(
      a => a[0] === 'volume' && a[1] === 'rm' && a.at(-1) === volume,
    )
    assert.ok(removed >= 0 && removed < dropped, 'the helper releases the volume first')
    assert.ok(!h.calls.some(isForkRun))
    await assertNothingLeaks(h)
  })

test('a cold attach fork whose stack changed while it booted is refused once healthy and reaped', async t => {
  t.mock.method(console, 'warn', () => undefined)
  const others: PgForkEngineHost[] = []
  const h = await attachedStack(t, {
    user: '0:0',
    others,
    onHealth: () => {
      // A running service that shares the app's volume, and that `S_0` was frozen without.
      if (others.length === 0)
        others.push({ container: 'app-a-sidecar-1', aliases: [], mounts: [DATA_MOUNT] })
    },
  })
  assert.deepEqual(bareRefusal(await h.port.fork(signal(), FRESH_STATE)), {
    kind: 'unavailable',
    reason: 'fork_peers_unattested',
  })
  const launched = nameOfRun(h.calls.find(isForkRun) ?? [])
  assert.ok(
    h.calls.some(a => isContainerRm(a, launched)),
    'the healthy fork is reaped',
  )
  assert.deepEqual(h.pg.removedNetworks, h.pg.networks)
  await assertNothingLeaks(h)
})

/**
 * Attach fork (hermetic, < 5s, scripted engine edge) of a primary whose writable volume its own image cannot clone: a
 * root primary (its volume is root-owned, the fork runs as `65532:65532`) and a distroless one (no `cp`). Both fork on
 * a clone the fork user owns, copied by the relay image under a volume subpath. A copy the engine refuses (content the
 * fork user may not read) is the typed `fork_volume_clone_failed`, from `fork` and `prewarm`, and leaks nothing; once a
 * cold fork clones again, the standby refills.
 */
import assert from 'node:assert/strict'
import { setTimeout as delay } from 'node:timers/promises'
import { test } from 'node:test'
import { LAB_PROXY_IMAGE_DEFAULT } from '../src/server/lab-proxy.ts'
import { readLabRunRecord } from '../src/server/lab-runner.ts'
import { assertSandboxRuleArgv } from '../src/server/runtime/lab/sandbox-rule.ts'
import {
  ATTACH_RUN,
  attachedStack,
  isForkRun,
  isOwnCopy,
  isStateCopy,
} from './helpers/attach-fork-primary-engine.ts'
import { flagValues } from './helpers/pg-fork-server-engine.ts'
import { FRESH_STATE } from './helpers/fork-db-ports.ts'

const signal = (): AbortSignal => AbortSignal.timeout(4_000)
const CLONE_FAILED = { kind: 'unavailable', reason: 'fork_volume_clone_failed' } as const

for (const { label, user, forkUser } of [
  { label: 'root', user: '0:0', forkUser: '65532:65532' },
  { label: 'distroless non-root', user: '1000:1000', forkUser: '1000:1000' },
])
  test(`a ${label} primary's writable volume clones on the relay image, owned by the fork user`, async t => {
    const h = await attachedStack(t, { user })
    const outcome = await h.port.fork(signal(), FRESH_STATE)
    assert.equal(outcome.kind, 'forked', JSON.stringify(outcome))
    if (outcome.kind !== 'forked') return
    const copies = h.calls.filter(isStateCopy)
    assert.equal(copies.length, 1)
    const [copy = []] = copies
    assertSandboxRuleArgv(copy, 'lab')
    assert.ok(copy.includes(LAB_PROXY_IMAGE_DEFAULT))
    assert.deepEqual(flagValues(copy, '--user'), [forkUser])
    const [source, into = ''] = flagValues(copy, '--mount')
    assert.equal(source, 'type=volume,source=app-a_state,target=/kovo-baseline,readonly')
    const s0Copy = into.split(',')[1]?.slice('source='.length) ?? ''
    // The fork's own volume is filled the same way, from the run's one `S_0` copy and never from the live volume.
    const ownCopy = h.calls.find(argv =>
      flagValues(argv, '--mount').includes(
        `type=volume,source=${s0Copy},volume-subpath=kovo-clone,target=/kovo-baseline,readonly`,
      ),
    )
    assert.ok(ownCopy)
    assertSandboxRuleArgv(ownCopy, 'lab')
    assert.ok(ownCopy.includes(LAB_PROXY_IMAGE_DEFAULT))
    assert.deepEqual(flagValues(ownCopy, '--user'), [forkUser])
    const clone = flagValues(ownCopy, '--mount')[1]?.split(',')[1]?.slice('source='.length) ?? ''
    const run = h.calls.find(isForkRun) ?? []
    assertSandboxRuleArgv(run, 'lab')
    assert.deepEqual(flagValues(run, '--user'), [forkUser])
    assert.deepEqual(flagValues(run, '--mount'), [
      `type=volume,source=${clone},target=/data,volume-subpath=kovo-clone`,
    ])
    await outcome.fork.dispose()
    assert.ok(h.pg.removedVolumes.includes(clone))
    assert.ok(!h.pg.removedVolumes.includes(s0Copy), 'S_0 stays for the next fork')
  })

test('a refused volume clone is a typed unavailable on fork and prewarm, leaks nothing, and refill recovers', async t => {
  const warnings = t.mock.method(console, 'warn', () => undefined)
  let denied = true
  const h = await attachedStack(t, {
    user: '0:0',
    around: async (argv, answer) => {
      if (denied && isOwnCopy(argv))
        throw new Error("cp: cannot open '/kovo-baseline/key.pem' for reading: Permission denied")
      return answer()
    },
  })
  const standby = new AbortController()
  t.after(() => standby.abort())
  assert.deepEqual(await h.port.prewarm(standby.signal), CLONE_FAILED)
  assert.deepEqual(await h.port.fork(signal(), FRESH_STATE), CLONE_FAILED)
  assert.ok(!h.calls.some(isForkRun), 'no fork launched without its own volume')
  const kept = h.pg.volumes.filter(v => !h.pg.removedVolumes.includes(v))
  assert.ok(
    kept.every(v => /^kovo-lab-(?:pgs0-|vol-.*-opaques0-)/.test(v)),
    `only the run's S_0 is left: ${kept.join(' ')}`,
  )
  assert.deepEqual(h.pg.removedNetworks, h.pg.networks)
  assert.ok(
    warnings.mock.calls.some(c => String(c.arguments[0]).includes('key.pem')),
    'the engine error is surfaced',
  )

  denied = false
  assert.equal((await h.port.fork(signal(), FRESH_STATE)).kind, 'forked')
  while (h.calls.filter(isForkRun).length < 2) await delay(5, undefined, { signal: t.signal })
  assert.deepEqual(await h.port.prewarm(standby.signal), { kind: 'ready' }, 'the standby refilled')
  await h.router.disposeRun(ATTACH_RUN)
  assert.deepEqual([...h.pg.removedVolumes].sort(), [...h.pg.volumes].sort())
  assert.equal(readLabRunRecord(h.stateDir, ATTACH_RUN), null)
})

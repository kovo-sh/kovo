/**
 * What `LabForkCoordinator` still owes after an engine step failed (`<5s`, no Docker): the real attach forks and
 * `ContainerSupervisor` over a scripted engine whose fork proxy serves a real `fork.sock`.
 *
 *   1. One proxy serves every fork of an attach run; one that died is replaced by the next launch.
 *   2. Whatever a teardown could not remove (a frozen server's `S_0` volume, the proxy, a failed launch's clone) is
 *      reported by that `disposeRun` and removed by the next, after which the run holds nothing.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import type { TestContext } from 'node:test'
import { readLabRunRecord } from '../src/server/lab-runner.ts'
import type { LabForkOutcome } from '../src/server/runtime/lab/lab-fork-coordinator.ts'
import {
  ATTACH_RUN,
  attachedStack,
  isForkRun,
  nameOfRun,
} from './helpers/attach-fork-primary-engine.ts'
import { FRESH_STATE } from './helpers/fork-db-ports.ts'

const SIGNAL = (): AbortSignal => AbortSignal.timeout(4_000)
const forkOf = (outcome: LabForkOutcome) =>
  outcome.kind === 'forked' ? outcome.fork : assert.fail(JSON.stringify(outcome))

type Step = (argv: readonly string[]) => boolean
const removes =
  (noun: 'volume' | 'container', prefix: string): Step =>
  argv =>
    argv[0] === noun && argv[1] === 'rm' && (argv.at(-1) ?? '').startsWith(prefix)

/** An attached stack whose engine refuses each step in `refused` until it is taken off the list. */
async function refusingStack(t: TestContext, ...refused: Step[]) {
  const stack = await attachedStack(t, {
    user: '1000:1000',
    around: async (argv, answer) => {
      if (refused.some(step => step(argv))) throw new Error(`engine refused: ${argv.join(' ')}`)
      return answer()
    },
  })
  const settled = (): void => {
    assert.equal(readLabRunRecord(stack.stateDir, ATTACH_RUN), null, 'the run record is cleared')
    assert.equal(stack.ingress.holders.size, 0, 'no proxy bridge is left')
    assert.deepEqual([...stack.pg.removedVolumes].sort(), [...stack.pg.volumes].sort())
  }
  return { ...stack, refused, settled }
}

test('one proxy serves every fork of the run, and a dead one is replaced by the next launch', async t => {
  const h = await refusingStack(t)
  const first = forkOf(await h.port.fork(SIGNAL(), FRESH_STATE))
  forkOf(await h.port.fork(SIGNAL(), FRESH_STATE))
  assert.equal(h.ingress.proxies.length, 1)
  await h.ingress.kill(nameOfRun(h.ingress.proxies[0] ?? []))
  await assert.rejects(fetch(first.origin), 'nothing is behind the dead proxy')
  const third = forkOf(await h.port.fork(SIGNAL(), FRESH_STATE))
  assert.equal(h.ingress.proxies.length, 2)
  assert.equal(h.ingress.holders.size, 1, 'the dead proxy went with its bridge')
  assert.equal((await fetch(third.origin)).status, 200)
  await h.router.disposeRun(ATTACH_RUN)
  h.settled()
})

for (const [what, step] of [
  ["a frozen server's S_0 volume", removes('volume', 'kovo-lab-pgs0-')],
  ['the run proxy', removes('container', 'kovo-lab-attachproxy-')],
] as const)
  test(`disposeRun reports a refused removal of ${what}, and the next one finishes it`, async t => {
    const h = await refusingStack(t)
    await forkOf(await h.port.fork(SIGNAL(), FRESH_STATE)).dispose()
    h.refused.push(step)
    await assert.rejects(h.router.disposeRun(ATTACH_RUN), /engine refused|was not removed/)
    assert.notEqual(readLabRunRecord(h.stateDir, ATTACH_RUN), null, 'what is left stays claimed')
    h.refused.length = 0
    await h.router.disposeRun(ATTACH_RUN)
    h.settled()
    const before = h.calls.length
    await h.router.disposeRun(ATTACH_RUN)
    assert.equal(h.calls.length, before, 'nothing is left to ask the engine for')
  })

test('a failed launch whose clone cannot be removed is finished by disposeRun', async t => {
  const h = await refusingStack(t, isForkRun, removes('volume', 'kovo-lab-'))
  await assert.rejects(h.port.fork(SIGNAL(), FRESH_STATE), /launch and teardown both failed/)
  assert.ok(h.pg.volumes.length > h.pg.removedVolumes.length, 'the launch left a clone')
  h.refused.length = 0
  await h.router.disposeRun(ATTACH_RUN)
  h.settled()
})

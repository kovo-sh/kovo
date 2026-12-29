/**
 * An attached stack no database was found in may hold one that was missed, so nothing beside it refuses its forks for
 * good: neither the plan of its `S_0` nor the survey of a started universe (`<5s`, no Docker; the real attach router over
 * `helpers/attached-stack.ts`). A `permanently_unforkable` reading would run the proof twins on the live target.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import type { TestContext } from 'node:test'
import { boundForkUniverse, COLD_DOCKER_ONLY, FRESH_STATE } from './helpers/fork-db-ports.ts'
import { attached, RUN, stackOf, WEB, WORKER } from './helpers/attached-stack.ts'
import type { ShimContainer, ShimTopology } from './helpers/sealed-egress-docker-shim.ts'
import { unforkableWitnessOf } from '../src/server/verify/coding-prove/prove-fork-checkout.ts'

const shareState = (c: ShimContainer): ShimContainer => ({
  ...c,
  mounts: [...c.mounts, { kind: 'volume', name: 'app-a_state', target: '/state' }],
})

/** Both answers of the port are `fault`, naming the standing `reason` it did not freeze: the live target stays closed. */
async function assertUnsettled(
  t: TestContext,
  { port }: ReturnType<typeof attached>,
  fault: string,
  reason: RegExp,
): Promise<void> {
  const reading = await port.forkability(t.signal)
  assert.ok(reading.kind === 'unsettled', JSON.stringify(reading))
  assert.equal(reading.fault, fault)
  assert.match(reading.detail, reason)
  const refused = await port.fork(t.signal, FRESH_STATE)
  assert.equal(refused.kind === 'unavailable' && refused.reason, fault)
  assert.equal(await unforkableWitnessOf(boundForkUniverse(port), t.signal), null)
}

test('a writable mount shared with a running service settles nothing', async t => {
  const stack = attached(t, stackOf(shareState(WEB), shareState(WORKER)))
  await assertUnsettled(t, stack, 'fork_mounts_unattested', /^live_mount_shared, /)
})

test('nor does a service no fork bridge can carry, once the universe started', async t => {
  const EDGE = 'app-a_edge'
  const sidecar: ShimContainer = {
    ...{ ...WORKER, id: 'e'.repeat(64), name: 'sidecar', ownNetwork: EDGE },
    lifecycle: { kind: 'plain', labels: {} },
  }
  const worker: ShimContainer = { ...WORKER, ownNetwork: EDGE }
  /** The app also joins the sidecar's network, which no fork bridge mirrors. */
  const topology = (...onEdge: readonly ShimContainer[]): ShimTopology => ({
    ...stackOf(WEB, ...onEdge),
    moreNetworks: [{ name: EDGE, members: [WEB, ...onEdge].map(({ id }) => id) }],
  })
  let started = 0
  const stack = attached(t, topology(sidecar), 'empty', {
    ...COLD_DOCKER_ONLY,
    // The last step of a start: the survey reads the engine after it.
    eligibilityOf: async run => {
      started += 1
      stack.shim.setTopology(topology(sidecar, worker))
      return COLD_DOCKER_ONLY.eligibilityOf(run)
    },
  })
  stack.router.attestBridgePeers(RUN, new Set([sidecar.id]))
  const reading = await stack.port.forkability(t.signal)
  assert.equal(started, 1, 'the universe started')
  assert.ok(reading.kind === 'unsettled', JSON.stringify(reading))
  assert.equal(reading.fault, 'fork_peers_unattested')
  assert.match(reading.detail, /^fork_peers_unreachable, /)
})

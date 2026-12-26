/**
 * A container that vanishes between the host-wide `ps` and the batched `inspect` of an attached stack's topology reading
 * leaves that reading `unattested`: the attach attestation goes on without a settled answer, and never fails for it. The
 * engine is a real `docker` child process (`helpers/sealed-egress-docker-shim.ts`) whose topology changes after a `ps`.
 */
import assert from 'node:assert/strict'
import test, { describe } from 'node:test'
import type { TestContext } from 'node:test'
import type { DbPlantExecutor } from '../src/server/runtime/lab/db-plant.ts'
import { readAttachTopology } from '../src/server/runtime/lab/lab-attach-topology.ts'
import { attached, DB, STATELESS, stackOf, WEB, WORKER } from './helpers/attached-stack.ts'
import type { ShimContainer, ShimTopology } from './helpers/sealed-egress-docker-shim.ts'
import { dockerShim } from './helpers/sealed-egress-lab.ts'

/** A short-lived helper container of another run, on a network of its own. */
const UNRELATED: ShimContainer = {
  ...DB,
  ...{ id: 'e'.repeat(64), name: 'helper', project: 'app-b', ownNetwork: 'app-b_default' },
}
const BUSY = stackOf(WEB, WORKER, UNRELATED)

/** `run`, with `change` applied once the `nth` `ps` has answered. */
function afterPs(run: DbPlantExecutor['run'], nth: number, change: () => void) {
  let listings = 0
  return async (argv: string[], signal: AbortSignal): Promise<string> => {
    const out = await run(argv, signal)
    if (argv[0] === 'ps' && (listings += 1) === nth) change()
    return out
  }
}

const read = (run: DbPlantExecutor['run'], signal: AbortSignal) =>
  readAttachTopology({ run }, { primaryId: WEB.id, project: 'app-a', signal })

/** The reading during which the engine goes from `before` to `after`, and the next one. */
async function readAcross(t: TestContext, before: ShimTopology, after: ShimTopology) {
  const shim = dockerShim(t, before)
  const run = afterPs(shim.run, 1, () => shim.setTopology(after))
  return [await read(run, t.signal), await read(run, t.signal)] as const
}

describe('a container vanishing while the attached topology is read', { concurrency: true }, () => {
  test('an unrelated one leaves the reading unattested; the next reading is the unchanged stack', async t => {
    const undisturbed = await read(dockerShim(t, BUSY).run, t.signal)
    assert.equal(undisturbed.kind, 'observed')
    const [during, next] = await readAcross(t, BUSY, STATELESS)
    assert.deepEqual(during, { kind: 'unattested' })
    assert.deepEqual(next, undisturbed)
  })

  test('one of the stack itself is never read as the unchanged stack', async t => {
    const whole = await read(dockerShim(t, STATELESS).run, t.signal)
    const [during, next] = await readAcross(t, STATELESS, stackOf(WEB))
    assert.deepEqual(during, { kind: 'unattested' })
    assert.equal(next.kind, 'observed')
    assert.notDeepEqual(next, whole)
    const [primaryGone, without] = await readAcross(t, STATELESS, stackOf(WORKER))
    assert.deepEqual([primaryGone, without], [{ kind: 'unattested' }, { kind: 'unattested' }])
  })

  test('any other engine fault, or an abort, still rejects', async t => {
    const shim = dockerShim(t, STATELESS)
    const failing =
      (fail: () => never): DbPlantExecutor['run'] =>
      async (argv, signal) =>
        argv[0] === 'inspect' ? fail() : shim.run(argv, signal)
    const daemon = failing(() => {
      throw new Error('Cannot connect to the Docker daemon')
    })
    await assert.rejects(read(daemon, t.signal), /Cannot connect to the Docker daemon/)
    const caller = new AbortController()
    const aborted = failing(() => {
      caller.abort(new Error('run stopped'))
      throw new Error(`No such container: ${UNRELATED.id}`)
    })
    await assert.rejects(read(aborted, caller.signal), /run stopped/)
  })

  // The attestation lists the origin's publishers first, then the topology: the second `ps` is the topology's.
  const TOPOLOGY_PS = 2

  test('the attach attestation survives an unrelated one, and settles once the reading is whole', async t => {
    const h = attached(t, BUSY)
    h.shim.run = afterPs(h.shim.run, TOPOLOGY_PS, () => h.shim.setTopology(STATELESS))
    const faults: string[] = []
    for (let i = 0; i < 3; i += 1) {
      const reading = await h.port.forkability(t.signal)
      faults.push(reading.kind === 'unsettled' ? reading.fault : reading.kind)
    }
    const settled = 'attach_databaseless_settled'
    assert.deepEqual(faults, ['db_discovery_incomplete', settled, settled])
    assert.equal(h.state.discoveries, 2, 'only a whole reading is kept')
  })

  test('the attach attestation still reports a vanished primary', async t => {
    const h = attached(t, STATELESS)
    h.shim.run = afterPs(h.shim.run, TOPOLOGY_PS, () => h.shim.setTopology(stackOf(WORKER)))
    const reading = await h.port.forkability(t.signal)
    assert.ok(reading.kind === 'unsettled')
    assert.equal(reading.fault, 'not_started')
    assert.match(reading.detail, new RegExp(`No such container: ${WEB.id}`))
    assert.equal(h.state.discoveries, 0)
  })
})

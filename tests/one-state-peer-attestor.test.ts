/**
 * The peer attestor holds a finished peer map and a running read independently. Each case fixes the order of two events
 * (a read landing or failing, a peer arriving, a `clear`) by holding every `docker network inspect` until it is released.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { setImmediate as macrotask } from 'node:timers/promises'
import { createLabNetworkPeerAttestor } from '../src/server/runtime/lab/lab-proxy-egress-sink.ts'

const RUN_ID = 'run-attestor-a'
const NETWORK = 'kovo-lab-attestor-0011aabb'
const OWN = '10.220.4.2'
const LATE = '10.220.4.3'
const LATER = '10.220.4.4'

/** An attestor whose peer-map reads wait for the test; a read answers with the members given when it is released. */
function gatedAttestor() {
  const reads: PromiseWithResolvers<string>[] = []
  const docker = (args: string[]): Promise<string> => {
    if (args[0] === 'inspect')
      return Promise.resolve(JSON.stringify({ 'dev.kovo.lab': '1', 'dev.kovo.run': RUN_ID }))
    const gate = Promise.withResolvers<string>()
    reads.push(gate)
    return gate.promise
  }
  const attestor = createLabNetworkPeerAttestor(docker, {
    runId: RUN_ID,
    networks: { kind: 'fixed', networks: [NETWORK] },
  })
  const gate = (n: number): PromiseWithResolvers<string> => {
    const read = reads[n - 1]
    assert.ok(read, `peer-map read ${n} has not begun`)
    return read
  }
  /** `attested`, or why the peer was refused. */
  const attest = async (ip: string): Promise<string> => {
    const outcome = await attestor.attest(ip)
    if (outcome.kind === 'rejected') return outcome.reason
    assert.equal(outcome.containerId, `cid-${ip}`)
    return outcome.kind
  }
  return {
    clear: () => attestor.clear(),
    readsBegun: () => reads.length,
    land: (n: number, ips: readonly string[]) =>
      gate(n).resolve(
        JSON.stringify(
          Object.fromEntries(ips.map(ip => [`cid-${ip}`, { Name: ip, IPv4Address: `${ip}/28` }])),
        ),
      ),
    fail: (n: number) => gate(n).reject(new Error('docker daemon unavailable')),
    attest,
    /** The answer a peer gets without any read being released. */
    answerNow: (ip: string) => Promise.race([attest(ip), macrotask('still waiting')]),
  }
}

/** An attestor holding a map of `OWN` while the read that `LATE` forced is still running (read 2). */
async function holdingWhileReading() {
  const rig = gatedAttestor()
  const own = rig.attest(OWN)
  rig.land(1, [OWN])
  assert.equal(await own, 'attested')
  const late = rig.attest(LATE)
  await macrotask()
  assert.equal(rig.readsBegun(), 2)
  return { rig, late }
}

describe('peer attestor: a finished map and a running read', () => {
  it('the held map answers a peer it knows while a newer read runs', async () => {
    const { rig, late } = await holdingWhileReading()
    assert.equal(await rig.answerNow(OWN), 'attested')
    assert.equal(rig.readsBegun(), 2)
    rig.land(2, [OWN, LATE])
    assert.equal(await late, 'attested')
  })

  it('a failed read leaves the held map in place', async () => {
    const { rig, late } = await holdingWhileReading()
    rig.fail(2)
    assert.equal(await late, 'attestation_failed')
    assert.equal(await rig.answerNow(OWN), 'attested')
    assert.equal(rig.readsBegun(), 2)
  })

  for (const ending of ['lands', 'fails'] as const)
    it(`a peer seen after the running read began waits, then reads afresh once it ${ending}`, async () => {
      const { rig, late } = await holdingWhileReading()
      const later = rig.attest(LATER)
      await macrotask()
      assert.equal(rig.readsBegun(), 2, 'one read at a time')
      if (ending === 'lands') rig.land(2, [OWN, LATE])
      else rig.fail(2)
      assert.equal(await late, ending === 'lands' ? 'attested' : 'attestation_failed')
      await macrotask()
      assert.equal(rig.readsBegun(), 3)
      rig.land(3, [OWN, LATE, LATER])
      assert.equal(await later, 'attested')
    })

  it('a peer whose held map is cleared under it still refuses the read that began too early', async () => {
    const { rig, late } = await holdingWhileReading()
    // `LATER` has taken the held map; it is dropped before `LATER` finds itself missing from it.
    const later = rig.attest(LATER)
    rig.clear()
    await macrotask()
    assert.equal(rig.readsBegun(), 2)
    rig.land(2, [OWN, LATE])
    assert.equal(await late, 'attested')
    await macrotask()
    assert.equal(rig.readsBegun(), 3)
    rig.land(3, [LATER])
    assert.equal(await later, 'attested')
  })

  it('a clear drops the held map but not the running read, which the next peer joins', async () => {
    const { rig, late } = await holdingWhileReading()
    rig.clear()
    const own = rig.attest(OWN)
    await macrotask()
    assert.equal(rig.readsBegun(), 2)
    rig.land(2, [OWN, LATE])
    assert.deepEqual(await Promise.all([late, own]), ['attested', 'attested'])
    assert.equal(await rig.answerNow(OWN), 'attested')
    assert.equal(rig.readsBegun(), 2, 'the read that outlived the clear is held')
  })

  it('a read that fails after a clear leaves nothing held', async () => {
    const { rig, late } = await holdingWhileReading()
    rig.clear()
    rig.fail(2)
    assert.equal(await late, 'attestation_failed')
    const own = rig.attest(OWN)
    await macrotask()
    assert.equal(rig.readsBegun(), 3)
    rig.land(3, [OWN])
    assert.equal(await own, 'attested')
  })
})

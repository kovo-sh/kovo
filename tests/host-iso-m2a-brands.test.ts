/**
 * Host-isolation M2a: the `StatePlaneId` / `IdentityLaneId` brands are pairwise non-assignable string brands, and
 * every `HostFactLog` (in-process or rebuilt from a transcript) binds the frozen, JSON-stable
 * `unattested_shared_plane` state, the only plane state the host can back today.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import type { ExchangeId, IdentityLaneId, StatePlaneId } from '../src/shared/brands.ts'
import { HostFactLog, type HostStatePlaneBinding } from '../src/server/host-fact-log.ts'
import { assertNever } from '../src/server/engine/coding-swarm/seam-contracts.ts'

const takesPlane = (id: StatePlaneId): string => id
const takesLane = (id: IdentityLaneId): string => id

test('M2a brands: raw strings and sibling brands are compile errors', () => {
  const plane = 'plane-a' as StatePlaneId
  const lane = 'lane-a' as IdentityLaneId
  const exchange = 'ex-1' as ExchangeId
  assert.equal(takesPlane(plane), 'plane-a')
  assert.equal(takesLane(lane), 'lane-a')
  // @ts-expect-error a raw string is never a state plane id
  takesPlane('plane-a')
  // @ts-expect-error an identity lane id is never a state plane id
  takesPlane(lane)
  // @ts-expect-error a state plane id is never an identity lane id
  takesLane(plane)
  // @ts-expect-error an exchange id is never an identity lane id
  takesLane(exchange)
})

/** Exhaustive reader: a new plane variant without a case here is a `tsc` error. */
function planeIsShared(binding: HostStatePlaneBinding): boolean {
  switch (binding.kind) {
    case 'unattested_shared_plane':
      return true
    case 'fork_isolated_plane':
      return false
    default:
      return assertNever(binding, 'HostStatePlaneBinding')
  }
}

const UNATTESTED_SHARED_PLANE = new HostFactLog().statePlane()

test('M2a binding: unattested_shared_plane is frozen and serializes to exactly { kind, reason }', () => {
  assert.ok(Object.isFrozen(UNATTESTED_SHARED_PLANE))
  assert.equal(
    JSON.stringify(UNATTESTED_SHARED_PLANE),
    '{"kind":"unattested_shared_plane","reason":"no_state_plane_attested"}',
  )
  assert.deepEqual(JSON.parse(JSON.stringify(UNATTESTED_SHARED_PLANE)), UNATTESTED_SHARED_PLANE)
  assert.equal(planeIsShared(UNATTESTED_SHARED_PLANE), true)
  assert.throws(() => {
    ;(UNATTESTED_SHARED_PLANE as { kind: string }).kind = 'attested'
  }, TypeError)
})

test('M2a binding: in-process and rebuilt fact logs both bind the unattested shared plane', () => {
  const live = new HostFactLog({ runId: 'run-m2a' })
  live.recordExchange({
    exchangeId: 'ex-1',
    method: 'GET',
    origin: 'http://127.0.0.1:4600',
    pathAndQuery: '/items/1',
    status: 200,
  })
  const rebuilt = HostFactLog.fromTranscript(live.toReceiptTranscript())
  assert.equal(rebuilt.custody().kind, 'rebuilt')
  for (const log of [live, rebuilt]) {
    assert.equal(
      log.statePlane(),
      UNATTESTED_SHARED_PLANE,
      'one shared frozen binding, never re-minted',
    )
    assert.equal(planeIsShared(log.statePlane()), true)
  }
})

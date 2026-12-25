/**
 * CFVC R3: the read-mode seed lane demotes ONLY a baseline-id-eligible (`slug` / `uuid`) probe-addressed seed to the
 * formatted client-ID lane; `email` / `url` / `httpsUrl` stay the victim seed (the kernel's
 * `canary_reflected_from_request`), and a missing bound seed never opens the formatted lane.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import { readSeedLane } from '../src/server/verify/coding-prove/choreography/families/tenancy.choreography.ts'
import type { ProveCanaryMint } from '../src/server/verify/coding-prove/support/prove-exchange-custody-leaves.ts'
import type { ProveCanaryFormat } from '../src/server/verify/coding-prove/prove-mint-formats.ts'

const seed = (format?: ProveCanaryFormat): ProveCanaryMint =>
  ({
    kind: 'victimCanary',
    handle: 'h1',
    plaintext: 'p1',
    ...(format ? { format } : {}),
  }) as ProveCanaryMint
const probe = (handles: string[]) =>
  ({ roleTag: 'probe', usedHandles: handles }) as unknown as RecordedProveExchange
const addressed = [probe(['h1'])]

describe('readSeedLane', () => {
  for (const format of ['slug', 'uuid'] as const)
    it(`${format}: a probe-addressed seed demotes to the formatted client-ID lane`, () => {
      assert.deepEqual(readSeedLane('read', addressed, seed(format)), {
        seedMint: undefined,
        formattedLane: true,
      })
      const s = seed(format)
      assert.deepEqual(readSeedLane('read', [probe(['other'])], s), {
        seedMint: s,
        formattedLane: false,
      })
    })

  for (const format of ['email', 'url', 'httpsUrl'] as const)
    it(`${format}: a probe reflection stays on victim_seed`, () => {
      const s = seed(format)
      assert.deepEqual(readSeedLane('read', addressed, s), { seedMint: s, formattedLane: false })
    })

  it('unanchored / failed setup never falls through to formattedOwnerBinding', () => {
    assert.deepEqual(readSeedLane('read', addressed, undefined), {
      seedMint: undefined,
      formattedLane: false,
    })
  })

  it('non-read modes keep the bound seed', () => {
    const s = seed('slug')
    assert.deepEqual(readSeedLane('write', addressed, s), { seedMint: s, formattedLane: false })
  })
})

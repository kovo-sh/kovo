/**
 * pmr-b8c1f04f9a27: `relayFileBoundary` relays a `chronology_mismatch` reject's frozen `Before` `ObligationUnsat`
 * diff (its cited arms ride `RoundExecutionResult.citations`, the channel `ProveRejectionDiff` resolves); rejects without
 * a diff and confirmations keep their exact previous shape.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { describe, it } from 'node:test'
import { fileURLToPath } from 'node:url'
import {
  attestFileBoundaryDirSnapshot,
  attestFileBoundarySentinel,
  type FileBoundaryInput,
} from '../src/server/kernel/oracles/file-boundary.ts'
import { evaluateFileBoundaryOracle } from '../src/server/kernel/index.ts'
import {
  createHostVerifiedExchangeWitness,
} from '../src/server/kernel/support/host-exchange-witness.ts'
import { sealWitnessedWireExchange } from '../src/server/kernel/wire-leaves.ts'
import { relayFileBoundary } from '../src/server/verify/coding-prove/oracles/file-boundary/relay.obligation.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import { citedIdsOf } from '../src/server/verify/coding-prove/prove-rejection-facts.ts'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
interface Pin {
  readonly id: string
  readonly expected: { readonly obligation: { readonly exchangeIds: readonly string[] } | null }
  readonly input: unknown
}
const PINS = (
  JSON.parse(
    readFileSync(join(ROOT, 'tests/parity/corpus/r305-c85-w1-k3a-unsat-fp.json'), 'utf8'),
  ) as { readonly kernelPins: readonly Pin[] }
).kernelPins

/** JSON `witness` handles -> host-sealed exchanges; `attested` records -> host-attested sentinels / snapshots. */
function hostObjects(v: unknown): unknown {
  if (Array.isArray(v)) return v.map(hostObjects)
  if (!v || typeof v !== 'object') return v
  const { witness, attested, ...rest } = v as Record<string, unknown>
  if (typeof witness === 'string') {
    const hostWitness = createHostVerifiedExchangeWitness(witness)
    return sealWitnessedWireExchange({ ...rest, hostWitness } as never)
  }
  if (attested === true) {
    return 'entries' in rest
      ? attestFileBoundaryDirSnapshot(rest as never)
      : attestFileBoundarySentinel(rest as never)
  }
  return Object.fromEntries(Object.entries(v).map(([k, x]) => [k, hostObjects(x)]))
}

const VARIANT = { path: '/files/download', seq: 3 } as RecordedProveExchange
const relay = (p: Pin) => {
  const v = evaluateFileBoundaryOracle(hostObjects(structuredClone(p.input)) as FileBoundaryInput)
  return { v, r: relayFileBoundary(v, VARIANT, ['x'], null) }
}

describe('relayFileBoundary relays the Before ObligationUnsat diff', () => {
  for (const p of PINS.filter(p => p.expected.obligation !== null)) {
    it(`${p.id}: cited arms ride citations as obligation_arm ids`, () => {
      const { v, r } = relay(p)
      assert.equal(r.confirmed, false)
      assert.ok(v.obligation, 'kernel diff present')
      assert.deepEqual(r.citations, v.obligation.citations)
      assert.deepEqual(r.citations?.exchangeIds, p.expected.obligation!.exchangeIds)
      assert.equal(r.citations?.role, 'obligation_arm')
      assert.match(
        r.hint ?? '',
        /; unmet file_boundary_arm_not_before: not_before -> sequence_arms\)$/,
      )
      assert.deepEqual(
        citedIdsOf(r.citations, 'obligation_arm'),
        p.expected.obligation!.exchangeIds,
      )
    })
  }

  it('rejects without a diff and confirmations carry no citations', () => {
    for (const id of ['k3a-fb-read-mint-after-control-fp', 'k3a-fb-read-stamped-tp']) {
      const { v, r } = relay(PINS.find(p => p.id === id)!)
      assert.equal(Object.hasOwn(v, 'obligation'), false, id)
      assert.equal(Object.hasOwn(r, 'citations'), false, id)
      assert.doesNotMatch(r.hint ?? '', /unmet/, id)
    }
  })
})

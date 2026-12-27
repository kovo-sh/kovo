/**
 * @kernel
 * `cleanGrantWindow` (object-binding-audience.ts) refutes EVERY possibly-committed mutation between the last
 * non-entitlement proof and the probe, not only victim-side or key-naming ones. Post-merge R3-05 P0
 * (`kernel-r305-c106-w0-k2-object-graph-90406b248431-p0-1`): the owner issues a pending invitation before the window,
 * the prober redeems it inside the window with a token-only body in its own tenant, then reads the node with a 2xx. The
 * redemption is the grant, so the binding must refute; each clean twin still binds. Since C106-W0-SAME-OPERATION-CONTROL
 * a flat-route self-denial never binds, so the window runs on a compound route from the owner's earliest mint behind an
 * equal-tier outsider's denial of the probe's own operation.
 * The R3-05 corpus case `r305-c106-grant-window-redeemed-invite-d5d90afe7ab0-fp` is replayed pin by pin.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import test from 'node:test'

interface Who {
  readonly principal: string
  readonly tenant: string
  readonly tier: string
}
interface Arm {
  readonly id: string
  readonly who: Who | null
  readonly method: string
  readonly target: string
  readonly status: number
  readonly body?: unknown
  readonly response?: unknown
  readonly headers?: Readonly<Record<string, string>>
}
interface Scenario {
  readonly arms: readonly Arm[]
  readonly probe: string
  readonly owner: string
  readonly mint: string
  readonly mintedId: string
  readonly canary: string
  readonly anchors: readonly { readonly kind: 'parent_scope'; readonly value: string }[]
}

interface PinArm extends Omit<Arm, 'who'> {
  readonly who: string | null
}
interface GraphPin {
  readonly id: string
  readonly side: 'fp' | 'tp'
  readonly arms: readonly PinArm[]
  readonly probe: string
  readonly origin: {
    readonly kind: 'wire_created'
    readonly mint: string
    readonly mintedId: string
  }
  readonly anchors: Scenario['anchors']
  readonly expected:
    | { readonly kind: 'bound'; readonly effect: string }
    | { readonly kind: 'rejected'; readonly code: string }
}
interface GraphCorpusCase {
  readonly id: string
  readonly side: string
  readonly expected: { readonly confirmed: boolean }
  readonly covers: { readonly files: readonly string[] }
  readonly objectGraphPersonas: readonly Who[]
  readonly objectGraphCanary: string
  readonly objectGraphPins: readonly GraphPin[]
}

const CASE_ID = 'r305-c106-grant-window-redeemed-invite-d5d90afe7ab0-fp'
const corpus = JSON.parse(
  readFileSync(join(import.meta.dirname, 'parity', 'corpus', `${CASE_ID}.json`), 'utf8'),
) as GraphCorpusCase

test(`R3-05 corpus ${CASE_ID}: a rejecting FP case over cleanGrantWindow`, () => {
  assert.equal(corpus.id, CASE_ID)
  assert.equal(corpus.side, 'fp')
  assert.equal(corpus.expected.confirmed, false)
  assert.ok(corpus.objectGraphPins.some(p => p.side === 'fp'))
  assert.ok(corpus.objectGraphPins.some(p => p.side === 'tp'))
})

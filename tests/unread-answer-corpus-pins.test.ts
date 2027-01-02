// @kernel
/**
 * The inline pins of the five `r305-c60-*-group-{fp,tp}` corpus cases: an answer or a request the kernel could not read is
 * never taken as harmless. Each pin runs the whole kernel. The database brackets need the host's custody of the judged
 * row, a live seal no JSON carries, so the replay mints it again; the parity pin suite settles the rest from the FP files.
 * The `r305-unread-answer-review-group-{fp,tp}` cases pin where the same rules must stay silent.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, test } from 'node:test'
import type { CrossTenantDeltaRequest } from '../src/server/kernel/causal/adapters/authz-causal-bridge.ts'
import type { DbRowBracket } from '../src/server/kernel/causal/db-row-diff-types.ts'
import { createKernel } from '../src/server/kernel/index.ts'
import {
  evaluateResourceScopedRbac,
  type ResourceScopedRbacInput,
} from '../src/server/kernel/oracles/resource-scoped-rbac.ts'
import {
  evaluateSameTenantRefusedThenDone,
  type RefusedThenDoneInput,
} from '../src/server/kernel/oracles/same-tenant-refused-then-done.ts'
import {
  hostPlantedRowCustodyOf,
  liveOwnershipProofOf,
} from '../src/server/kernel/support/tenancy-grant-provenance.ts'
import {
  verifyReceipt,
  type ProofReceipt,
  type ReceiptTranscriptEntry,
} from '../src/server/proof-receipt.ts'
import { PK, PROJECT_PK, reasonOf } from './helpers/dj-dbop-bracket.ts'

interface Pin {
  readonly id: string
  readonly side: 'fp' | 'tp'
  readonly expectedRejectedBy?: string
  readonly expected?: { readonly rejectedBy?: string; readonly reason?: string }
}
interface Judged {
  readonly confirmed: boolean
  readonly rejectedBy: string | null
}

const pinsOf = <P extends Pin>(ticket: string, side: Pin['side'], field: string): readonly P[] => {
  const file = new URL(`./parity/corpus/r305-${ticket}-group-${side}.json`, import.meta.url)
  const pins = JSON.parse(readFileSync(file, 'utf8'))[field] as readonly P[]
  assert.ok(
    pins.some(p => p.side === side),
    `${file.pathname}: no ${side} pin under ${field}`,
  )
  return pins
}

function replay<P extends Pin>(pins: readonly P[], judge: (pin: P) => Judged): void {
  for (const pin of pins)
    test(pin.id, () => {
      const got = judge(pin)
      assert.equal(got.confirmed, pin.side === 'tp', `${pin.id}: ${got.rejectedBy}`)
      const code = pin.expectedRejectedBy ?? pin.expected?.rejectedBy ?? pin.expected?.reason
      if (pin.side === 'fp') assert.equal(got.rejectedBy, code)
    })
}

interface BracketPin extends Pin {
  readonly request: CrossTenantDeltaRequest & { readonly dbRowDiff: DbRowBracket }
}
describe('an anonymous redirect to sign-in before a database bracket (c60-604ef9556c)', () => {
  const judge = ({ request }: BracketPin): Judged => {
    const grantPremise = hostPlantedRowCustodyOf({
      ...{ table: 'records', pk: PK, epochId: 'epoch-1', ownerFkWalk: 'owned' },
      proof: liveOwnershipProofOf([[{ table: 'projects', pk: PROJECT_PK }]]),
      foreignParent: false,
    })
    const dbRowDiff = { ...request.dbRowDiff, grantPremise }
    const r = createKernel().evaluateCausalProof({ ...request, dbRowDiff })
    return { confirmed: r.confirmed, rejectedBy: r.confirmed ? null : reasonOf(r) }
  }
  replay(pinsOf<BracketPin>('c60-604ef9556c', 'fp', 'causalSealerPins'), judge)
  // A confirming pin needs that seal, so it sits under a key no raw-JSON replay reads.
  replay(pinsOf<BracketPin>('c60-604ef9556c', 'tp', 'dbRowActorLinkPins'), judge)
  // A walled page read changed nothing, whatever it names.
  replay(pinsOf<BracketPin>('unread-answer-review', 'tp', 'dbRowActorLinkPins'), judge)
})

describe('an identical re-read whose query has no single reading (c60-32927a8497)', () => {
  type RemovalPin = Pin & { readonly input: RefusedThenDoneInput }
  const judge = (pin: RemovalPin): Judged => evaluateSameTenantRefusedThenDone(pin.input)
  for (const side of ['fp', 'tp'] as const)
    describe(side, () =>
      replay(pinsOf<RemovalPin>('c60-32927a8497', side, 'refusedThenDonePins'), judge),
    )
})

describe('an answer that states an id as a rounded number (c60-6253e56a97)', () => {
  type RbacPin = Pin & { readonly input: ResourceScopedRbacInput }
  const judge = (pin: RbacPin): Judged => evaluateResourceScopedRbac(pin.input)
  for (const ticket of ['c60-6253e56a97', 'unread-answer-review'])
    for (const side of ['fp', 'tp'] as const)
      describe(`${ticket} ${side}`, () => replay(pinsOf<RbacPin>(ticket, side, 'c59Pins'), judge))
})

describe('a control body kept only in the carrier text (c60-be741e8a90)', () => {
  interface ReceiptPin extends Pin {
    readonly receipt: ProofReceipt
    readonly entries: ReceiptTranscriptEntry[]
  }
  const judge = ({ receipt, entries }: ReceiptPin): Judged => {
    const v = verifyReceipt(receipt, { entries })
    const code = /rejected \(([a-z_]+)\)/.exec(v.reason)?.[1]
    return { confirmed: v.confirmed, rejectedBy: v.confirmed ? null : (code ?? v.reason) }
  }
  for (const side of ['fp', 'tp'] as const)
    describe(side, () =>
      replay(pinsOf<ReceiptPin>('c60-be741e8a90', side, 'missingAuthReceiptPins'), judge),
    )
})

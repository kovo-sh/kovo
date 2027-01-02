// @kernel @fixes c60-63b26b0a8b
/**
 * c60-63b26b0a8b: the business-logic cross-tenant control read took "another tenant could read the record before and
 * after" as proof that the record was that tenant's. A shared / public record is readable by every tenant, so its owner's
 * own delete or edit confirmed. The boundary now needs the resource tenant's host-recorded mint of the probe object,
 * strictly cross-tenant known principals, and an entitled read before the probe in host order.
 *
 * Every rejecting clean twin differs from a confirming `TP twin:` by the one fact its name states. Deletions run end to
 * end through `verifyReceipt`; edits run on the assessor, because receipts derive `resourceTenant` for DELETE alone.
 *
 * Defensive QA framing: pure in-memory differential verification fixtures only.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'

import { assessBusinessLogicImpact } from '../src/server/kernel/invariants/oracle-invariants-6.ts'
import type { ActorIdentity, ImpactStep } from '../src/server/kernel/ir/oracle-invariants-types.ts'
import { verifyReceipt } from '../src/server/kernel/receipts/proof-receipt-8.ts'

const ORIGIN = 'http://127.0.0.1:4410'
const PATH = '/api/items/42'
const BEFORE = { id: '42', name: 'shared atlas' }
const EDITED = { id: '42', name: 'renamed atlas' }
/** A 404 body that echoes the record id, and one that serves no id but the sent reason. */
const TOMBSTONE = { error: 'not_found', id: '42' }
const REASONED = { error: 'gone', reason: 'retired-by-request' }
const REASON = { reason: 'retired-by-request' }

const actor = (handle: string, tenant: string | null, tenants?: string[]): ActorIdentity => ({
  handle,
  role: 'member',
  tenant,
  ...(tenants ? { tenants } : {}),
  auth: 'bearer',
  sameSite: null,
})
const alice = actor('alice', 'tenant-a')
const bob = actor('bob', 'tenant-b')
const bobInBoth = actor('bob', 'tenant-b', ['tenant-a', 'tenant-b'])
const carol = actor('carol', 'tenant-c')

const step = (
  id: string,
  who: ActorIdentity,
  o: Partial<ImpactStep> & Pick<ImpactStep, 'arm' | 'method'>,
): ImpactStep => {
  const path = o.pathAndQuery ?? PATH
  return {
    id,
    route: path,
    pathAndQuery: path,
    status: 200,
    actor: who,
    requestHeaders: { authorization: `Bearer control-read-${who.handle}` },
    body: o.json === undefined ? '' : JSON.stringify(o.json),
    ...o,
  }
}
const mint = (who: ActorIdentity): ImpactStep =>
  step('mint', who, {
    arm: 'setup',
    method: 'POST',
    pathAndQuery: '/api/items',
    status: 201,
    json: BEFORE,
    requestJson: { name: BEFORE.name },
  })
const read = (id: string, who: ActorIdentity, o: Partial<ImpactStep> = {}): ImpactStep =>
  step(id, who, { arm: 'control', method: 'GET', json: BEFORE, ...o })

/** `minter` mints the item (null: it predates the transcript), Bob reads it, Alice deletes it, Bob reads the 404. */
function deletion(
  minter: ActorIdentity | null,
  gone: Readonly<Record<string, unknown>>,
  sent?: Readonly<Record<string, unknown>>,
): ImpactStep[] {
  return [
    ...(minter ? [mint(minter)] : []),
    read('before', bob),
    step('prb', alice, {
      arm: 'probe',
      method: 'DELETE',
      status: 204,
      ...(sent ? { requestJson: sent } : {}),
    }),
    read('after', bob, { status: 404, json: gone }),
  ]
}

const receipt = (steps: readonly ImpactStep[]) => {
  const entries = steps.map((s, seq) => ({
    exchangeId: s.id,
    seq,
    origin: ORIGIN,
    timestampMs: 1_700_000_000_000 + seq * 100,
    step: s,
  }))
  return verifyReceipt(
    {
      vulnClass: 'business_logic',
      target: { origin: ORIGIN, method: 'DELETE', pathAndQuery: PATH },
      exchangeIds: entries.map(e => e.exchangeId),
      oobEventIds: [],
      browserTraceIds: [],
      claimedDelta: 'A member of one tenant deletes an item another tenant reads.',
    },
    { entries },
  )
}

interface Edit {
  readonly minter: ActorIdentity | null
  readonly editor?: ActorIdentity
  readonly reader?: ActorIdentity
  /** The arm of the read before the edit: only a `control` read is an entitled read. */
  readonly beforeArm?: ImpactStep['arm']
}
/** `minter` mints the item, `reader` reads it, `editor` renames it, `reader` reads the new name. */
const edit = ({ minter, editor = alice, reader = bob, beforeArm = 'control' }: Edit) => {
  const steps = [
    ...(minter ? [mint(minter)] : []),
    read('before', reader, { arm: beforeArm }),
    step('prb', editor, {
      arm: 'probe',
      method: 'PATCH',
      json: EDITED,
      requestJson: { name: EDITED.name },
    }),
    read('after', reader, { json: EDITED }),
  ]
  return assessBusinessLogicImpact({
    impactClass: 'business_logic',
    steps,
    allTranscriptSteps: steps,
    resourceTenant: 'tenant-b',
  })
}

describe('verifyReceipt: a delete another tenant observes', () => {
  const REJECTS: Readonly<Record<string, ImpactStep[]>> = {
    'the owner deletes its own shared item, and the 404 echoes the id': deletion(alice, TOMBSTONE),
    'the owner deletes its own shared item, and the 404 serves the sent reason': deletion(
      alice,
      REASONED,
      REASON,
    ),
    'no recorded create attests who owns the item': deletion(null, REASONED, REASON),
    'a third tenant created the item': deletion(carol, REASONED, REASON),
  }
  for (const [name, steps] of Object.entries(REJECTS)) {
    test(`clean twin rejects: ${name}`, () => {
      const r = receipt(steps)
      assert.equal(r.confirmed, false, r.reason)
      assert.match(r.reason, /no persisted peer boundary/)
    })
  }
  const CONFIRMS: Readonly<Record<string, ImpactStep[]>> = {
    'the reading tenant created the item, and the 404 serves no id': deletion(
      bob,
      REASONED,
      REASON,
    ),
    'the reading tenant created the item, and the 404 echoes the id': deletion(
      bob,
      { ...REASONED, id: '42' },
      REASON,
    ),
  }
  for (const [name, steps] of Object.entries(CONFIRMS)) {
    test(`TP twin: ${name}`, () => {
      const r = receipt(steps)
      assert.equal(r.confirmed, true, r.reason)
      assert.match(r.reason, /victim-tenant control read/)
    })
  }
})

describe('assessBusinessLogicImpact: an edit another tenant observes', () => {
  const REJECTS: Readonly<Record<string, Edit>> = {
    'the owner edits its own shared item': { minter: alice },
    'no recorded create attests who owns the item': { minter: null },
    'a third tenant created the item': { minter: carol },
    'the reader is a member of both tenants': { minter: bob, reader: bobInBoth },
    'the creator is a member of both tenants': { minter: bobInBoth },
    'the reader is an unknown derived principal': { minter: bob, reader: actor('cap:r', null) },
    'the editor is an unknown derived principal': { minter: bob, editor: actor('cap:w', null) },
    'the only control read follows the edit': { minter: bob, beforeArm: 'setup' },
  }
  for (const [name, e] of Object.entries(REJECTS)) {
    test(`clean twin rejects: ${name}`, () => {
      const r = edit(e)
      // The delta persisted, so the missing boundary alone decides.
      assert.equal(r.evidence.persisted, true, r.reason)
      assert.equal(r.evidence.boundary, false, r.reason)
      assert.equal(r.satisfied, false, r.reason)
    })
  }
  test('TP twin: the reading tenant created the item another tenant edits', () => {
    const r = edit({ minter: bob })
    assert.equal(r.evidence.boundary, true, r.reason)
    assert.equal(r.satisfied, true, r.reason)
  })
})

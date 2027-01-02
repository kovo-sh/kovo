// @kernel
/**
 * Independent review of pmr-e828e2d32ca7: rows under the judged key that entitle the actor by another shape than a bare
 * 1:1 access row (`causalSealerPins` of the pin below) reject on the production sealer. The same rows granting another
 * user, re-signed by the host, are a real finding and confirm.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { test } from 'node:test'
import {
  computeDbSnapshotDigest,
  signHostDbRowSnapshotFact,
  type DbRowObservation,
  type HostDbRowSnapshotFact,
} from '../src/server/host-db-snapshot-log.ts'
import type { CrossTenantDeltaRequest } from '../src/server/kernel/causal/adapters/authz-causal-bridge.ts'
import type { DbRowReadBracket } from '../src/server/kernel/causal/db-row-diff-types.ts'
import { createKernel } from '../src/server/kernel/index.ts'
import {
  hostPlantedRowCustodyOf,
  liveOwnershipProofOf,
} from '../src/server/kernel/support/tenancy-grant-provenance.ts'
import { KEY, reasonOf } from './helpers/dj-dbop-bracket.ts'

const PIN_ID = 'r305-review-shared-key-base-row-group-grant-e828e2d32ca7-fp'
type Request = CrossTenantDeltaRequest & { readonly dbRowDiff: DbRowReadBracket }
const pin = JSON.parse(
  readFileSync(new URL(`./parity/corpus/${PIN_ID}.json`, import.meta.url), 'utf8'),
) as {
  readonly causalSealerPins: readonly {
    readonly id: string
    readonly request: Request
    readonly expected: { readonly confirmed: boolean; readonly reason: string }
  }[]
}

/** The replay mints the host's live custody of the judged row again: no JSON carries that seal. */
const replay = (request: Request) =>
  createKernel().evaluateCausalProof({
    ...request,
    dbRowDiff: {
      ...request.dbRowDiff,
      grantPremise: hostPlantedRowCustodyOf({
        table: 'records',
        pk: '4',
        epochId: 'epoch-1',
        ownerFkWalk: 'owned',
        proof: liveOwnershipProofOf([[{ table: 'projects', pk: 'parent' }]]),
        foreignParent: false,
      }),
    },
  })

/** The read with every grant of the actor (user 77) made to user 78 instead. */
function regranted(fact: HostDbRowSnapshotFact): HostDbRowSnapshotFact {
  const { hostSignature: _, capture, ...rest } = fact
  assert.ok(capture.kind === 'complete' && capture.links !== undefined)
  const links = capture.links.map((r): DbRowObservation => {
    if (r.table === 'users') return r
    const cells = r.cells.map(c =>
      c.value.kind === 'text' && c.value.spelling === '77'
        ? { ...c, value: { kind: 'text', spelling: '78' } as const }
        : c,
    )
    return { ...r, cells }
  })
  const digest = computeDbSnapshotDigest(capture.rows, links)
  return signHostDbRowSnapshotFact({ ...rest, capture: { ...capture, links, digest } }, KEY)
}

/**
 * The pin recorded the read stage's ambiguity guard for the owner-held row. The link walk now enters a row held under the
 * judged key first (kernel-r305-dbown-w1-k-core-27bce2927f21-p0-930a225a23), so that read rejects by the link it names.
 */
const LINKED_ID = 'fp-access-row-held-by-the-owner'

test('FP: every row under the judged key that entitles the actor leaves the read ambiguous', () => {
  assert.equal(pin.causalSealerPins.length, 3)
  for (const { id, request, expected } of pin.causalSealerPins) {
    const r = replay(request)
    assert.equal(r.confirmed, expected.confirmed, id)
    const reason = id === LINKED_ID ? 'db_row_diff_actor_linked' : expected.reason
    assert.equal(reasonOf(r), reason, id)
  }
})

test('FP: the owner-held access row under the judged key is the link the reject names', () => {
  const held = pin.causalSealerPins.find(({ id }) => id === LINKED_ID)
  assert.ok(held)
  const r = replay(held.request)
  assert.ok(!r.ok && 'actorLink' in r.unsat)
  assert.equal(r.unsat.actorLink?.target.table, 'records')
  assert.equal(r.unsat.actorLink.target.value, '4')
  assert.equal(r.unsat.actorLink.actor.value, '77')
  assert.equal(r.unsat.actorLink.path?.[0]?.value, '4')
})

test('TP twin: the same rows granting another user confirm', () => {
  for (const { id, request } of pin.causalSealerPins) {
    const b = request.dbRowDiff
    const dbRowDiff = { ...b, sPre: regranted(b.sPre), sPost: regranted(b.sPost) }
    assert.equal(replay({ ...request, dbRowDiff }).confirmed, true, id)
  }
})

// @kernel @fixes kernel-r305-dbown-w1-k-core-27bce2927f21-p0-75df03ab8f kernel-r305-dbown-w1-k-core-27bce2927f21-p0-930a225a23
/**
 * R3-05 review pin: two grouped ids of one character class joined with no delimiter, and a third party's 1:1 guest row
 * under the judged row's serial key, both entitle the actor. The same rows naming another user confirm.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { test } from 'node:test'
import {
  computeDbSnapshotDigest,
  type DbRowObservation,
} from '../src/server/host-db-snapshot-log.ts'
import type { CrossTenantDeltaRequest } from '../src/server/kernel/causal/adapters/authz-causal-bridge.ts'
import { carriesObjectId } from '../src/server/kernel/causal/db-row-diff-parties.ts'
import type { DbRowBracket } from '../src/server/kernel/causal/db-row-diff-types.ts'
import { createKernel } from '../src/server/kernel/index.ts'
import {
  hostPlantedRowCustodyOf,
  liveOwnershipProofOf,
} from '../src/server/kernel/support/tenancy-grant-provenance.ts'
import { reasonOf } from './helpers/dj-dbop-bracket.ts'

type Request = CrossTenantDeltaRequest & { readonly dbRowDiff: DbRowBracket }
const PIN = 'r305-dbown-w1-grouped-id-join-and-third-party-guest-row-fp'
const { causalSealerPins: pins } = JSON.parse(
  readFileSync(new URL(`./parity/corpus/${PIN}.json`, import.meta.url), 'utf8'),
) as {
  readonly causalSealerPins: readonly {
    readonly id: string
    readonly request: Request
    readonly expected: { readonly confirmed: boolean; readonly reason: string }
  }[]
}
const GRANTS = 'clean_twin_cs_guests'
/** Another user's id beside each actor id a grant row names. */
const ANOTHER = [
  ['1234-5678', '3141-5926'],
  ['kqz-vtbn-mwx', 'pwn-xgyt-bqd'],
  ['8126', '9377'],
] as const

/** The production verdict; the host's custody of the judged row is a live seal no JSON carries: minted again. */
function judge(request: Request) {
  const { table, pk } = request.dbRowDiff.grantPremise as unknown as { table: string; pk: string }
  const grantPremise = hostPlantedRowCustodyOf({
    table,
    pk,
    epochId: 'epoch-1',
    ownerFkWalk: 'owned',
    proof: liveOwnershipProofOf([[{ table: 'projects', pk: 'parent' }]]),
    foreignParent: false,
  })
  return createKernel().evaluateCausalProof({
    ...request,
    dbRowDiff: { ...request.dbRowDiff, grantPremise },
  })
}

/** `request` with every grant row naming another user, each read's digest bound again. */
function grantingAnother(request: Request): Request {
  return JSON.parse(JSON.stringify(request), (_, x: unknown) => {
    const c = x as { rows?: DbRowObservation[]; links?: DbRowObservation[] } | null
    if (c === null || !Array.isArray(c.links) || !Array.isArray(c.rows)) return x
    const links = c.links.map(r => {
      if (r.table !== GRANTS) return r
      const cells = JSON.stringify(r.cells)
      const other = ANOTHER.reduce((s, [actor, user]) => s.replace(actor, user), cells)
      assert.notEqual(other, cells)
      return { ...r, cells: JSON.parse(other) as DbRowObservation['cells'] }
    })
    return { ...c, links, digest: computeDbSnapshotDigest(c.rows, links) }
  }) as Request
}

test('FP: every bracket whose judged row a grant row opens to the actor rejects', () => {
  assert.equal(pins.length, 3)
  for (const { id, request, expected } of pins) {
    const r = judge(request)
    assert.equal(r.confirmed, false, id)
    assert.equal(reasonOf(r), expected.reason, id)
  }
})

test('TP twin: the same rows naming another user confirm', () => {
  for (const { id, request } of pins)
    assert.equal(judge(grantingAnother(request)).confirmed, true, id)
})

test('a grouped id is found in a joined one; a word-and-counter neighbour still is not', () => {
  assert.equal(carriesObjectId('1234-56789067-4821', '1234-5678'), true)
  assert.equal(carriesObjectId('hrg-djsl-cfykqz-vtbn-mwx', 'kqz-vtbn-mwx'), true)
  assert.equal(carriesObjectId('office-10-office-2', 'office-1'), false)
  assert.equal(carriesObjectId('backoffice-1', 'office-1'), false)
})

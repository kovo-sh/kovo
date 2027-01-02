/**
 * BH16-04 lead operation identity guards (< 1s, $0, no network): the pre-close wire selector (save), the leads
 * repository supersede (cross-session, minted finding keys), and the run session's confirmed-operation suppression
 * all agree on ONE canonical key — `{param}` / `:param` template segments fold to `:id`, and a multiplexed protocol
 * opId (`#gql:…`) stays part of the identity so one confirmed GraphQL operation never supersedes another.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test, { type TestContext } from 'node:test'
import { storedFindingIdOf } from '../src/server/core/ids/finding-id.ts'
import {
  canonicalizeLeadOperationKey,
  canonicalLeadOperationKey,
  leadOperationKeyCovers,
} from '../src/server/core/url/lead-operation-key.ts'
import { mintOperationKey } from '../src/server/protocol/operation-key.ts'
import type { LeadToSettle } from '../src/server/storage/repos/verification-leads.ts'
import { Store } from '../src/server/store.ts'
import {
  createConfirmedOperationLedger,
  selectWireLeads,
  type SealedKisRow,
} from '../src/server/verify/leads/lead-admission.ts'
import type { KernelInputSnapshotV1 } from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { ORIGIN, ROTATE, strippedSnapshotRow } from './helpers/review-lead-premise-fixture.ts'
import { setupApprovedRun } from './v4-tier-helpers.ts'

const CREATE = 'gql:mutation:createWidget'
const DELETE = 'gql:mutation:deleteUser'
/** The finding settles exactly the class every lead of `storeHarness` carries. */
const isBola = ({ vulnClass }: LeadToSettle): boolean => vulnClass === 'bola'

const by = (id: string) => storedFindingIdOf({ id })

async function storeHarness(t: TestContext) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-lead-supersede-key-'))
  const storage = new Store(dir)
  t.after(() => {
    storage.close()
    rmSync(dir, { recursive: true, force: true })
  })
  const { run } = await setupApprovedRun(storage, { environment: 'local-lab' })
  const origin = 'http://127.0.0.1:9'
  const lead = (method: string, path: string, opId?: string) => {
    const operationKey = canonicalLeadOperationKey(method, path, opId)
    return storage.upsertVerificationLead({
      runId: run.id,
      origin,
      method,
      pathTemplate: path,
      operationKey,
      vulnClass: 'bola',
      oracle: 'tenancy_canary',
      rejectCode: 'missing_victim_canary',
      exchangeIds: [`ex_${operationKey}`],
    })
  }
  const state = (id: string) =>
    storage.listVerificationLeadsForRun(run.id, { includeSuperseded: true }).find(l => l.id === id)
      ?.supersededByFindingId ?? null
  return { storage, run, origin, lead, state }
}

test('canonical lead key: template params fold to :id and the protocol opId stays in the identity', () => {
  assert.equal(canonicalLeadOperationKey('get', '/orgs/{orgId}/members'), 'GET /orgs/:id/members')
  assert.equal(
    canonicalLeadOperationKey('GET', '/orgs/:orgId/members?x=1'),
    'GET /orgs/:id/members',
  )
  assert.equal(canonicalLeadOperationKey('POST', '/graphql', CREATE), `POST /graphql#${CREATE}`)
  assert.equal(canonicalLeadOperationKey('POST', `/graphql#${CREATE}`), `POST /graphql#${CREATE}`)
  // REST opIds never suffix a REST key.
  assert.equal(canonicalLeadOperationKey('GET', '/users/12', 'getUser'), 'GET /users/:id')
  assert.equal(canonicalizeLeadOperationKey('GET /orgs/{orgId}/members'), 'GET /orgs/:id/members')
  assert.ok(!leadOperationKeyCovers(`POST /graphql#${CREATE}`, `POST /graphql#${DELETE}`))
  assert.ok(!leadOperationKeyCovers(`POST /graphql#${CREATE}`, 'POST /graphql'))
  assert.ok(
    leadOperationKeyCovers(`POST /t/:id/graphql#${CREATE}`, `POST /t/acme/graphql#${CREATE}`),
  )
})

test('cross-session supersede: a minted `{orgId}` finding key supersedes the `:id` lead the tap saved', async t => {
  const { storage, run, origin, lead, state } = await storeHarness(t)
  const saved = lead('GET', '/orgs/org-1/members/{memberId}')
  const other = lead('GET', '/orgs/{orgId}/billing')
  // `org-1` is a prefixed concrete id: it folds like every other runtime id segment.
  assert.equal(saved.operationKey, 'GET /orgs/:id/members/:id')
  const findingKey = mintOperationKey({ method: 'GET', endpoint: '/orgs/org-1/members/{memberId}' })
  assert.equal(findingKey, 'GET /orgs/org-1/members/{memberId}')
  assert.equal(
    storage.supersedeVerificationLeadByOperation(run.id, origin, findingKey, by('f_1'), isBola),
    1,
  )
  assert.equal(state(saved.id), 'f_1')
  assert.equal(state(other.id), null)

  const templ = lead('GET', '/orgs/:id/members')
  const n = storage.supersedeVerificationLeadByOperation(
    run.id,
    origin,
    'GET /orgs/{orgId}/members',
    by('f_2'),
    isBola,
  )
  assert.ok(n >= 1)
  assert.equal(state(templ.id), 'f_2')
})

test('multiplexed GraphQL isolation: confirming #createWidget supersedes ONLY that operation in SQLite', async t => {
  const { storage, run, origin, lead, state } = await storeHarness(t)
  const create = lead('POST', '/graphql', CREATE)
  const del = lead('POST', '/graphql', DELETE)
  const bare = lead('POST', '/graphql')
  const findingKey = mintOperationKey({ method: 'POST', endpoint: '/graphql', opId: CREATE })
  assert.equal(
    storage.supersedeVerificationLeadByOperation(run.id, origin, findingKey, by('f_c'), isBola),
    1,
  )
  assert.equal(state(create.id), 'f_c')
  assert.equal(state(del.id), null)
  assert.equal(state(bare.id), null, 'an opId-less lead on the transport is never superseded')
  // A plain REST key still supersedes its own (suffix-free) row.
  const rest = lead('DELETE', '/users/{id}')
  assert.equal(
    storage.supersedeVerificationLeadByOperation(
      run.id,
      origin,
      'DELETE /users/:id',
      by('f_r'),
      isBola,
    ),
    1,
  )
  assert.equal(state(rest.id), 'f_r')
})

/** The premise-stripped rotate capsule, its sealed probe now carrying a GraphQL document naming `opId`. */
function gqlRow(opId: string): SealedKisRow {
  const row = strippedSnapshotRow()
  const snap = JSON.parse(row.snapshotJson) as KernelInputSnapshotV1
  const facts = snap.facts.map(f =>
    f.exchangeId === snap.claims.probe
      ? {
          ...f,
          requestHeaders: { ...f.requestHeaders, 'content-type': 'application/json' },
          requestBody: JSON.stringify({ query: `mutation { ${opId.split(':').pop()} { id } }` }),
        }
      : f,
  )
  return { id: row.id, snapshot: { ...snap, facts } }
}

test('in-session: the selector keeps the opId in the saved key and #A never suppresses #B', () => {
  const kept = createConfirmedOperationLedger()
  kept.observe(ORIGIN, 'POST', ROTATE, DELETE, 'bfla')
  kept.observe(ORIGIN, 'POST', ROTATE, undefined, 'bfla')
  const res = selectWireLeads({ rows: [gqlRow(CREATE)], confirmed: kept.operations() })
  assert.equal(res.leads.length, 1, 'a different / missing opId does not suppress the lead')
  assert.equal(res.leads[0]!.operationKey, `POST ${ROTATE}#${CREATE}`)

  const same = createConfirmedOperationLedger()
  same.observe(ORIGIN, 'POST', ROTATE, CREATE, 'bfla')
  const res2 = selectWireLeads({
    rows: [gqlRow(CREATE)],
    confirmed: same.operations(),
  })
  assert.equal(res2.leads.length, 0)
  assert.equal(res2.drops.get('operation_already_confirmed'), 1)
})

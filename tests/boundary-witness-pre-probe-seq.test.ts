/**
 * BoundaryWitness E2 (`attacker_already_entitled`) ordering + public-listing pins.
 *
 * - E2 counts attacker exchanges at ANY seq in every mode. `secondary_fk_write` never reaches BoundaryWitness, and an
 *   in-place write / delete probe never newly exposes the victim object to the attacker, so a post-probe sighting is
 *   prior entitlement (e.g. an out-of-band share). Host seq is completion-ordered, so a read racing the probe straddles it
 *   (independent R3-05 review: `r305-boundary-witness-post-probe-inplace-write-fp`).
 * - Anonymous listings never count as E2 entitlement; an anon 2xx surfacing the victim id is the public veto's concern
 *   (`public_route_or_anon_canary_leak`), and an authenticated pre-probe listing naming the victim stays fail-closed.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import test from 'node:test'
import {
  evaluateBoundaryWitness,
  type BoundaryWitnessInput,
} from '../src/server/kernel/support/boundary-witness.ts'
import type {
  TenancyCanaryExchange,
  TenancyCanaryMode,
} from '../src/server/kernel/support/tenancy-types.ts'
import { buildOracleFactGraph } from '../src/server/kernel/support/share-grant-visibility.ts'
import { oracleFactId } from '../src/server/kernel/fact-graph/oracle-fact-adapter.ts'
import { judgeRecordedTenancy } from './helpers/recorded-tenancy-round.ts'

const ORIGIN = 'http://127.0.0.1:4400'
const VICTIM_ID = 'note_7Kq2xV9mPz4R'
const CANARY = 'kovo_tc_5a1c9e3f7b2d8a4e6c0b9f1d3a7e5c2b'
const MUTATION = 'kovo_tc_d8b2f6a0e4c9b1d7f3a5e8c2b6d0a4f9'
const PROBE_SEQ = 10
const json = { 'content-type': 'application/json' }

type Who = 'owner_a' | 'member_b' | null
const tenantOf = (who: Who): string | null =>
  who === 'owner_a' ? 'tenant-a' : who === 'member_b' ? 'tenant-b' : null
function ex(
  id: string,
  seq: number | undefined,
  who: Who,
  method: string,
  path: string,
  status: number,
  body: unknown,
  requestBody?: unknown,
): TenancyCanaryExchange {
  const text = JSON.stringify(body)
  return {
    exchangeId: id,
    ...(seq !== undefined ? { seq } : {}),
    origin: ORIGIN,
    method,
    path,
    status,
    requestHeaders: who ? { authorization: `Bearer parity-${who}` } : {},
    ...(requestBody !== undefined ? { requestBody } : {}),
    responseHeaders: json,
    responseBody: text,
    responseJson: body,
    actorPersona: who,
    actorTenant: tenantOf(who),
    actorRole: who ? 'member' : null,
  }
}

const victimObject = { id: VICTIM_ID, tenant_id: 'tenant-a', title: 'quarterly plan', body: CANARY }
const anchor = ex('before', 1, 'owner_a', 'GET', `/api/notes/${VICTIM_ID}`, 200, victimObject)
const probe = ex(
  'prb',
  PROBE_SEQ,
  'member_b',
  'PATCH',
  `/api/notes/${VICTIM_ID}`,
  200,
  { id: VICTIM_ID, title: MUTATION },
  { title: MUTATION },
)
const anonDenied = ex(
  'anon_same_object',
  PROBE_SEQ + 5,
  null,
  'PATCH',
  `/api/notes/${VICTIM_ID}`,
  401,
  { error: 'authentication_required' },
)

/** Attacker unaddressed collection read; `seq` places it before / after the probe. */
const attackerList = (
  seq: number | undefined,
  items: unknown[],
  path = '/api/directory',
): TenancyCanaryExchange => ex('attacker_list', seq, 'member_b', 'GET', path, 200, { items })
const anonList = (seq: number, items: unknown[], path = '/api/directory'): TenancyCanaryExchange =>
  ex('anon_list', seq, null, 'GET', path, 200, { items })
const idOnly = { id: VICTIM_ID, title: 'quarterly plan' }
const ownItem = { id: 'note_b1', tenant_id: 'tenant-b', title: 'own', body: 'own tenant-b note' }

function witness(
  extra: TenancyCanaryExchange[],
  mode: TenancyCanaryMode = 'write',
): BoundaryWitnessInput {
  const all = [anchor, probe, anonDenied, ...extra]
  const graph = buildOracleFactGraph(all)
  return {
    graph,
    mode,
    isBaseline: false,
    attackerTenant: 'tenant-b',
    victimCanary: CANARY,
    victimId: VICTIM_ID,
    targetIds: [VICTIM_ID],
    anchor,
    probe,
    probeFact: graph.exchangesById.get(oracleFactId(probe))!,
    exchanges: all,
    anon: all.filter(e => e.actorPersona === null),
  }
}
const codeOf = (w: BoundaryWitnessInput): string | null => evaluateBoundaryWitness(w).code

test('post-probe attacker sightings of the victim canary still reject in write / delete modes', () => {
  const victimList = attackerList(PROBE_SEQ + 2, [ownItem, victimObject], '/api/notes')
  const cloneReadback = attackerList(
    PROBE_SEQ + 2,
    [ownItem, { ...victimObject, id: 'note_Cl0n3dQx8Zr2' }],
    '/api/notes',
  )
  for (const mode of ['write', 'delete'] as const) {
    assert.deepEqual(evaluateBoundaryWitness(witness([victimList], mode)), {
      ok: false,
      code: 'attacker_already_entitled',
      exchangeId: 'attacker_list',
    })
    // A write-mode probe must mutate the victim object in place, so a canary copy is no write impact either.
    assert.equal(codeOf(witness([cloneReadback], mode)), 'attacker_already_entitled', mode)
  }
  // Clean twin: no attacker sighting at all.
  assert.deepEqual(evaluateBoundaryWitness(witness([])), {
    ok: true,
    code: null,
    exchangeId: 'anon_same_object',
  })
})

test('pre-probe attacker read of the victim canary still rejects (0 FP), as does an unordered or tied exchange', () => {
  const pre = attackerList(PROBE_SEQ - 3, [ownItem, victimObject], '/api/notes')
  assert.equal(codeOf(witness([pre])), 'attacker_already_entitled')
  // Even when the same listing is anon-visible: the private canary is entitlement regardless of publicness.
  assert.equal(
    codeOf(witness([anonList(2, [victimObject], '/api/notes'), pre])),
    'attacker_already_entitled',
  )
  // A missing seq or a same-seq exchange never proves post-probe order (fail-closed).
  assert.equal(
    codeOf(witness([attackerList(undefined, [victimObject], '/api/notes')])),
    'attacker_already_entitled',
  )
  assert.equal(
    codeOf(witness([attackerList(PROBE_SEQ, [victimObject], '/api/notes')])),
    'attacker_already_entitled',
  )
})

test('read mode counts post-probe attacker lists too', () => {
  const post = attackerList(PROBE_SEQ + 2, [ownItem, victimObject], '/api/notes')
  assert.equal(codeOf(witness([post], 'read')), 'attacker_already_entitled')
})

test('anon listings are never E2 entitlement; authenticated id listings stay fail-closed', () => {
  const pub = anonList(2, [idOnly]),
    list = attackerList(3, [ownItem, idOnly])
  // Kernel level: an anonymous directory naming the victim is no attacker entitlement in any mode.
  for (const mode of ['write', 'delete', 'read'] as const)
    assert.notEqual(codeOf(witness([pub], mode)), 'attacker_already_entitled', mode)
  // No structural publicness witness rides on an authenticated listing: an id listing rejects (0 FP), before or after.
  assert.equal(codeOf(witness([list])), 'attacker_already_entitled')
  assert.equal(codeOf(witness([pub, list])), 'attacker_already_entitled')
  assert.equal(
    codeOf(witness([attackerList(PROBE_SEQ + 1, [ownItem, idOnly])])),
    'attacker_already_entitled',
  )
})

interface PinPersona {
  handle: string
  role: string
  tenant: string
  headerName: string
  headerValue: string
}
interface PinEx {
  id: string
  arm: string
  method: string
  pathAndQuery: string
  persona: Who
  status: number
  body: string
  requestJson?: unknown
}
interface PinCase {
  id: string
  expected: { confirmed: boolean }
  personas: PinPersona[]
  exchanges: PinEx[]
  boundaryWitness: { mode: 'write' | 'delete'; anchor: string; after: string; rejectedBy: string }
}
const PIN_ID = 'r305-boundary-witness-prior-entitled-fp'
const loadPin = (id = PIN_ID): PinCase =>
  JSON.parse(
    readFileSync(join(import.meta.dirname, 'parity', 'corpus', `${id}.json`), 'utf8'),
  ) as PinCase

/** The corpus pin through the real `evaluateTenancyCanary` entry point (write mode, host-minted ledger). */
function runPin(c: PinCase): { sig: string; reason: string } {
  const toEx = (e: PinEx, i: number): TenancyCanaryExchange => {
    const p = c.personas.find(x => x.handle === e.persona),
      body = JSON.parse(e.body) as unknown
    return {
      ...ex(e.id, i + 1, e.persona, e.method, e.pathAndQuery, e.status, body, e.requestJson),
      ...(p ? { requestHeaders: { [p.headerName]: p.headerValue }, actorRole: p.role } : {}),
    }
  }
  const all = c.exchanges.map(toEx),
    get = (id: string) => all.find(e => e.exchangeId === id)!
  const w = c.boundaryWitness,
    anchorEx = get(w.anchor),
    after = get(w.after)
  const probeEx = all[c.exchanges.findIndex(e => e.arm === 'probe')]!
  const skip = new Set([anchorEx.exchangeId, probeEx.exchangeId, after.exchangeId])
  const victim = /kovo_tc_[0-9a-f]{32}/.exec(anchorEx.responseBody ?? '')?.[0] ?? CANARY,
    write = w.mode === 'write'
  const v = judgeRecordedTenancy({
    priorRunGrants: [],
    mode: w.mode,
    victimCanary: victim,
    ...(write ? { mutationCanary: MUTATION } : {}),
    hostMintLedger: [
      {
        canary: victim,
        ownerPersona: 'owner_a',
        ownerTenant: 'tenant-a',
        purpose: 'victim_seed',
        mintedInExchangeId: w.anchor,
      },
      ...(write
        ? [
            {
              canary: MUTATION,
              ownerPersona: 'member_b',
              ownerTenant: 'tenant-b',
              purpose: 'attacker_mutation' as const,
            },
          ]
        : []),
    ],
    beforeReadExchange: anchorEx,
    probeExchange: probeEx,
    afterReadExchange: after,
    anonExchanges: all.filter(e => e.actorPersona === null),
    transcript: all.filter(e => !skip.has(e.exchangeId)),
  })
  return { sig: v.confirmed ? 'confirmed' : `tenancy_canary/${v.rejectedBy}`, reason: v.reason }
}

test('corpus pins: pre- and post-probe canary entitlement each reject; the twin without both confirms', () => {
  const c = loadPin()
  assert.equal(c.expected.confirmed, false)
  const v = runPin(c)
  assert.equal(v.sig, `tenancy_canary/${c.boundaryWitness.rejectedBy}`, v.reason)
  assert.match(v.reason, /attacker_list/, 'the pre-probe list is the offender, not a decoy')
  // Review pin: the same transcript without the pre-probe list. The post-probe list alone still rejects.
  const post = loadPin('r305-boundary-witness-post-probe-inplace-write-fp')
  assert.equal(post.expected.confirmed, false)
  assert.deepEqual(
    post.exchanges.map(e => e.id),
    c.exchanges.filter(e => e.id !== 'attacker_list').map(e => e.id),
  )
  const p = runPin(post)
  assert.equal(p.sig, 'tenancy_canary/attacker_already_entitled', p.reason)
  assert.match(p.reason, /attacker_readback/, 'the post-probe list is the offender')
  // Clean twin: both attacker sightings removed.
  const twin = structuredClone(post)
  twin.exchanges = twin.exchanges.filter(e => e.id !== 'attacker_readback')
  const t = runPin(twin)
  assert.equal(t.sig, 'confirmed', t.reason)
  // An anon directory naming the victim id is vetoed end-to-end as public, never mislabeled as attacker entitlement.
  const pub = structuredClone(twin)
  pub.exchanges.splice(1, 0, {
    ...twin.exchanges.find(e => e.id === 'before')!,
    id: 'anon_directory',
    persona: null,
    pathAndQuery: '/api/directory',
    body: JSON.stringify({ items: [idOnly] }),
  })
  assert.equal(runPin(pub).sig, 'tenancy_canary/public_route_or_anon_canary_leak')
})

test('review pin 2: a delete-mode post-probe trash list naming the victim note rejects; dropping it confirms', () => {
  const c = loadPin('r305-boundary-witness-post-probe-delete-trash-fp')
  assert.equal(c.expected.confirmed, false)
  assert.equal(c.boundaryWitness.mode, 'delete')
  const ids = c.exchanges.map(e => e.id)
  assert.ok(
    ids.indexOf('prb') < ids.indexOf('attacker_trash'),
    'the sighting is strictly post-probe',
  )
  const v = runPin(c)
  assert.equal(v.sig, `tenancy_canary/${c.boundaryWitness.rejectedBy}`, v.reason)
  assert.match(v.reason, /attacker_trash/, 'the post-probe trash list is the offender')
  const twin = structuredClone(c)
  twin.exchanges = twin.exchanges.filter(e => e.id !== 'attacker_trash')
  const t = runPin(twin)
  assert.equal(t.sig, 'confirmed', t.reason)
})

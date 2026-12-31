/**
 * Rung-1 (<5s, $0, no network, SYNTHETIC generic app): what an exchange of no attested universe, a cut answer or a hidden
 * value takes away from what the run knows of its own state.
 *
 *   TP     an unattested health check blinds nothing, and an id the live target showed whole before the broker cut its
 *          answer came from no fork, so the lead reaches the reviewer (real store, real intake);
 *   CLEAN  an unattested sender of the value, a value only fork 1 minted, a value the cut may have shortened, and an
 *          unknown `[redacted]` beside a foreign mint all stay `state_pollution`.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, test, type TestContext } from 'node:test'
import { brokerHeaderFields } from '../src/server/boundary/transport/broker-types.ts'
import { BROKER_CUT_MARK_HEADER } from '../src/server/core/http/stream-horizon.ts'
import { CANONICAL_UNIVERSE } from '../src/server/core/ids/exchange-universe.ts'
import type { StoredVerificationLead } from '../src/server/storage/repos/verification-leads.ts'
import { Store } from '../src/server/store.ts'
import { recordWireExchange } from '../src/server/verify/exchange-recorder.ts'
import { wholeJsonPrefixOf } from '../src/server/verify/policy-corroboration/cut-json-prefix.ts'
import { NO_DECLARED_ROUTES } from '../src/server/verify/policy-corroboration/declared-route-words.ts'
import {
  forkScopeClauseOf,
  hidValueNonePresented,
  NO_OWN_STATE,
  ownStateReaderOf,
  type StateUniverse,
} from '../src/server/verify/policy-corroboration/fork-universe-scope.ts'
import { hostDrawOf } from '../src/server/verify/policy-corroboration/host-draw.ts'
import { statePollutionOf } from '../src/server/verify/policy-corroboration/state-pollution.ts'
import { selectUnifiedReviewCandidates } from '../src/server/verify/policy-corroboration/unified-intake.ts'
import type {
  KernelInputSnapshotV1,
  KisFact,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { fingerprintOf } from '../src/server/verify/replay/kis-fingerprint.ts'
import { evidenceOf, leadWitness, leadWitnessesOf } from './helpers/lead-witness.ts'
import { NO_SOURCE_FACTS, WIRE_ONLY } from './helpers/review-offer.ts'
import { withEnv } from './helpers/with-env.ts'
import { setupApprovedRun } from './v4-tier-helpers.ts'

const ORIGIN = 'http://127.0.0.1:4433'
const TEAM = '7c9e6679-7425-40de-944b-e07fc1f90ae7'
const OTHER = '3f2504e0-4f89-41d3-9a0c-0305e82c3301'
const TASKS = '/api/v1/reporting/all-tasks'
const [ACTOR, PEER, ADMIN] = ['principal_b', 'principal_c', '/api/admin/keys'] as const
/** What the owner's own task is called: the probe is answered another principal's data. */
const PLANTED = 'kovo-task-5b1e9c'
const HIDDEN = '[redacted]'
const JSON_TYPE = { 'content-type': 'application/json' }
const LIVE: StateUniverse = { kind: 'canonical' }
const ONE: StateUniverse = { kind: 'fork', forkId: 'fork-1' }
const TWO: StateUniverse = { kind: 'fork', forkId: 'fork-2' }
const NOWHERE: StateUniverse = { kind: 'unattested' }

interface Hit {
  readonly who: string
  readonly request: readonly [method: string, path: string, body?: unknown]
  readonly status: number
  readonly body: string
  readonly forkId: string | null
  readonly isCut: boolean
}
const hit = (
  request: Hit['request'],
  answer: unknown,
  forkId: string | null,
  who = 'owner_a',
  status = 200,
): Hit => ({
  ...{ who, request, status, forkId, isCut: false },
  body: typeof answer === 'string' ? answer : JSON.stringify(answer),
})
/** The live target lists its teams, and the broker cut the answer after `body`. */
const listedUpTo = (body: string): Hit => ({
  ...hit(['GET', '/api/v1/teams'], body, CANONICAL_UNIVERSE),
  isCut: true,
})

const HEALTH = hit(['GET', '/health'], { status: 'ok' }, null)
const LISTED = listedUpTo(`{"teams":[{"team_uuid":"${TEAM}","name":"Core"},{"team_uuid":"3f25`)
/** Fork 1 echoes the team in a share; the probe reads that team's tasks on fork 2. */
const shareEchoing = (answer: unknown): Hit =>
  hit(['POST', '/api/v1/shares', { to: 'viewer' }], answer, 'fork-1')
const SHARE = shareEchoing({ team: TEAM })
const PROBE = hit(['POST', TASKS, { team_uuid: TEAM }], { tasks: [PLANTED] }, 'fork-2', ACTOR)

const LEAD = {
  ...{ id: 'lead-1', origin: ORIGIN, method: 'POST', pathTemplate: TASKS },
  ...{ operationKey: `POST ${TASKS}`, vulnClass: 'intra_tenant_rbac', kisSnapshotId: 'kis-0' },
  ...{ rejectCode: 'missing_role_restriction_premise', admitClass: 'premise_gap' },
} as StoredVerificationLead

/** Where the lead goes after a run that recorded `before`, then `share`, then the probe. */
async function decide(
  t: TestContext,
  before: readonly Hit[],
  { share = SHARE, probed = PROBE }: { share?: Hit; probed?: Hit } = {},
) {
  const env = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' })
  const dir = mkdtempSync(join(tmpdir(), 'kovo-e1-universe-'))
  const storage = new Store(dir)
  t.after(() => {
    storage.close()
    rmSync(dir, { recursive: true, force: true })
    env[Symbol.dispose]()
  })
  // A higher-ranked peer is refused the same request and served what it is not.
  const refusedPeer = hit(probed.request, { error: 'forbidden' }, 'fork-2', PEER, 403)
  const ranks = [
    hit(['GET', ADMIN], { keys: 3 }, 'fork-2', PEER),
    hit(['GET', ADMIN], { error: 'forbidden' }, 'fork-2', ACTOR, 403),
  ]
  const hits = [...before, share, probed, refusedPeer, ...ranks]
  const { run } = await setupApprovedRun(storage, { seeds: [ORIGIN] })
  const lane = [run.candidates[0]!, 'Explore', 'Explore'] as const
  const worker = storage.makeWorker(run, 'investigation', ...lane)
  for (const { who, request, status, body, isCut } of hits) {
    const [method, pathAndQuery, sent] = request
    const text = sent === undefined ? null : JSON.stringify(sent)
    const answered = isCut ? { ...JSON_TYPE, [BROKER_CUT_MARK_HEADER]: '1' } : JSON_TYPE
    recordWireExchange(storage, {
      ...{ run, assignmentId: worker.id, secrets: [] },
      exchange: {
        ...{ origin: ORIGIN, method, pathAndQuery, personaHandle: who, status },
        reqHeaders: brokerHeaderFields(JSON_TYPE),
        respHeaders: brokerHeaderFields(answered),
        ...{ mediaType: 'application/json', body, bodyTruncated: false },
        reqBody:
          text === null ? null : { text, truncated: false, wireBytes: Buffer.byteLength(text) },
      },
    })
  }
  const ids = storage.findingsRepo.listRunBrokerOriginRows(run.id).map(r => r.id)
  const place = storage.client.prepare('UPDATE broker_exchanges SET fork_id = ? WHERE id = ?')
  hits.forEach((h, i) => place.run(h.forkId, ids[i]!))
  const evidence = evidenceOf({ storage }, run.id)
  const [grant, probe, peer, ...ranked] = ids.slice(-5).map((id): KisFact => {
    const read = evidence.readExchange(id)
    assert.ok(read)
    return { ...read, actorTenant: 'team-a', actorRole: 'member' }
  })
  assert.ok(grant && probe && peer)
  const snapshot: KernelInputSnapshotV1 = {
    ...{ schemaVersion: 1, oracle: 'intra_tenant_rbac', opId: null, outcome: 'rejected' },
    ...{ reasonCode: 'missing_role_restriction_premise', failedStage: null },
    ...{ personas: [], policyPremise: null },
    canaries: [
      {
        ...{ value: PLANTED, ownerPersona: 'owner_a', ownerTenant: 'team-b' },
        ...{ purpose: 'victim_read', mintedInExchangeId: null, mintedSeq: null },
      },
    ],
    facts: [probe, peer, ...ranked, grant],
    claims: {
      ...{ probe: probe.exchangeId, anonControls: [], controls: [] },
      transcript: [probe.exchangeId, peer.exchangeId],
      priorRunGrants: [grant.exchangeId],
    },
    verdict: { confirmed: false, reasonCode: 'r', rejectedBy: 'r', reason: 'rejected' },
  }
  const [entry] = selectUnifiedReviewCandidates(
    {
      leads: [LEAD],
      witnessesOf: lead => leadWitnessesOf([leadWitness(lead, snapshot, 'kis-0')]),
      ...{ settledChoices: new Map(), observedDenialsOf: () => [], effects: WIRE_ONLY },
      ...{ authority: evidence.authority, secrets: [], source: NO_SOURCE_FACTS },
    },
    hostDrawOf({ kind: 'seeded', seed: 1 }),
  )
  const forkScope = statePollutionOf(snapshot, evidence.authority)?.forkScope ?? []
  evidence.release()
  return { goes: entry?.kind === 'excluded' ? entry.reason : entry?.kind, forkScope }
}
const REVIEWED = { goes: 'review', forkScope: [] }
const HANDED = { goes: 'state_pollution', forkScope: ['shown_value_presented'] }

describe('1. an unattested exchange and a cut answer (real store, real intake)', () => {
  test('TP: a health check blinds nothing, and an id listed before the cut is known', async t => {
    assert.deepEqual(await decide(t, [HEALTH, LISTED]), REVIEWED)
    assert.deepEqual(await decide(t, [LISTED, HEALTH]), REVIEWED, 'in any order')
    assert.deepEqual(await decide(t, [HEALTH]), HANDED, 'CLEAN: nothing listed it')
  })

  test('CLEAN: an unattested request that may have sent the id, whenever it ran', async t => {
    const stored = hit(['POST', '/api/v1/notes', { ref: TEAM }], { ok: true }, null)
    assert.deepEqual(await decide(t, [stored, LISTED]), HANDED)
    assert.deepEqual(await decide(t, [LISTED, stored]), HANDED)
    const hidden = hit(['POST', '/api/v1/notes', { token: HIDDEN }], { ok: true }, null)
    assert.deepEqual(await decide(t, [hidden, LISTED]), HANDED, 'hidden by the seal')
    const vouching = { ...LISTED, forkId: null }
    assert.deepEqual(await decide(t, [vouching]), HANDED, 'an unattested answer vouches for none')
  })

  test('CLEAN: an id fork 1 minted, which the live target never showed', async t => {
    const minting = {
      share: shareEchoing({ team: OTHER }),
      probed: { ...PROBE, request: ['POST', TASKS, { team_uuid: OTHER }] as const },
    }
    assert.deepEqual(await decide(t, [HEALTH, LISTED], minting), HANDED)
  })

  test('CLEAN: a value the cut may have shortened, or that the cut answer had been sent', async t => {
    for (const cut of [`{"teams":[{"team_uuid":"${TEAM}`, `{"teams":[{"team_uuid":"${TEAM}"`])
      assert.deepEqual(await decide(t, [HEALTH, listedUpTo(cut)]), HANDED, cut)
    const echoed = { ...LISTED, request: ['GET', `/api/v1/teams?after=${TEAM}`] as const }
    assert.deepEqual(await decide(t, [HEALTH, echoed]), HANDED, 'echoed')
  })
})

test('2. the whole part of a cut JSON text ends at its last delimiter', () => {
  for (const [text, whole] of [
    ['{"a":"x","b":"y', '{"a":"x"}'],
    ['{"a":"x"', null],
    ['[12345678,1234', '[12345678]'],
    ['{"a":[{"b":"x"}', '{"a":[{"b":"x"}]}'],
    ['{"a":[{"b":"x"},{"c', '{"a":[{"b":"x"}]}'],
    ['{"a":"x,}]\\",","b', '{"a":"x,}]\\","}'],
    ['{"a":1]', null],
    ['', null],
  ] as const)
    assert.equal(wholeJsonPrefixOf(text), whole, text)
})

const fact = (
  exchangeId: string,
  stateUniverse: StateUniverse,
  over: Partial<KisFact>,
): KisFact => ({
  ...{ exchangeId, seq: null, origin: ORIGIN, method: 'POST', path: '/api/v1/tokens' },
  ...{ status: 200, stateUniverse, requestHeaders: JSON_TYPE, responseHeaders: JSON_TYPE },
  ...{ actorPersona: 'member', actorTenant: 'team-a', isAnonymous: false },
  ...over,
})
const presenting = (value: string): KisFact =>
  fact('p', TWO, { path: TASKS, requestBody: JSON.stringify({ ref: value }) })

describe('3. whose value the seal hid', () => {
  const minted = fact('g', ONE, { responseBody: JSON.stringify({ token: HIDDEN }) })
  const scopedOut = (value: string, mints: readonly string[]): boolean =>
    hidValueNonePresented(minted, [presenting(value)], NO_DECLARED_ROUTES, NO_OWN_STATE, mints)

  test('CLEAN: an unknown placeholder beside a foreign mint, even when a mint is recorded as one', () => {
    for (const mints of [[], [TEAM], [HIDDEN]]) assert.equal(scopedOut(HIDDEN, mints), false)
    const clause = forkScopeClauseOf(
      ...([minted, [presenting(HIDDEN)], NO_DECLARED_ROUTES, NO_OWN_STATE] as const),
    )
    assert.equal(clause, 'hidden_value_shown')
  })

  test('CLEAN: a cut answer of another fork may have shown anything, whatever it showed whole', () => {
    const responseHeaders = { ...JSON_TYPE, [BROKER_CUT_MARK_HEADER]: '1' }
    const cut = fact('g', ONE, { responseHeaders, responseBody: '{"ok":true,"team":"3f25' })
    const isKnown = (): boolean => true
    assert.equal(
      forkScopeClauseOf(cut, [presenting(TEAM)], NO_DECLARED_ROUTES, isKnown),
      'unreadable_answer',
    )
  })

  test('TP: a value the host minted, readable or sealed, is no other fork’s', () => {
    assert.equal(scopedOut(TEAM, [TEAM]), true)
    assert.equal(scopedOut(fingerprintOf(TEAM), [TEAM]), true)
    assert.equal(scopedOut(fingerprintOf(TEAM), [OTHER]), false, 'CLEAN: somebody else’s seal')
  })
})

describe('4. one order for the capsule and the run around it', () => {
  const issuer = fact('issuer', LIVE, { method: 'GET', responseBody: JSON.stringify([TEAM]) })
  const sender = fact('sender', LIVE, { requestBody: JSON.stringify({ ref: TEAM }) })
  const read = presenting(TEAM)
  const known = (facts: readonly KisFact[], order: readonly string[]): boolean =>
    ownStateReaderOf(facts, () => false, {
      ...{ facts: [], unattestedSenders: [], personaIdentities: [] },
      recordedBefore: (a, b) => order.indexOf(a.exchangeId) < order.indexOf(b.exchangeId),
    })(read, TEAM)

  test('TP: an earlier exchange the capsule carries is placed by the record of the run', () => {
    assert.equal(known([issuer, read], ['issuer', 'p']), true)
    assert.equal(known([issuer, read], ['p', 'issuer']), false, 'CLEAN: a later one')
    assert.equal(known([sender, issuer, read], ['sender', 'issuer', 'p']), false, 'CLEAN: sent')
  })

  test('CLEAN: requests whose host stamps overlap are in no order, whatever the record says', () => {
    const at = (f: KisFact, sentOrder: number, doneOrder: number) => ({
      ...f,
      sentOrder,
      doneOrder,
    })
    const racing = [at(issuer, 1, 3), at(sender, 2, 4), read]
    assert.equal(known(racing, ['issuer', 'sender', 'p']), false)
  })

  test('CLEAN: an unattested sender the capsule itself carries', () => {
    const facts = [issuer, { ...sender, stateUniverse: NOWHERE }, read]
    assert.equal(known(facts, ['issuer', 'sender', 'p']), false)
  })
})

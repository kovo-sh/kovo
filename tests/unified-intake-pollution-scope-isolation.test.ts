/**
 * Rung-1 (<5s, $0, no network): how far one attempt's pollution reaches among the attempts of its lead (`PollutionScope`).
 *
 *   TP     a write between an attempt's own reads spoils that attempt alone; a grant on another fork reaches no witness of
 *          the live target; an id the live target showed in an earlier round came from no fork (real store);
 *   CLEAN  a change of authority, a grant-window exchange, a grant beside the write, or a run flip still taints the
 *          lead; a run history that cannot be read or placed whole vouches for nothing.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, test, type TestContext } from 'node:test'
import { brokerHeaderFields } from '../src/server/boundary/transport/broker-types.ts'
import { CANONICAL_UNIVERSE } from '../src/server/core/ids/exchange-universe.ts'
import type { StoredVerificationLead } from '../src/server/storage/repos/verification-leads.ts'
import { Store } from '../src/server/store.ts'
import { recordWireExchange } from '../src/server/verify/exchange-recorder.ts'
import type { AuthorityFlip } from '../src/server/verify/policy-corroboration/authority-flips.ts'
import type { StateUniverse } from '../src/server/verify/policy-corroboration/fork-universe-scope.ts'
import { hostDrawOf } from '../src/server/verify/policy-corroboration/host-draw.ts'
import {
  NO_RUN_AUTHORITY,
  SEALED_GRANT_BEFORE_PROBE,
  type RunAuthority,
} from '../src/server/verify/policy-corroboration/state-pollution.ts'
import { selectUnifiedReviewCandidates } from '../src/server/verify/policy-corroboration/unified-intake.ts'
import type {
  KernelInputSnapshotV1,
  KisFact,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { grantFactOf, grantReadingOf, withProvenFlip } from './helpers/earlier-grants.ts'
import { evidenceOf, leadWitness, leadWitnessesOf } from './helpers/lead-witness.ts'
import { NO_SOURCE_FACTS, WIRE_ONLY } from './helpers/review-offer.ts'
import { rankedAbove } from './helpers/wire-dominance.ts'
import { withEnv } from './helpers/with-env.ts'
import { setupApprovedRun } from './v4-tier-helpers.ts'
import { sentHeadersOf } from '../src/server/boundary/transport/broker-outbound-request-plane.ts'

const ORIGIN = 'http://127.0.0.1:4433'
const DOC = '/api/docs/7'
const LIVE: StateUniverse = { kind: 'canonical' }
const [ONE, TWO] = ['fork-1', 'fork-2'].map((forkId): StateUniverse => ({
  kind: 'fork',
  forkId,
})) as [StateUniverse, StateUniverse]
const JSON_TYPE = { 'content-type': 'application/json' }

const fact = (
  exchangeId: string,
  who: string,
  request: readonly [method: string, path: string],
  status: number,
  at: StateUniverse,
  over: Partial<KisFact> = {},
): KisFact => ({
  ...{ exchangeId, seq: null, origin: ORIGIN, method: request[0], path: request[1], status },
  ...{ stateUniverse: at, actorPersona: who, actorTenant: 'team-a', actorRole: 'member' },
  ...over,
})
const sending = (body: unknown): Partial<KisFact> => ({
  requestHeaders: JSON_TYPE,
  requestBody: JSON.stringify(body),
})

interface Round {
  readonly id: string
  readonly at?: StateUniverse
  /** Earlier exchanges the capsule seals beside its own. */
  readonly beside?: readonly KisFact[]
  /** The kernel code that rejected it, and the exchange that code cites. */
  readonly rejected?: readonly [code: string, cites: string]
}

/** `principal_b` reads a record its higher-ranked peer is refused: a live effect, unless something polluted the round. */
function round({ id, at = LIVE, beside = [], rejected }: Round): KernelInputSnapshotV1 {
  const probe = fact(id, 'principal_b', ['GET', DOC], 200, at, {
    responseBody: JSON.stringify({ id: 7, title: 'Plan' }),
  })
  const peer = fact(`peer-${id}`, 'principal_c', ['GET', DOC], 403, at)
  const ranks = rankedAbove(peer, probe).map(f => ({ ...f, stateUniverse: at }))
  const [code, cites] = rejected ?? ['missing_role_restriction_premise', 'nothing']
  return {
    ...{ schemaVersion: 1, oracle: 'intra_tenant_rbac', opId: null, outcome: 'rejected' },
    ...{ reasonCode: code, failedStage: null, personas: [], canaries: [], policyPremise: null },
    facts: [probe, peer, ...ranks, ...beside],
    claims: {
      ...{ probe: id, anonControls: [], controls: [], transcript: [id, peer.exchangeId] },
      priorRunGrants: beside.map(f => f.exchangeId),
    },
    verdict: { confirmed: false, reasonCode: code, rejectedBy: code, reason: `${code}: ${cites}` },
  }
}

const LEAD = {
  ...{ id: 'lead-1', origin: ORIGIN, method: 'GET', pathTemplate: '/api/docs/{id}' },
  ...{ operationKey: 'GET /api/docs/:id', vulnClass: 'intra_tenant_rbac', kisSnapshotId: 'kis-0' },
  ...{ rejectCode: 'missing_role_restriction_premise', admitClass: 'premise_gap' },
} as StoredVerificationLead

/** The run recorded the named exchanges in this order. */
const recordedAs = (...ids: readonly string[]): RunAuthority => ({
  ...NO_RUN_AUTHORITY,
  recordedBefore: (a, b) => {
    const [x, y] = [ids.indexOf(a.exchangeId), ids.indexOf(b.exchangeId)]
    return x >= 0 && y >= 0 && x < y
  },
})

/** `review:<argued probe>`, or why the lead goes to no reviewer; the witness order decides nothing. */
function decide(
  attempts: readonly KernelInputSnapshotV1[],
  authority: RunAuthority = NO_RUN_AUTHORITY,
  /** The earlier exchanges the reviewer must be shown as possible grants, whenever the lead is argued. */
  shown: readonly string[] = [],
): string {
  const decideIn = (ordered: readonly KernelInputSnapshotV1[]): string => {
    const [entry] = selectUnifiedReviewCandidates(
      {
        leads: [LEAD],
        witnessesOf: lead =>
          leadWitnessesOf(ordered.map((s, i) => leadWitness(lead, s, `kis-${i}`))),
        ...{ settledChoices: new Map(), observedDenialsOf: () => [], authority },
        ...{ effects: WIRE_ONLY, secrets: [], source: NO_SOURCE_FACTS },
      },
      hostDrawOf({ kind: 'seeded', seed: 1 }),
    )
    if (entry?.kind === 'review') assert.deepEqual(entry.suspectedGrantIds, shown)
    if (entry?.kind === 'review') return `review:${entry.case.effect.probeExchangeId}`
    return entry?.kind === 'excluded' ? entry.reason : String(entry?.kind)
  }
  const decision = decideIn(attempts)
  assert.equal(decideIn(attempts.toReversed()), decision, 'witness order')
  return decision
}

/** The owner renames the record: a write that grants nobody anything. */
const RENAME = fact('w', 'owner_a', ['PATCH', DOC], 200, LIVE, sending({ title: 'Plan B' }))
const shareOn = (at: StateUniverse): KisFact =>
  fact('g', 'owner_a', ['POST', `${DOC}/shares`], 201, at, sending({ to: 'viewer' }))
const scopeOf = (s: KernelInputSnapshotV1, run: RunAuthority = NO_RUN_AUTHORITY) =>
  grantReadingOf(s, run).refused?.scope
const clean = round({ id: 'p2' })

describe("1. a write between an attempt's own reads", () => {
  const renamed = round({ id: 'p1', beside: [RENAME], rejected: ['intervening_mutation', 'w'] })

  test('TP: spoils that attempt alone, so the clean second one is argued', () => {
    assert.equal(scopeOf(renamed), 'round_readback_window')
    assert.equal(decide([renamed]), 'state_pollution', 'alone, it proves nothing')
    assert.equal(decide([renamed, clean]), 'review:p2')
    assert.equal(decide([renamed, clean], recordedAs('w', 'p1', 'p2')), 'review:p2')
  })

  test('a change of authority or a grant-window exchange the kernel cites is shown beside the later attempt', () => {
    for (const code of [
      'intervening_share_or_grant',
      'grant_window_single_use_redemption',
      'grant_window_token_relay',
      'grant_window_set_cookie',
      'grant_window_write',
    ]) {
      const granted = round({ id: 'p1', beside: [RENAME], rejected: [code, 'w'] })
      assert.equal(scopeOf(granted), undefined, code)
      for (const run of [NO_RUN_AUTHORITY, recordedAs('w', 'p1', 'p2')])
        assert.equal(decide([granted, clean], run, ['w']), 'review:p2', code)
    }
  })

  test('CLEAN: one that cites no exchange taints the later attempt, by its own scope', () => {
    for (const [code, scope] of [
      ['intervening_role_mutation', 'principal_authority'],
      ['grant_window_token_relay', 'grant_window'],
    ] as const) {
      const granted = round({ id: 'p1', beside: [RENAME], rejected: [code, 'nothing'] })
      assert.equal(scopeOf(granted), scope, code)
      for (const run of [NO_RUN_AUTHORITY, recordedAs('w', 'p1', 'p2')])
        assert.equal(decide([granted, clean], run), 'state_pollution', code)
    }
  })

  test('CLEAN: a readback code hides no grant of its round, cited or not', () => {
    const share = shareOn(LIVE)
    for (const [name, polluted] of [
      ['cited', round({ id: 'p1', beside: [share], rejected: ['intervening_mutation', 'g'] })],
      [
        'beside the cited write',
        round({ id: 'p1', beside: [RENAME, share], rejected: ['intervening_mutation', 'w'] }),
      ],
    ] as const) {
      assert.equal(scopeOf(polluted), 'round_readback_window', name)
      // The spoiled attempt proves nothing, yet the reviewer of the other one is shown the grant it recorded.
      assert.equal(decide([polluted, clean], NO_RUN_AUTHORITY, ['g']), 'review:p2', name)
      assert.equal(decide([polluted, clean], recordedAs('g', 'p2', 'w', 'p1'), ['g']), 'review:p2')
      assert.equal(scopeOf(withProvenFlip(polluted, 'g')), 'principal_authority', name)
      assert.equal(decide([withProvenFlip(polluted, 'g'), clean]), 'state_pollution', name)
    }
  })

  test('CLEAN: a readback code hides no authority flip that reached its probe', () => {
    const flip: AuthorityFlip = {
      ...{ persona: 'principal_b', origin: ORIGIN, forkId: CANONICAL_UNIVERSE, path: DOC },
      target: { path: DOC, calls: [], objectKey: DOC, values: null, document: null },
      ...{ reach: 'exact_target', direction: 'granted', event: 'answered 403, then 200' },
      ...{ refusedExchangeId: 'r', servedExchangeId: 'p1', writesBetween: ['role'] },
    }
    const flipped: RunAuthority = {
      ...NO_RUN_AUTHORITY,
      flips: ([probe]) =>
        probe?.exchangeId === 'p1'
          ? { kind: 'flipped', flip, causedBy: ['role'] }
          : { kind: 'none' },
    }
    assert.equal(scopeOf(renamed, flipped), 'principal_authority')
    assert.equal(decide([renamed, clean], flipped), 'state_pollution')
  })
})

describe('2. a grant on another fork behind a later attempt', () => {
  /** The later attempt is polluted by a grant that ran before the clean one and lifted a refusal of its probe. */
  const later = (at: StateUniverse): KernelInputSnapshotV1 =>
    withProvenFlip(round({ id: 'p2', at, beside: [shareOn(at)] }), 'g')
  const order = recordedAs('g', 'p1', 'p2')

  test('TP: taints no earlier clean witness of the live target or of another fork', () => {
    for (const at of [LIVE, TWO])
      assert.equal(decide([round({ id: 'p1', at }), later(ONE)], order), 'review:p1')
  })

  test('CLEAN: a grant on the live target, on its own fork or on no attested universe does', () => {
    const own = round({ id: 'p1', at: ONE })
    for (const [first, at] of [
      [round({ id: 'p1' }), LIVE],
      [own, LIVE],
      [own, ONE],
      [round({ id: 'p1' }), { kind: 'unattested' }],
    ] as const)
      assert.equal(decide([first, later(at)], order), 'state_pollution', at.kind)
  })
})

describe('3. what the run already knew before the round (real store)', () => {
  const UUID = '7c9e6679-7425-40de-944b-e07fc1f90ae7'
  const RECORD = `/api/records/${UUID}`
  interface Hit {
    readonly who: string
    readonly request: readonly [method: string, path: string, body?: unknown]
    readonly status: number
    readonly answer: unknown
    readonly forkId: string | null
  }
  const hit = (
    who: string,
    request: Hit['request'],
    [status, answer]: readonly [number, unknown],
    forkId: string | null = CANONICAL_UNIVERSE,
  ): Hit => ({ who, request, status, answer, forkId })

  const LISTED = hit('owner_a', ['GET', '/api/records'], [200, [{ id: UUID }]])
  /** A share on fork 1 echoes the record's id; the probe reads that record on fork 2. */
  const ROUND = [
    hit('owner_a', ['POST', '/api/shares', { to: 'viewer' }], [201, { record: UUID }], 'fork-1'),
    hit('principal_b', ['GET', RECORD], [200, { title: 'Plan' }], 'fork-2'),
  ]

  /** What pollutes the probe of the run that recorded `hits`, whose last two are `ROUND`. */
  async function pollutionIn(
    t: TestContext,
    hits: readonly Hit[],
    damage: (storage: Store, ids: readonly string[]) => void = () => undefined,
    custody: Pick<KernelInputSnapshotV1, 'runGrantCustody'> = {},
  ): Promise<string | null> {
    const env = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' })
    const dir = mkdtempSync(join(tmpdir(), 'kovo-pollution-scope-'))
    const storage = new Store(dir)
    t.after(() => {
      storage.close()
      rmSync(dir, { recursive: true, force: true })
      env[Symbol.dispose]()
    })
    const { run } = await setupApprovedRun(storage, { seeds: [ORIGIN] })
    const worker = storage.makeWorker(
      run,
      'investigation',
      run.candidates[0]!,
      'Explore',
      'Explore',
    )
    for (const { who, request, status, answer } of hits) {
      const [method, pathAndQuery, sent] = request
      const text = sent === undefined ? null : JSON.stringify(sent)
      recordWireExchange(storage, {
        ...{ run, assignmentId: worker.id, secrets: [] },
        exchange: {
          ...{ origin: ORIGIN, method, pathAndQuery, personaHandle: who, status },
          reqHeaders: sentHeadersOf(JSON_TYPE),
          respHeaders: brokerHeaderFields(JSON_TYPE),
          ...{ mediaType: 'application/json', body: JSON.stringify(answer), bodyTruncated: false },
          reqBody:
            text === null ? null : { text, truncated: false, wireBytes: Buffer.byteLength(text) },
        },
      })
    }
    const ids = storage.findingsRepo.listRunBrokerOriginRows(run.id).map(r => r.id)
    const place = storage.client.prepare('UPDATE broker_exchanges SET fork_id = ? WHERE id = ?')
    hits.forEach((h, i) => place.run(h.forkId, ids[i]!))
    damage(storage, ids)
    const evidence = evidenceOf({ storage }, run.id)
    const [grant, probe] = ids.slice(-2).map(id => evidence.readExchange(id)!)
    assert.ok(grant && probe)
    const base = round({ id: probe.exchangeId, beside: [grant] })
    const snapshot = { ...base, ...custody, facts: [probe, grant] }
    const pollution = grantFactOf(snapshot, evidence.authority)
    evidence.release()
    return pollution?.code ?? null
  }

  test('TP: an id the live target listed in an earlier round came from no fork', async t => {
    assert.equal(await pollutionIn(t, ROUND), SEALED_GRANT_BEFORE_PROBE, 'nothing listed it')
    assert.equal(await pollutionIn(t, [LISTED, ...ROUND]), null)
    const onOwnFork = { ...LISTED, forkId: 'fork-2' }
    assert.equal(await pollutionIn(t, [onOwnFork, ...ROUND]), null, "the read's own fork")
  })

  test('CLEAN: an id that a request carried in first, or that only another fork listed', async t => {
    const stored = hit('owner_a', ['POST', '/api/notes', { ref: UUID }], [201, { ok: true }])
    for (const [name, before] of [
      ['carried in', [stored, LISTED]],
      ['another fork', [{ ...LISTED, forkId: 'fork-3' }]],
    ] as const)
      assert.equal(await pollutionIn(t, [...before, ...ROUND]), SEALED_GRANT_BEFORE_PROBE, name)
  })

  test('CLEAN: a run with an exchange nobody can read or place vouches for nothing', async t => {
    const other = hit('owner_a', ['POST', '/api/notes', { ref: UUID }], [201, { ok: true }])
    const unplaced = [{ ...other, forkId: null }, LISTED, ...ROUND]
    assert.equal(await pollutionIn(t, unplaced), SEALED_GRANT_BEFORE_PROBE, 'unattested')
    const lost = await pollutionIn(t, [other, LISTED, ...ROUND], (storage, ids) =>
      storage.client
        .prepare("UPDATE broker_exchanges SET req_body_artifact_id = 'gone' WHERE id = ?")
        .run(ids[0]!),
    )
    assert.equal(lost, SEALED_GRANT_BEFORE_PROBE, 'unreadable')
  })

  test("TP: a provisioned principal's email, sealed in the capsule's own custody", async t => {
    const EMAIL = 'member.one+qa7@app-a.test'
    const invited = [
      hit('owner_a', ['POST', '/api/shares', { to: 'viewer' }], [201, { member: EMAIL }], 'fork-1'),
      hit(
        'principal_b',
        ['GET', `/api/users?email=${encodeURIComponent(EMAIL)}`],
        [200, { id: 3 }],
        'fork-2',
      ),
    ]
    const custodyOf = (email: string): Pick<KernelInputSnapshotV1, 'runGrantCustody'> => ({
      runGrantCustody: {
        wireAuthCustody: { kind: 'unattested', reason: 'host_unattested' },
        proberIdentity: { kind: 'unattested', persona: 'principal_b', reason: 'host_unattested' },
        personaIdentities: [{ kind: 'attested', persona: 'member_1', identities: [email] }],
      },
    })
    assert.equal(await pollutionIn(t, invited, undefined, custodyOf(EMAIL)), null)
    const someoneElse = custodyOf('other.two+qa8@app-a.test')
    assert.equal(await pollutionIn(t, invited, undefined, someoneElse), SEALED_GRANT_BEFORE_PROBE)
  })
})

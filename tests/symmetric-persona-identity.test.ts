/**
 * Rung 1 (hermetic, `$0`): the Tier 2 reviewer is shown who every recorded persona is, not the probe's actor alone.
 *   1. each authenticated snapshot family seals every persona's host-attested identities, live over loopback forks;
 *   2. the plane reads back whole, is withheld one persona at a time, and a malformed one refuses its capsule;
 *   3. a read addressed by a query, or by the persona's own id, is shown with its query; another object's never is;
 *   4. a run-wide `prior` log is cut before any identity read of the claim check;
 *   5. an early conviction is argued again when an identity read changes, never for one more refusal.
 */
import assert from 'node:assert/strict'
import { describe, test, type TestContext } from 'node:test'
import { SPAN_CLAIM_REQUEST_MAX_BYTES } from '../src/server/core/budgets/run-safety-budgets-llm.ts'
import { CANONICAL_UNIVERSE } from '../src/server/core/ids/exchange-universe.ts'
import type { LiveRunSessionClose } from '../src/server/engine/live-adapters.ts'
import { siblingFactIndexOf } from '../src/server/orchestration/judged-observed-denials.ts'
import { closeRunSession } from '../src/server/orchestration/run-session-close.ts'
import { createStreamingTier2Coordinator } from '../src/server/orchestration/streaming-tier2-coordinator.ts'
import { decodedWireOf, type RunWireSummary } from '../src/server/verify/leads/run-wire-rows.ts'
import {
  defenseCaseDocOf,
  shownDenialKeysOf,
} from '../src/server/verify/policy-corroboration/case-file.ts'
import { hostDrawOf } from '../src/server/verify/policy-corroboration/host-draw.ts'
import { recordedPrincipalIdsOf } from '../src/server/verify/policy-corroboration/prober-recipient.ts'
import {
  spanClaimProbeOf,
  SPAN_CLAIM_SYSTEM_PROMPT,
  type SpanClaimProbe,
} from '../src/server/verify/policy-corroboration/span-claim-check.ts'
import { fitProbe } from '../src/server/verify/policy-corroboration/span-claim-probe-fit.ts'
import { authorityFlipReader } from '../src/server/verify/policy-corroboration/authority-flips.ts'
import {
  decodeCustodyPlane,
  sanitizeCustodyPlane,
  type KisRunGrantCustody,
} from '../src/server/verify/replay/kernel-input-custody-codec.ts'
import {
  readKernelInputSnapshot,
  type KernelInputSnapshotV1,
  type KisFact,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { KIS_INLINE_ONLY } from '../src/server/verify/replay/kis-v3-store-codec.ts'
import { evaluateSnapshot } from '../src/server/verify/replay/kis-evaluate-snapshot.ts'
import { captureHostGapSnapshot } from '../src/server/verify/replay/kis-host-gap-capsule.ts'
import {
  crossScript,
  ONE_WORKSPACE,
  proveOnForks,
  readScript,
  TWO_WORKSPACES,
  useAuthzLoopbackHost,
} from './helpers/authz-core-loopback.ts'
import { closeScan, stripped, type RecordedHit } from './helpers/close-scan.ts'
import { backendOf, CONVICTS, scripted } from './helpers/post-loop-close.ts'
import { LIST, ORIGIN as SCAN_ORIGIN, PERSONAS } from './helpers/review-lead-premise-fixture.ts'

useAuthzLoopbackHost()

const SEALED = 'coding_prove.run_grant_isolation.persona_identities_sealed'

describe('1. every authenticated family seals every persona', () => {
  const rounds = [
    {
      ...{ family: 'authz_effect', oracle: 'cross_tenant_read' },
      ...{ tenants: TWO_WORKSPACES, script: crossScript(true), guard: 'raw_path' as const },
    },
    {
      ...{ family: 'wire_rbac', oracle: 'intra_tenant_rbac' },
      ...{ tenants: ONE_WORKSPACE, script: readScript(true), guard: 'raw_path' as const },
    },
    {
      ...{ family: 'host_gap', oracle: 'cross_tenant_read' },
      ...{ tenants: TWO_WORKSPACES, script: crossScript(true), guard: 'none' as const },
    },
  ] as const
  for (const { family, ...round } of rounds)
    test(`TP ${family}: the owner is attested beside the actor, and the verdict replays`, async () => {
      const { rows, counters, why } = await proveOnForks(round)
      const capsules = rows
        .map(r => r.snapshot)
        .filter(s => (family === 'host_gap' ? s.custody === family : s.oracle === family))
      assert.ok(capsules.length > 0, why)
      assert.ok((counters[SEALED] ?? 0) > 0, why)
      for (const s of capsules) {
        assert.deepEqual(s.runGrantCustody?.personaIdentities, [
          { kind: 'attested', persona: 'mia', identities: ['usr_mia_41c7'] },
          { kind: 'attested', persona: 'olga', identities: ['usr_olga_41c7'] },
        ])
        assert.equal(s.runGrantCustody.proberIdentity.persona, 'mia')
        if (family !== 'host_gap') assert.deepEqual(evaluateSnapshot(s), s.verdict, why)
      }
    })
})

const ORIGIN = 'https://app-a.test'
const ACTOR = 'principal_b'
const OWNER = 'principal_a'
const OWNER_ID = '0b7c1d9e-1111-4222-8333-444455556666'
const OWNER_MAIL = 'alice@app-a.test'
const ACTOR_MAIL = 'bob@app-a.test'
const PLANE: KisRunGrantCustody = {
  wireAuthCustody: { kind: 'unattested', reason: 'no_persona_vault_binding_recorded' },
  proberIdentity: { kind: 'attested', persona: ACTOR, identities: [ACTOR_MAIL] },
  personaIdentities: [
    { kind: 'attested', persona: OWNER, identities: ['3', OWNER_ID, OWNER_MAIL] },
    { kind: 'attested', persona: ACTOR, identities: [ACTOR_MAIL] },
  ],
}

interface Hit {
  readonly who: string
  readonly path: string
  readonly body: unknown
}

const factOf = ({ who, path, body }: Hit, exchangeId: string, seq: number | null): KisFact => {
  const { pathname, searchParams } = new URL(path, ORIGIN)
  return {
    ...{ exchangeId, seq, origin: ORIGIN, method: 'GET', path: pathname, status: 200 },
    ...(searchParams.size > 0 ? { query: Object.fromEntries(searchParams) } : {}),
    ...{ actorPersona: who, actorTenant: 'tenant-a', responseHeaders: {} },
    ...{ responseBody: JSON.stringify(body), stateUniverse: { kind: 'canonical' } },
  }
}

const PROBE: Hit = { who: ACTOR, path: '/records/5', body: { id: 5, userId: OWNER_ID } }

const capsuleOf = (
  plane: KisRunGrantCustody | undefined = PLANE,
  probe = PROBE,
): KernelInputSnapshotV1 => ({
  ...{ schemaVersion: 1, oracle: 'authz_effect', opId: null, outcome: 'rejected' },
  ...{ reasonCode: null, failedStage: null, policyPremise: null, canaries: [] },
  facts: [factOf(probe, 'p', 1)],
  personas: [ACTOR, OWNER].map(handle => ({ handle, tenantRef: 'tenant-a', role: null })),
  claims: { probe: 'p', anonControls: [], controls: [], transcript: null },
  verdict: { confirmed: false, reasonCode: null, rejectedBy: null, reason: 'r' },
  ...(plane ? { runGrantCustody: plane } : {}),
})

/** What the reviewers are shown of `hits` beside the probe, through the production index. */
function shownOf(hits: readonly Hit[], snapshot = capsuleOf()) {
  const facts = new Map(hits.map((h, i) => [`x${i}`, factOf(h, `x${i}`, null)]))
  const hydrated: string[] = []
  const rows = hits.map((h, wireSeq): RunWireSummary => {
    const row = {
      ...{ origin: ORIGIN, method: 'GET', pathAndQuery: h.path, status: 200 },
      ...{ personaHandle: h.who, requestHeaders: {}, requestBody: undefined },
      ...{ responseHeaders: {}, responseBody: JSON.stringify(h.body) },
    }
    const wire = decodedWireOf(row)
    assert.ok(wire !== null)
    const at = { id: `x${wireSeq}`, wireSeq, forkId: CANONICAL_UNIVERSE, finalOrigin: null }
    return { ...wire, ...at, ...row }
  })
  const lead = { origin: ORIGIN, method: 'GET', pathTemplate: '/records/{id}' }
  const observedDenials = siblingFactIndexOf({
    ...{ rows, routes: [], flips: authorityFlipReader(rows) },
    personas: new Map([ACTOR, OWNER].map(handle => [handle, { tenantRef: 'tenant-a' }])),
    identities: new Map([
      [OWNER, [OWNER_ID, OWNER_MAIL]],
      [ACTOR, [ACTOR_MAIL]],
    ]),
    readExchange: id => {
      hydrated.push(id)
      return facts.get(id) ?? null
    },
  })(lead)
  const input = { lead, snapshot, observedDenials }
  const draw = hostDrawOf({ kind: 'seeded', seed: 5 })
  const doc = defenseCaseDocOf({ ...input, secrets: [], draw })
  return {
    ...{ doc, hydrated, keys: shownDenialKeysOf(input) },
    actor: doc.actorIdentity.map(r => r.operation).toSorted(),
    owner: doc.ownerIdentity.map(r => r.operation).toSorted(),
  }
}

describe('2. the sealed plane', () => {
  const read = (plane: unknown) => decodeCustodyPlane({ runGrantCustody: plane })
  const byHandle = { ...PLANE, personaIdentities: PLANE.personaIdentities!.toReversed() }

  test('it reads back in canonical order, and a legacy plane without identities stays without', () => {
    const [first, second] = PLANE.personaIdentities!
    for (const order of [
      [first, second],
      [second, first],
    ]) {
      const got = read({ ...PLANE, personaIdentities: order })
      assert.ok(got.kind === 'recorded')
      assert.deepEqual(
        got.plane.personaIdentities?.map(p => p.persona),
        [OWNER, ACTOR],
      )
      assert.ok(!('personaIdentities' in got.identity), 'no kernel value carries them')
    }
    const { personaIdentities: _none, ...legacy } = byHandle
    const got = read(legacy)
    assert.ok(got.kind === 'recorded')
    assert.deepEqual(got.plane, legacy)
  })

  test('CLEAN: a malformed identity list refuses the plane', () => {
    const [entry] = PLANE.personaIdentities!
    for (const bad of ['x', [entry, entry], [{ ...entry, persona: '' }], [{ kind: 'attested' }]])
      assert.equal(read({ ...PLANE, personaIdentities: bad }).kind, 'malformed')
  })

  test('a value the sanitizer rewrites withholds that persona alone, reason kept', () => {
    const str = (v: string): string => (v === OWNER_MAIL ? '[redacted]' : v)
    const clean = sanitizeCustodyPlane(PLANE, str, v => v)
    assert.deepEqual(clean.personaIdentities, [
      { kind: 'unattested', persona: OWNER, reason: 'identity_redacted' },
      PLANE.personaIdentities![1],
    ])
    assert.deepEqual(clean.proberIdentity, PLANE.proberIdentity)
    const got = read(clean)
    assert.ok(got.kind === 'recorded')
    assert.deepEqual(got.plane, clean)
  })

  test('a host gap reads back with its plane, without one, and never with a malformed one', () => {
    const { oracle, facts, claims, canaries } = capsuleOf()
    const round = {
      oracle,
      facts,
      claims,
      canaries,
      reasonCode: 'r',
      reason: 'r',
      missingFact: null,
    }
    const gap = captureHostGapSnapshot(round, {
      runGrantCustody: {
        vault: { kind: 'unattested', reason: 'fact_log_unbound' },
        identity: { kind: 'unattested', persona: ACTOR },
      },
      personaIdentities: new Map([[OWNER, [OWNER_MAIL]]]),
    })
    const back = (s: object) => readKernelInputSnapshot(JSON.stringify(s), KIS_INLINE_ONLY)
    const got = back(gap)
    assert.ok(got.ok)
    assert.deepEqual(got.snapshot.runGrantCustody, gap.runGrantCustody)
    assert.equal(back(captureHostGapSnapshot(round)).ok, true)
    assert.equal(back({ ...gap, runGrantCustody: { proberIdentity: 7 } }).ok, false)
  })
})

describe('3. self reads of every persona', () => {
  const profile = (who: string, id: unknown, mail: string, path: string): Hit => ({
    ...{ who, path },
    body: { id, email: mail, role: `${who}-rank` },
  })

  test('TP: a profile read with a query is shown to both readers with its query', () => {
    const at = '/me?include=role&view=full'
    const hits = [profile(OWNER, OWNER_ID, OWNER_MAIL, at), profile(ACTOR, 'u-2', ACTOR_MAIL, at)]
    const { doc, actor, owner, keys } = shownOf(hits)
    assert.deepEqual([actor, owner], [[`GET ${at}`], [`GET ${at}`]])
    assert.deepEqual(spanClaimProbeOf(doc)?.ownerIdentity, doc.ownerIdentity)
    assert.equal(keys.filter(k => k.startsWith(`GET ${at} identity `)).length, 2)
  })

  test('TP: two queries of one path are two reads, and one query in another order is one', () => {
    const paths = ['/me?a=x&b=y', '/me?b=y&a=x', '/me?a=x']
    const { actor } = shownOf(paths.map(path => profile(ACTOR, 'u-2', ACTOR_MAIL, path)))
    assert.deepEqual(actor, ['GET /me?a=x', 'GET /me?a=x&b=y'])
  })

  test('TP: an owner whose handle its record never states is known by its sealed login', () => {
    const hits = [profile(OWNER, OWNER_ID, OWNER_MAIL, '/me')]
    assert.deepEqual(shownOf(hits).owner, ['GET /me'])
    const { personaIdentities: _none, ...actorOnly } = PLANE
    assert.deepEqual(shownOf(hits, capsuleOf(actorOnly)).owner, [], 'nothing else attests it')
  })

  test('TP: a read of its own id is shown, by an attested id or one its profile states', () => {
    assert.deepEqual(shownOf([profile(OWNER, OWNER_ID, OWNER_MAIL, `/users/${OWNER_ID}`)]).owner, [
      `GET /users/${OWNER_ID}`,
    ])
    const serial = [
      profile(ACTOR, 42, ACTOR_MAIL, '/me'),
      profile(ACTOR, 42, ACTOR_MAIL, '/users/42'),
    ]
    assert.deepEqual(shownOf(serial).actor, ['GET /me', 'GET /users/42'])
    const [, alone] = serial
    const unproved = shownOf([alone!])
    assert.deepEqual(unproved.actor, [], 'a serial id needs a read that names no object')
    assert.deepEqual(unproved.hydrated, [], 'and its body is never read')
  })

  test('CLEAN: another object, a shared answer and a query naming an id show nobody', () => {
    const mine = profile(ACTOR, 'u-2', ACTOR_MAIL, '/me')
    const cases: readonly (readonly [string, readonly Hit[]])[] = [
      [
        'an order with a nested mailbox',
        [{ who: ACTOR, path: '/orders/42', body: { id: 42, buyer: { email: ACTOR_MAIL } } }],
      ],
      [
        'a nested record beside a query',
        [{ who: ACTOR, path: '/search?q=plan', body: { hit: { id: 9, email: ACTOR_MAIL } } }],
      ],
      [
        'the owner record served to the actor',
        [profile(ACTOR, OWNER_ID, OWNER_MAIL, `/users/${OWNER_ID}`)],
      ],
      [
        'one answer for everyone',
        [ACTOR, OWNER].map(who => ({
          ...{ who, path: '/settings?view=all', body: { contact: ACTOR_MAIL } },
        })),
      ],
      ['a query naming an id', [profile(ACTOR, 7, ACTOR_MAIL, '/profile?user=7')]],
    ]
    for (const [name, hits] of cases)
      assert.deepEqual(shownOf([mine, ...hits]).actor, ['GET /me'], name)
  })

  test('principal ids: a count is no id, and a shared record names nobody', () => {
    const idsOf = (...hits: readonly Hit[]): readonly string[] => [
      ...recordedPrincipalIdsOf(
        capsuleOf(),
        hits.map((h, i) => factOf(h, `x${i}`, null)),
      ).get(OWNER)!,
    ]
    // The owner's own `sub` is `3` too: a bare number names nobody.
    assert.deepEqual(idsOf({ who: OWNER, path: '/stats', body: { id: 3, total: 7 } }), [])
    assert.deepEqual(idsOf({ who: OWNER, path: '/stats?view=all', body: { id: 3, total: 7 } }), [])
    const own = profile(OWNER, OWNER_ID, OWNER_MAIL, `/users/${OWNER_ID}`)
    assert.deepEqual(idsOf(own), [OWNER_ID])
    assert.deepEqual(idsOf(own, { ...own, who: ACTOR }), [])
    assert.deepEqual(idsOf(profile(OWNER, 1, OWNER_MAIL, '/me?include=role')), ['1'])
    assert.deepEqual(idsOf(profile(OWNER, 'plan-b', OWNER_MAIL, '/items?slug=plan-b')), [])
  })
})

describe('4. the claim check keeps who a party is', () => {
  const at = '/me?include=role'
  const { doc } = shownOf([
    { who: OWNER, path: at, body: { id: OWNER_ID, email: OWNER_MAIL, role: 'admin' } },
    { who: ACTOR, path: at, body: { id: 'u-2', email: ACTOR_MAIL, role: 'member' } },
  ])
  const base = spanClaimProbeOf(doc)!
  const [step] = base.timeline
  const text = (chars: number) => ({ kind: 'full', text: 'z'.repeat(chars) }) as const
  const { same_as_top_level_probe: _own, ...row } = step as Extract<
    SpanClaimProbe['timeline'][number],
    { readonly same_as_top_level_probe: true }
  >
  const sent = { request: { kind: 'none' }, responseContentType: null } as const
  const prior = { ...row, ...sent, slot: 'prior' } as const
  const withPrior = (probe: SpanClaimProbe, chars: number): SpanClaimProbe => ({
    ...probe,
    timeline: [...probe.timeline, { ...prior, response: text(chars) }],
  })
  const fitted = (probe: SpanClaimProbe) => {
    const fit = fitProbe(probe, 0, [], 'standard')
    assert.ok(fit.kind === 'bodies_cut')
    return { notice: fit.notice.join(' '), shown: JSON.parse(fit.json) as SpanClaimProbe }
  }

  test('TP: a giant prior log is cut, both identity reads are whole', () => {
    assert.ok(base.actorIdentity.length === 1 && base.ownerIdentity.length === 1)
    const { shown, notice } = fitted(withPrior(base, 2 * SPAN_CLAIM_REQUEST_MAX_BYTES))
    assert.deepEqual(shown.actorIdentity, base.actorIdentity)
    assert.deepEqual(shown.ownerIdentity, base.ownerIdentity)
    const log = shown.timeline.at(-1)!
    assert.ok('response' in log && log.response.kind === 'cut' && log.response.text.length > 0)
    assert.ok(notice.includes('characters of each recorded body.'), notice)
  })

  test('a giant identity read is cut without shortening the probe own exchange', () => {
    const [read] = base.actorIdentity
    const huge = { ...read!, response: text(2 * SPAN_CLAIM_REQUEST_MAX_BYTES) }
    const identity = fitted(withPrior({ ...base, actorIdentity: [huge] }, 10))
    assert.equal(identity.shown.actorIdentity[0]?.response.kind, 'cut')
    assert.deepEqual(identity.shown.response, base.response)
    const all = fitted({ ...base, response: huge.response })
    assert.equal(all.shown.response.kind, 'cut')
  })

  test('the check is told that an identity read alone never exposes auth material', () => {
    const prompt = SPAN_CLAIM_SYSTEM_PROMPT
    assert.ok(
      prompt
        .replace(/\s+/g, ' ')
        .includes(
          "that only an actorIdentity, ownerIdentity or slot=setup body holds the datum while the probe's own exchange neither exposes nor changes it",
        ),
    )
  })
})

describe('5. an early conviction and what the run recorded after it', () => {
  const DONE: LiveRunSessionClose = {
    ...{ workerStatus: 'complete', workerOutcome: 'done', partialReport: true },
    ...{ runStatus: 'complete', threatModel: null, sweep: null, turnsUsed: 1 },
  }
  const me = (forkId: string, role: string): RecordedHit => ({
    ...{ who: 'member_a', status: 200, method: 'GET', path: '/api/me', forkId },
    response: JSON.stringify({ login: 'member_a', role }),
  })
  const list = (who: string, status: number): RecordedHit => ({
    ...{ who, status, method: 'GET', path: LIST },
    response: status === 200 ? '{"keys":[]}' : '{"error":"forbidden"}',
  })

  /** How often the case was argued, when `later` is recorded after its early conviction; and its last case file. */
  async function argued(t: TestContext, later: readonly RecordedHit[]) {
    const s = await closeScan(t)
    const edges = { backend: backendOf(() => ''), profiles: [] }
    const routes = [
      ['GET', '/api/orgs/{orgId}/api-keys'],
      ['POST', '/api/orgs/{orgId}/api-keys/rotate'],
    ].map(([method, pathTemplate]) => ({
      ...{ origin: SCAN_ORIGIN, method: method!, pathTemplate: pathTemplate! },
      routeKey: `${method} ${pathTemplate}`,
    }))
    const session = Object.assign(s.open('ahead', undefined, edges), {
      ...{ routes, personas: PERSONAS },
    })
    const files: string[] = []
    const first = Promise.withResolvers<void>()
    const reviewer = scripted(async brief => {
      files.push(brief.caseFile)
      first.resolve()
      return CONVICTS
    })
    s.record([me('f2', 'viewer')])
    const stream = createStreamingTier2Coordinator(session, reviewer)
    t.after(() => stream.dispose())
    stream.start()
    s.seal(stripped())
    await first.promise
    // The early answer is settled before anything else is recorded.
    await new Promise(resolve => setTimeout(resolve, 50))
    s.record(later)
    await closeRunSession(
      ...([session, DONE, () => undefined, null] as const),
      (_s, reviewed, parent, released) => stream.drainAndFinalize(reviewed, parent, released),
    )
    assert.equal(s.storage.listPolicyCorroboratedAssessmentsForRun(s.runId).length, 1)
    return { times: files.length, last: files.at(-1)! }
  }

  test('TP: the same request read closer to the probe replaces the one shown: argued again', async t => {
    const { times, last } = await argued(t, [me(CANONICAL_UNIVERSE, 'admin')])
    assert.equal(times, 2)
    assert.ok(last.includes('admin') && !last.includes('viewer'))
  })

  test('CLEAN: a refusal that only corroborates it leaves it standing', async t => {
    assert.equal((await argued(t, [list('member_a', 403), list('owner_a', 200)])).times, 1)
  })
})

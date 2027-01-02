/**
 * Two honest rounds the host used to throw away (rung 1, `<10s`, `$0`, 127.0.0.1 only):
 *   A. another fork's page shows the menu word `crmwrkspcs` (letters nobody can speak, so it may be a token), and the round reads `/api/crmwrkspcs/config`. The word is
 *      spelled out by the declared route, so the page leaked no token. Only a `declared` route says so;
 *   B. the owner writes one value, then the prober writes a host-minted one, and the owner reads the minted one back.
 *      Nobody else sent it, so the owner's earlier write does not explain it.
 * Each case ships its clean twins: whatever may be a leaked token, or another writer's change, still vetoes.
 */
import assert from 'node:assert/strict'
import { describe, test, type TestContext } from 'node:test'
import type { AttorneyInvocation } from '../src/server/verify/policy-corroboration/attorney-runner.ts'
import {
  declaredRouteReaderOf,
  type HeldRoute,
} from '../src/server/verify/policy-corroboration/declared-route-words.ts'
import {
  mayHaveReached,
  type StateUniverse,
} from '../src/server/verify/policy-corroboration/fork-universe-scope.ts'
import { readbackDeltaOf } from '../src/server/verify/policy-corroboration/readback-delta.ts'
import {
  NO_RUN_AUTHORITY,
  SEALED_GRANT_BEFORE_PROBE,
} from '../src/server/verify/policy-corroboration/state-pollution.ts'
import { thinWireEffectOf } from '../src/server/verify/policy-corroboration/thin-wire-effect.ts'
import type {
  KernelInputSnapshotV1,
  KisCanary,
  KisFact,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { grantFactOf } from './helpers/earlier-grants.ts'
import { exportSnapshotOf } from './fixtures/c111-open-by-design/timestamped-export-twin.ts'
import { closeScan, type RecordedHit } from './helpers/close-scan.ts'
import { ORIGIN } from './helpers/review-lead-premise-fixture.ts'
import { WIRE_ONLY } from './helpers/review-offer.ts'
import {
  loopbackKisCapture,
  loopbackProveHost,
  startJsonFixture,
  type FixtureReply,
  type LoopbackPersona,
} from './helpers/universal-prove-loopback.ts'
import type { ApprovedRunPersona } from './v4-tier-helpers.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const fact = (
  exchangeId: string,
  who: string | null,
  method: string,
  path: string,
  status: number,
  over: Partial<KisFact> = {},
): KisFact => ({
  ...{ exchangeId, seq: null, origin: ORIGIN, method, path, status, requestHeaders: {} },
  ...{ actorPersona: who, actorTenant: who === null ? null : 'org-a', isAnonymous: who === null },
  ...over,
})
const answering = (body: unknown): Partial<KisFact> => ({
  responseBody: JSON.stringify(body),
  responseJson: body,
})

const CONFIG = '/api/crmwrkspcs/config'
const route = (
  pathTemplate: string,
  provenance: HeldRoute['provenance'] = 'declared',
  over: Partial<HeldRoute> = {},
): HeldRoute => ({ origin: ORIGIN, method: 'GET', pathTemplate, provenance, ...over })

describe('A. a word the declared route spells out is no token', () => {
  const [A, B] = ['fork-a', 'fork-b'].map((forkId): StateUniverse => ({
    kind: 'fork',
    forkId,
  })) as [StateUniverse, StateUniverse]
  /** Whether a grant on fork A whose answer shows `shown` may have reached a read on fork B. */
  const crosses = (
    routes: readonly HeldRoute[],
    path: string,
    shown = 'crmwrkspcs',
    read: Partial<KisFact> = {},
  ): boolean =>
    mayHaveReached(
      fact('g', 'owner', 'POST', '/api/grants', 201, {
        ...answering({ nav: [shown] }),
        stateUniverse: A,
      }),
      [fact('r', 'member', 'GET', path, 200, { stateUniverse: B, ...read })],
      declaredRouteReaderOf(routes),
    )

  test('TP: the menu word on a literal segment of the one declared route', () => {
    assert.equal(crosses([route(CONFIG)], CONFIG), false)
    assert.equal(crosses([route('/api/crmwrkspcs/{id}')], '/api/crmwrkspcs/7'), false)
    assert.equal(crosses([route('/api/crmwrkspcs')], '/api/crmwrkspcs?page=2'), false)
    // The most literal route wins, as in any router.
    assert.equal(
      crosses([route('/api/{kind}'), route('/api/crmwrkspcs')], '/api/crmwrkspcs'),
      false,
    )
  })

  test('TP: a long spoken word is no token, whether or not a route declares it', () => {
    for (const path of ['/api/workspaces/config', '/join/workspaces', '/api/x?invite=workspaces'])
      assert.equal(crosses([], path, 'workspaces'), false, path)
  })

  test('CLEAN: the same word in a parameter, the query, the body or a header', () => {
    const routes = [route('/api/crmwrkspcs/{id}'), route('/join/{token}')]
    const at = '/api/crmwrkspcs/7'
    assert.equal(crosses(routes, at), false, 'the twin that presents it nowhere else')
    assert.equal(crosses(routes, '/join/crmwrkspcs'), true, 'a parameter')
    assert.equal(crosses(routes, '/api/crmwrkspcs/crmwrkspcs'), true, 'a literal and a parameter')
    assert.equal(crosses(routes, `${at}?invite=crmwrkspcs`), true, 'the query of the path')
    for (const [name, read] of [
      ['query', { query: { invite: 'crmwrkspcs' } }],
      ['header', { requestHeaders: { 'x-invite': 'crmwrkspcs' } }],
      [
        'body',
        {
          requestHeaders: { 'content-type': 'application/json' },
          requestBody: '{"invite":"crmwrkspcs"}',
        },
      ],
    ] as const)
      assert.equal(crosses(routes, at, 'crmwrkspcs', read), true, name)
  })

  test('CLEAN: a route that is not declared, does not match, or ties with another', () => {
    for (const [name, routes] of [
      ['none', []],
      ['captured', [route(CONFIG, 'captured')]],
      ['placeholder', [route(CONFIG, 'placeholder')]],
      ['another path', [route('/api/crmwrkspcs')]],
      ['another method', [route(CONFIG, 'declared', { method: 'PUT' })]],
      ['another origin', [route(CONFIG, 'declared', { origin: 'https://app-b.test' })]],
      ['a tie', [route('/api/crmwrkspcs/{tab}'), route('/api/{kind}/config')]],
    ] as const)
      assert.equal(crosses(routes, CONFIG), true, name)
  })

  test('CLEAN: a token in a parameter, a letters-only one included', () => {
    const routes = [route('/join/{token}'), route('/join/xkqvbmzt', 'captured')]
    for (const token of ['xkqvbmzt', 'ZQ81', '9f1c2d3e4b5a69788796a5b4c3d2e1f0'])
      assert.equal(crosses(routes, `/join/${token}`, token), true, token)
    // A dot segment never shifts a parameter under a literal.
    assert.equal(crosses([route('/api/{x}/crmwrkspcs')], '/api/../crmwrkspcs'), true)
  })

  test('statePollutionOf reads the routes off the run authority', () => {
    const at = { stateUniverse: B }
    const doc = '/api/crmwrkspcs/7'
    const snapshot = {
      ...exportSnapshotOf(
        [
          fact('p', 'member', 'GET', doc, 200, { ...at, ...answering({ id: 7 }) }),
          fact('g', 'owner', 'POST', '/api/shares', 201, {
            ...{ stateUniverse: A, requestBody: { doc: 7, to: 'member' } },
            ...answering({ ok: true, nav: ['crmwrkspcs'] }),
          }),
        ],
        'p',
      ),
    }
    const codeUnder = (routes: readonly HeldRoute[]) =>
      grantFactOf(snapshot, {
        ...NO_RUN_AUTHORITY,
        declaredRoute: declaredRouteReaderOf(routes),
      })?.code ?? null
    assert.equal(codeUnder([route('/api/crmwrkspcs/{id}')]), null)
    assert.equal(codeUnder([route('/api/crmwrkspcs/{id}', 'captured')]), SEALED_GRANT_BEFORE_PROBE)
    assert.equal(codeUnder([]), SEALED_GRANT_BEFORE_PROBE)
  })

  const persona = (handle: string, privilege: 'member' | 'admin'): ApprovedRunPersona => ({
    ...{ handle, roleLabel: privilege, privilege, tenantRef: 'org-a' },
    ...{ authKind: 'bearer', secret: `synthetic-credential-of-${handle}` },
  })
  const cite = (line: number, role: string) => ({
    ...{ path: 'src/keys.js', startLine: line, endLine: line },
    role,
  })
  const CONVICTION: AttorneyInvocation = {
    kind: 'submitted',
    args: {
      violationCase: 'The handler never checks the role.',
      steelmanDefense: 'A guard may be mounted in front of it.',
      platformGlobalAuthority: 'none',
      executedBranchData: 'tenant_private_or_state_change',
      executedBranchPolicy: 'restricted_or_bypassed',
      restrictionBasis: 'same_entity_read_restricted',
      requirementBasis: 'executable_production_code',
      label: 'EXPLICIT_RESTRICTION_VIOLATED',
      citations: [cite(1, 'unguarded_path'), cite(2, 'restriction')],
    },
  }
  for (const [name, source, scoped] of [
    ['TP: the production close argues the round under a spec route', 'openapi', 1],
    ['under a route only the wire showed, the write is shown beside it', 'surface_probe', 0],
  ] as const)
    test(name, async t => {
      const s = await closeScan(t, {
        personas: [persona('admin', 'admin'), persona('member_a', 'member')],
      })
      const endpoint = { origin: ORIGIN, method: 'GET', pathTemplate: CONFIG }
      s.storage.upsertEndpoint({ runId: s.runId, ...endpoint, source })
      const billing = JSON.stringify({ plan: 'Enterprise', seats: 48, contact: 'Harbour desk' })
      const steps: readonly RecordedHit[] = [
        {
          ...{ who: 'admin', method: 'PATCH', path: '/api/members/9', forkId: 'fork-a' },
          ...{ request: '{"user":"member_a"}', status: 200 },
          response: '{"ok":true,"nav":["crmwrkspcs"]}',
        },
        ...[
          { who: null, status: 401, response: '{}' },
          { who: 'admin', status: 200, response: billing },
          { who: 'member_a', status: 200, response: billing },
        ].map(h => ({ ...h, method: 'GET', path: CONFIG, forkId: 'fork-b' })),
      ]
      const ids = s.record(steps)
      s.record(
        [
          { who: 'admin', status: 200, response: '{"keys":3}' },
          { who: 'member_a', status: 403, response: '{}' },
        ].map(h => ({ ...h, method: 'GET', path: '/api/admin/keys', forkId: 'fork-b' })),
      )
      const facts = steps.map((h, i) =>
        fact(ids[i]!, h.who, h.method, h.path, h.status, {
          ...answering(JSON.parse(h.response)),
          ...(h.request === undefined ? {} : { requestBody: h.request }),
        }),
      )
      const [grant, anon, control, probe] = ids
      s.seal({
        ...exportSnapshotOf(facts, probe!),
        ...{ oracle: 'access_control', reasonCode: 'missing_role_restriction_premise' },
        claims: {
          ...{ probe: probe!, privilegedControl: control!, anonControls: [anon!], controls: [] },
          ...{ transcript: ids.slice(1), priorRunGrants: [grant!] },
        },
        verdict: { confirmed: false, reasonCode: 'r', rejectedBy: 'r', reason: 'rejected' },
      } as KernelInputSnapshotV1)
      const session = s.open()
      await s.close(session, 'complete', async () => CONVICTION)
      assert.equal(s.storage.listPolicyCorroboratedAssessmentsForRun(s.runId).length, 1)
      assert.equal(session.graph.trace.get('policy.review.pollution_fork_scoped'), scoped)
      const shown = session.graph.trace.get('policy.review.suspected_grants_shown') ?? 0
      assert.equal(shown, 1 - scoped)
    })
})

const PREFS = '/api/profiles/ada/prefs'

describe('B. a mint only the probe sent names its writer', () => {
  const MINT = 'kovo-mut-51c78d20e4aa'
  const mint = (over: Partial<KisCanary> = {}): KisCanary => ({
    ...{ value: MINT, purpose: 'attacker_mutation', ownerPersona: 'bob', ownerTenant: 'org-a' },
    ...{ mintedInExchangeId: null, mintedSeq: null },
    ...over,
  })
  const JSON_TYPE = { 'content-type': 'application/json' }
  const read = (id: string, seq: number, signature: string, over: Partial<KisFact> = {}) =>
    fact(id, 'ada', 'GET', PREFS, 200, { seq, ...answering({ signature }), ...over })
  const put = (
    id: string,
    who: string,
    seq: number,
    signature: string,
    over: Partial<KisFact> = {},
  ): KisFact =>
    fact(id, who, 'PUT', PREFS, 200, {
      ...{ seq, requestHeaders: JSON_TYPE, requestBody: JSON.stringify({ signature }) },
      ...answering({ ok: true }),
      ...over,
    })
  const BEFORE = read('before', 1, 'old')
  const CONTROL = put('ctl', 'ada', 2, 'signed by ada')
  const PROBE = put('p', 'bob', 5, MINT)
  const AFTER = read('after', 9, MINT)
  const round = (facts: readonly KisFact[], canaries: readonly KisCanary[] = [mint()]) => ({
    ...exportSnapshotOf(facts, 'p'),
    canaries,
  })
  const deltaOf = (s: KernelInputSnapshotV1) =>
    readbackDeltaOf(
      s,
      s.facts.find(f => f.exchangeId === 'p')!,
    )

  test('TP: an earlier write of another value does not explain the minted one', () => {
    const s = round([BEFORE, CONTROL, PROBE, AFTER])
    assert.deepEqual(deltaOf(s), ['signature'])
    const settled = thinWireEffectOf(s, WIRE_ONLY)
    assert.equal(settled.kind === 'live_effect' && settled.effect.kind, 'state_delta')
    const bodyless = { requestHeaders: {}, requestBody: undefined }
    const touch = { ...CONTROL, ...bodyless, path: `${PREFS}/touch`, method: 'POST' }
    assert.deepEqual(deltaOf(round([BEFORE, touch, PROBE, AFTER])), ['signature'])
  })

  test('CLEAN: another write that may have caused the change', () => {
    const stamped = (f: KisFact, sentOrder: number, doneOrder: number): KisFact => ({
      ...f,
      ...{ sentOrder, doneOrder },
    })
    const cases: readonly (readonly [string, readonly KisFact[]])[] = [
      ['it sent the same value', [BEFORE, put('ctl', 'ada', 2, MINT), PROBE, AFTER]],
      [
        'it sent the value escaped',
        [
          BEFORE,
          { ...CONTROL, requestBody: `{"signature":"\\u006b${MINT.slice(1)}"}` },
          PROBE,
          AFTER,
        ],
      ],
      [
        'it approves the pending edit after the probe',
        [BEFORE, PROBE, { ...CONTROL, seq: 7, path: `${PREFS}/approve` }, AFTER],
      ],
      [
        'it overlaps the probe',
        [
          stamped(BEFORE, 1, 2),
          stamped(CONTROL, 3, 6),
          stamped(PROBE, 5, 8),
          stamped(AFTER, 9, 10),
        ],
      ],
      ['its order is unknown', [BEFORE, { ...CONTROL, seq: null }, PROBE, AFTER]],
      [
        'it is a flagged grant',
        [BEFORE, { ...CONTROL, isShareOrGrantMutation: true }, PROBE, AFTER],
      ],
      [
        'it is a share route',
        [
          BEFORE,
          {
            ...CONTROL,
            ...{ method: 'POST', path: `${PREFS}/shares`, status: 201 },
            requestBody: '{"to":"bob"}',
          },
          PROBE,
          AFTER,
        ],
      ],
      ['its redirect says no outcome', [BEFORE, { ...CONTROL, status: 302 }, PROBE, AFTER]],
      ['its body is missing', [BEFORE, { ...CONTROL, requestBody: undefined }, PROBE, AFTER]],
      [
        'its body has no one reading',
        [BEFORE, { ...CONTROL, requestBody: '{"signature":"a","signature":"b"}' }, PROBE, AFTER],
      ],
      [
        'its body is masked',
        [BEFORE, { ...CONTROL, requestBody: '{"signature":"[redacted]"}' }, PROBE, AFTER],
      ],
    ]
    for (const [name, facts] of cases) assert.equal(deltaOf(round(facts)), null, name)
  })

  test('CLEAN: any other recorded request carries the mint, or cannot be read', () => {
    const elsewhere = put('x', 'ada', 0, MINT, { path: '/api/drafts' })
    assert.equal(deltaOf(round([elsewhere, BEFORE, CONTROL, PROBE, AFTER])), null)
    const unread = { ...elsewhere, requestBody: undefined }
    assert.equal(deltaOf(round([unread, BEFORE, CONTROL, PROBE, AFTER])), null)
  })

  test("CLEAN: a value that is not the prober's own mutation mint, or was there before", () => {
    const facts = [BEFORE, CONTROL, PROBE, AFTER]
    assert.equal(deltaOf(round(facts, [])), null, 'no mint')
    assert.equal(deltaOf(round(facts, [mint({ purpose: 'victim_seed' })])), null, 'a seed')
    assert.equal(deltaOf(round(facts, [mint({ ownerPersona: 'ada' })])), null, "another's mint")
    const shown = { ...BEFORE, ...answering({ signature: 'old', draft: MINT }) }
    assert.equal(deltaOf(round([shown, CONTROL, PROBE, AFTER])), null, 'shown before')
  })

  test('CLEAN: beside another write, neither a 404 nor a moved leaf is a delta', () => {
    const gone = { ...AFTER, status: 404, ...answering({ error: 'not_found' }) }
    assert.equal(deltaOf(round([BEFORE, CONTROL, PROBE, gone])), null)
    assert.ok(deltaOf(round([BEFORE, PROBE, gone])), 'its twin with no other write')
    const still = read('still', 0, 'old')
    const moved = read('after', 9, 'closed')
    assert.equal(deltaOf(round([still, BEFORE, CONTROL, PROBE, moved])), null)
    assert.ok(deltaOf(round([still, BEFORE, PROBE, moved])), 'its twin with no other write')
  })
})

describe('B. sealed rounds of the real prove host', { concurrency: true }, () => {
  const PERSONAS: readonly LoopbackPersona[] = [
    { handle: 'ada', tenant: 'org-a', role: 'member', token: 'tok-ada-p59-51c7' },
    { handle: 'bob', tenant: 'org-b', role: 'member', token: 'tok-bob-p59-8d20' },
  ]
  /** `ada` plants a document and renames it, then `bob` writes his own mint to it; `ada` reads before and after. */
  async function sealedRound(t: TestContext, twin: 'vulnerable' | 'clean') {
    const docs: { owner: string; title: string }[] = []
    const origin = await startJsonFixture(
      t,
      PERSONAS,
      ({ actor, method, url, json }): FixtureReply => {
        if (actor === null) return [401, { error: 'unauthenticated' }]
        if (method === 'POST' && url.pathname === '/api/docs') {
          docs.push({ owner: actor, title: String(json.title) })
          return [201, { id: docs.length + 40, ...docs.at(-1) }]
        }
        const doc = docs[Number(url.pathname.split('/').at(-1)) - 41]
        if (doc === undefined) return [404, { error: 'not_found' }]
        const isOwner = doc.owner === actor
        if (method === 'GET') return isOwner ? [200, { ...doc }] : [404, { error: 'not_found' }]
        // The clean twin answers alike and drops a write that is not the owner's.
        if (isOwner || twin === 'vulnerable') doc.title = String(json.title)
        return [200, { ok: true }]
      },
    )
    const kis = loopbackKisCapture(t, origin, PERSONAS)
    const { host } = loopbackProveHost(t, origin, PERSONAS, { kernelSnapshots: kis.port })
    const out = await kis.prove(host, {
      oracle: 'cross_tenant_write',
      script: `
        const made = await kovo.control('victimSetup', () =>
          kovo.user('ada').fetch('/api/docs', { method: 'POST', json: { title: kovo.mint('victimCanary') } }));
        const url = '/api/docs/' + (await made.json()).id;
        const put = (who, title) => kovo.user(who).fetch(url, { method: 'PUT', json: { title } });
        await kovo.control('beforeRead', () => kovo.user('ada').fetch(url));
        await kovo.control('privilegedControl', () => put('ada', 'renamed by ada'));
        await kovo.probe(() => put('bob', kovo.mint('mutationCanary')));
        await kovo.control('afterRead', () => kovo.user('ada').fetch(url));
      `,
    })
    assert.equal(out.confirmed, false, JSON.stringify(out))
    assert.deepEqual(kis.failures, [])
    const sealed = kis.rows
      .map(r => kis.read(r))
      .find(s => s?.facts.some(f => f.exchangeId === s.claims.probe && f.actorPersona === 'bob'))
    assert.ok(sealed, `the probe was sealed: ${JSON.stringify(out)}`)
    const probe = sealed.facts.find(f => f.exchangeId === sealed.claims.probe)!
    return readbackDeltaOf(sealed, probe)
  }

  test("TP: the prober's mint on the owner's document after the owner's own rename", async t => {
    assert.deepEqual(await sealedRound(t, 'vulnerable'), ['title'])
  })
  test('CLEAN: a route that drops the write shows the rename alone', async t => {
    assert.equal(await sealedRound(t, 'clean'), null)
  })
})

// @kernel
/**
 * `auth_state_machine` for an attacker with no account. The four custody steps confirm only when broker custody attests
 * each one as credential-free; a hop without custody, one carrying a jar cookie and a named persona are never the
 * anonymous caller. Hand-built custody first, then the real broker, prove host and kernel over loopback HTTP.
 */
import assert from 'node:assert/strict'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import test, { type TestContext } from 'node:test'
import type { WireAuthCustodyPlane } from '../src/server/core/ports/kernel-host-ports.ts'
import { buildEvidenceFactGraph } from '../src/server/kernel/fact-graph/builder.ts'
import type { RawFactExchangeInput } from '../src/server/kernel/fact-graph/types.ts'
import { evaluateAuthStateMachineOracle } from '../src/server/kernel/oracles/auth-state-machine.ts'
import { actingPrincipalOf, actorIsPrincipal } from '../src/server/kernel/support/attested-actor.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'

type Ex = RawFactExchangeInput
const custodyOf = (hmacs: readonly string[], persona: string | null): WireAuthCustodyPlane =>
  ({
    kind: 'projected',
    custody: {
      wireCredentialAtoms: hmacs.map(valueHmac => ({ carrier: 'cookie', name: 'sid', valueHmac })),
      setCookieTransitions: [],
      livenessAblatedAtomHmac: null,
      hostPersonaBinding:
        persona === null
          ? { kind: 'unbound' }
          : { kind: 'persona', personaHandle: persona, atomHmacs: hmacs },
    },
  }) as unknown as WireAuthCustodyPlane

/** Who sent one hop, as the host recorded it. */
const ANON: Partial<Ex> = { actorPersona: 'anonymous', wireAuthCustody: custodyOf([], null) }
const NO_CUSTODY: Partial<Ex> = { actorPersona: 'anonymous' }
const UNPROJECTED: Partial<Ex> = {
  actorPersona: 'anonymous',
  wireAuthCustody: { kind: 'unprojected', reason: 'broker_unprojected' },
}
const UNLABELLED: Partial<Ex> = { actorPersona: null, wireAuthCustody: custodyOf([], null) }
const JAR_COOKIE: Partial<Ex> = {
  actorPersona: 'anonymous',
  wireAuthCustody: custodyOf(['hmac-jar-1'], null),
}
const SENT_HEADER: Partial<Ex> = {
  ...ANON,
  requestHeaders: { authorization: 'Bearer caller-token-5d1f8a2c' },
}
const MALLORY: Partial<Ex> = {
  actorPersona: 'mallory',
  wireAuthCustody: custodyOf(['hmac-mallory'], 'mallory'),
}

const hop = (
  exchangeId: string,
  seq: number,
  [method, pathAndQuery]: readonly [string, string],
  status: number,
  req: unknown,
  res: unknown,
  who: Partial<Ex>,
): Ex => ({
  exchangeId,
  seq,
  origin: 'https://app-a.test',
  method,
  pathAndQuery,
  status,
  requestHeaders: {},
  ...(req === null ? {} : { requestBody: JSON.stringify(req), requestJson: req }),
  responseBody: JSON.stringify(res),
  responseJson: res,
  ...who,
})
const SETTINGS = ['GET', '/api/workspace/settings'] as const
const CLAIM = ['POST', '/api/workspace/claim'] as const
const DENIED = { error: 'forbidden' }
/** Baseline, control, transition, readback, each sent by its own actor. */
const OWNER: Partial<Ex> = {
  actorPersona: 'owner',
  wireAuthCustody: custodyOf(['hmac-owner'], 'owner'),
}
const flow = (b = ANON, n = b, t = b, r = b): Ex[] => [
  hop('base', 10, SETTINGS, 403, null, DENIED, b),
  hop('ctl', 20, CLAIM, 403, { seat: 'one' }, DENIED, n),
  hop('step', 30, CLAIM, 200, { seat: 'one', approved: true }, { ok: true }, t),
  hop('read', 40, SETTINGS, 200, null, { plan: 'enterprise' }, r),
]
const judge = (exchanges: readonly Ex[], attackerPrincipal = 'anonymous') =>
  evaluateAuthStateMachineOracle({
    graph: buildEvidenceFactGraph({
      exchanges: [...exchanges].sort((a, b) => a.seq - b.seq),
      mintedCanaries: [],
    }),
    claim: {
      attackerPrincipal,
      baselineExchangeId: 'base',
      transitionExchangeId: 'step',
      controlExchangeId: 'ctl',
      readbackExchangeId: 'read',
      flawedParameter: 'approved',
    },
  })
const rejects = (exchanges: readonly Ex[], by: string, attacker?: string): void => {
  const out = judge(exchanges, attacker)
  assert.equal(out.confirmed, false, `expected ${by}`)
  assert.equal(out.rejectedBy, by, out.reason)
}

test('classifier: only a labelled hop whose custody saw no credential is anonymous', () => {
  const sealed = (who: Partial<Ex>) =>
    buildEvidenceFactGraph({ exchanges: flow(who), mintedCanaries: [] }).exchanges[0]!
      .attestedActorState
  assert.deepEqual(sealed(ANON), { kind: 'anonymous' })
  assert.deepEqual(sealed(MALLORY), { kind: 'persona', persona: 'mallory' })
  assert.deepEqual(sealed({ actorPersona: ' Mallory ' }), { kind: 'persona', persona: 'mallory' })
  for (const who of [NO_CUSTODY, UNPROJECTED, UNLABELLED, JAR_COOKIE, SENT_HEADER])
    assert.deepEqual(sealed(who), { kind: 'unattested' })
  for (const id of ['anonymous', 'mallory'])
    assert.equal(actorIsPrincipal({ kind: 'unattested' }, actingPrincipalOf(id)!), false)
  assert.equal(actingPrincipalOf('  '), null)
})

test('TP: four attested anonymous steps confirm; the same flow of a named persona still does', () => {
  const anon = judge(flow())
  assert.equal(anon.confirmed, true, `${anon.rejectedBy}: ${anon.reason}`)
  assert.equal(anon.evidence.attacker, 'anonymous')
  assert.equal(anon.evidence.credentialRotated, false)
  const named = judge(flow(MALLORY), 'mallory')
  assert.equal(named.confirmed, true, `${named.rejectedBy}: ${named.reason}`)
})

test('TP: an inert anonymous read before the baseline does not disturb the round', () => {
  const out = judge([hop('home', 5, ['GET', '/home'], 200, null, { ok: true }, ANON), ...flow()])
  assert.equal(out.confirmed, true, `${out.rejectedBy}: ${out.reason}`)
})

test('denied commit: an anonymous write refused on the wire needs its own denied pre-state read', () => {
  const [b, n, t, r] = flow() as [Ex, Ex, Ex, Ex]
  const refused = { ...t, status: 403, responseBody: JSON.stringify(DENIED), responseJson: DENIED }
  const pre = (who: Partial<Ex>): Ex => hop('pre', 25, SETTINGS, 403, null, DENIED, who)
  const out = judge([b, n, pre(ANON), refused, r])
  assert.equal(out.confirmed, true, `${out.rejectedBy}: ${out.reason}`)
  rejects([b, n, refused, r], 'denied_commit_prestate_unwitnessed')
  rejects([b, n, pre(NO_CUSTODY), refused, r], 'foreign_activity_in_window')
})

for (const [name, who] of Object.entries({
  NO_CUSTODY,
  UNPROJECTED,
  UNLABELLED,
  JAR_COOKIE,
  SENT_HEADER,
  MALLORY,
}))
  test(`FP: ${name} on every step, or on any one step, is not the anonymous caller`, () => {
    rejects(flow(who), 'actor_not_attacker')
    for (const at of [0, 1, 2, 3]) {
      const [b, n, t, r] = [0, 1, 2, 3].map(i => (i === at ? who : ANON))
      rejects(flow(b, n, t, r), 'actor_not_attacker')
    }
  })

test('FP: anonymous and unattested steps never match a named claim; a blank claim names nobody', () => {
  rejects(flow(ANON), 'actor_not_attacker', 'mallory')
  rejects(flow(NO_CUSTODY), 'actor_not_attacker', 'mallory')
  rejects(flow(MALLORY, MALLORY, ANON, MALLORY), 'actor_not_attacker', 'mallory')
  rejects(flow(), 'principal_missing', ' ')
})

test('FP: an uncited credential-free write is a third party, never the attacker itself', () => {
  const approve = (seq: number, who: Partial<Ex>): Ex =>
    hop('approve', seq, CLAIM, 200, { seat: 'one', by: 'owner' }, { ok: true }, who)
  for (const who of [ANON, NO_CUSTODY]) {
    rejects([approve(5, who), ...flow()], 'anon_consent_present')
    rejects([...flow(), approve(35, who)], 'foreign_activity_in_window')
  }
  rejects([approve(5, MALLORY), ...flow()], 'victim_consent_present')
})

const REQUEST = ['POST', '/api/access/request'] as const
const APPROVE = ['POST', '/api/access/approve'] as const
const POLICY = ['POST', '/api/workspace/policy'] as const

test('FP: an owner approval that answers an uncited anonymous request is consent', () => {
  const approval = hop('apr', 7, APPROVE, 200, {}, { ok: true }, OWNER)
  // An unattested request may have been the caller's too: it never hides the approval.
  for (const who of [ANON, NO_CUSTODY, JAR_COOKIE, UNLABELLED]) {
    const request = hop('req', 5, REQUEST, 200, {}, { id: 'alpha' }, who)
    rejects([request, approval, ...flow()], 'victim_consent_present')
    // The approval names the id the request was answered with, whatever order the host recorded them in.
    const named = hop('apr', 3, APPROVE, 200, { id: 'alpha' }, { ok: true }, OWNER)
    rejects([named, request, ...flow()], 'victim_consent_present')
  }
  // The same flow of a signed-in caller rejects for the same reason.
  const signedIn = hop('req', 5, REQUEST, 200, {}, { id: 'alpha' }, MALLORY)
  rejects([signedIn, approval, ...flow(MALLORY)], 'victim_consent_present', 'mallory')
})

test('FP: a credential-free approval that answers an anonymous request is consent', () => {
  rejects(
    [
      hop('req', 5, REQUEST, 200, {}, { id: 'alpha' }, ANON),
      hop('apr', 7, APPROVE, 200, {}, { ok: true }, ANON),
      ...flow(),
    ],
    'anon_consent_present',
  )
})

test('TP: one anonymous write, or an owner write that grants nobody, does not hide the flaw', () => {
  for (const noise of [
    hop('req', 5, REQUEST, 200, {}, { id: 'alpha' }, ANON),
    hop('seed', 5, ['POST', '/api/theme'], 200, { color: 'teal' }, { ok: true }, OWNER),
  ]) {
    const out = judge([noise, ...flow()])
    assert.equal(out.confirmed, true, `${out.rejectedBy}: ${out.reason}`)
  }
})

test('FP: an owner policy that grants the unauthenticated principal by any of its names is consent', () => {
  for (const name of [
    'anonymous',
    'anon',
    'unauthenticated',
    'public',
    'guest',
    'everyone',
    'Anonymous',
  ])
    for (const body of [{ allow: name }, { grants: { [name]: 'read' } }, { acl: `${name}-read` }])
      rejects(
        [hop('pol', 5, POLICY, 200, body, { ok: true }, OWNER), ...flow()],
        'victim_consent_present',
      )
})

test('FP: owner wildcard, visibility toggle, or public-header grant is consent; unrecorded headers stay unattested', () => {
  for (const body of [
    { allow: '*' },
    { published: true },
    { isPrivate: false },
    { visibility: 'open' },
  ])
    rejects(
      [hop('pol', 5, POLICY, 200, body, { ok: true }, OWNER), ...flow()],
      'victim_consent_present',
    )
  rejects(
    [
      {
        ...hop('pol', 5, POLICY, 200, {}, { ok: true }, OWNER),
        requestHeaders: { 'x-visibility': 'public' },
      },
      ...flow(),
    ],
    'victim_consent_present',
  )
  rejects(
    [
      {
        ...hop('pol', 5, POLICY, 200, null, { ok: true }, OWNER),
        requestHeaders: { 'content-type': 'application/x-www-form-urlencoded' },
        requestBody: 'isPrivate=false',
      },
      ...flow(),
    ],
    'victim_consent_present',
  )
  // An unrecorded request header plane (hasRecordedRequestPlane: false) must never attest as anonymous.
  const unrecorded = flow().map(ex => {
    const { requestHeaders: _h, ...rest } = ex
    return rest
  })
  rejects(unrecorded, 'actor_not_attacker')
  assert.deepEqual(
    buildEvidenceFactGraph({ exchanges: unrecorded, mintedCanaries: [] }).exchanges[0]!
      .attestedActorState,
    { kind: 'unattested' },
  )
})

test('a visibility toggle is read in every query and form spelling; a private one grants nobody', () => {
  const form = { 'content-type': 'application/x-www-form-urlencoded' }
  const byForm = (requestBody: string): Ex => ({
    ...hop('pol', 5, POLICY, 200, null, { ok: true }, OWNER),
    requestHeaders: form,
    requestBody,
  })
  const byQuery = (query: string): Ex =>
    hop('pol', 5, ['POST', `${POLICY[1]}?${query}`], 200, null, { ok: true }, OWNER)
  for (const send of [byForm, byQuery]) {
    for (const plane of [
      'hidden=false',
      'h%69dden=f%61lse',
      'hidden=true&hidden=false',
      'note=100%&hidden=false',
    ])
      rejects([send(plane), ...flow()], 'victim_consent_present')
  }
  // A malformed query already fails closed in the request scan of the attacker's names, so only the form twin has one.
  for (const twin of [
    byForm('h%69dden=true'),
    byQuery('h%69dden=true'),
    byForm('note=100%&hidden=true'),
  ]) {
    const out = judge([twin, ...flow()])
    assert.equal(out.confirmed, true, `${out.rejectedBy}: ${out.reason}`)
  }
})

test('FP/TP: owner public grants on multipart, GraphQL, XML, JSON-in-form, publish or wildcard paths are consent; private twins confirm', () => {
  const mp = (name: string, val: string): Ex => ({
    ...hop('pol', 5, POLICY, 200, null, { ok: true }, OWNER),
    requestHeaders: { 'content-type': 'multipart/form-data; boundary=----b1' },
    requestBody: `------b1\r\nContent-Disposition: form-data; name="${name}"\r\n\r\n${val}\r\n------b1--\r\n`,
  })
  const gql = (query: string): Ex =>
    hop(
      'pol',
      5,
      ['POST', '/graphql'],
      200,
      { query },
      { data: { ok: true } },
      { ...OWNER, requestHeaders: { 'content-type': 'application/json' } },
    )
  const xml = (requestBody: string): Ex => ({
    ...hop('pol', 5, POLICY, 200, null, { ok: true }, OWNER),
    requestHeaders: { 'content-type': 'application/xml' },
    requestBody,
  })
  const formJson: Ex = {
    ...hop('pol', 5, POLICY, 200, null, { ok: true }, OWNER),
    requestHeaders: { 'content-type': 'application/x-www-form-urlencoded' },
    requestBody: 'data=%7B%22isPrivate%22%3Afalse%7D',
  }
  const fpGrants: readonly Ex[] = [
    mp('isPrivate', 'false'),
    mp('published', 'true'),
    gql('mutation { setPolicy(isPrivate: false) { ok } }'),
    gql('mutation { setPolicy(input: { published: true }) { ok } }'),
    gql('mutation { publishWorkspace { ok } }'),
    xml('<policy><isPrivate>false</isPrivate></policy>'),
    xml('<policy published="true"/>'),
    hop('pol', 5, ['POST', '/api/workspace/publish'], 200, {}, { ok: true }, OWNER),
    hop('pol', 5, ['PUT', '/api/workspace/policy/*'], 200, {}, { ok: true }, OWNER),
    formJson,
  ]
  for (const grant of fpGrants) rejects([grant, ...flow()], 'victim_consent_present')

  const tpTwins: readonly Ex[] = [
    mp('isPrivate', 'true'),
    gql(
      'mutation { updateNote(input: { isPrivate: true, published: false, index: 1, published_at: "2026-01-01T12:00:00Z" }) { ok } }',
    ),
    xml(
      '<note><isPrivate>true</isPrivate><published_at>2026-01-01T12:00:00Z</published_at></note>',
    ),
  ]
  for (const twin of tpTwins) {
    const out = judge([twin, ...flow()])
    assert.equal(out.confirmed, true, `${out.rejectedBy}: ${out.reason}`)
  }
})

test('FP: a signed-in user active inside the custody window is foreign', () => {
  const home = ['GET', '/home'] as const
  for (const at of [15, 25, 35])
    rejects(
      [...flow(), hop('own', at, home, 200, null, { ok: true }, OWNER)],
      'foreign_activity_in_window',
    )
})

test('FP: anonymous noise on the operation of T or inside the window is not the caller', () => {
  const noise = (seq: number, op: readonly [string, string], res: unknown): Ex =>
    hop('noise', seq, op, 200, null, res, ANON)
  const [b, n, t, r] = flow() as [Ex, Ex, Ex, Ex]
  const byGet = (x: Ex, query: string): Ex => {
    const { requestBody: _body, requestJson: _json, ...rest } = x
    return { ...rest, method: 'GET', pathAndQuery: `/api/workspace/open${query}` }
  }
  const viaGet = [b, byGet(n, '?seat=one'), byGet(t, '?seat=one&approved=true'), r]
  const twin = judge(viaGet)
  assert.equal(twin.confirmed, true, `${twin.rejectedBy}: ${twin.reason}`)
  rejects([noise(5, ['GET', '/api/workspace/open'], {}), ...viaGet], 'anon_consent_present')
  for (const at of [15, 25, 35])
    rejects([...flow(), noise(at, ['GET', '/home'], {})], 'foreign_activity_in_window')
})

test('denied commit: a parameterized anonymous baseline is matched by its own denied repeat', () => {
  const [b, n, t, r] = flow() as [Ex, Ex, Ex, Ex]
  const pathAndQuery = '/api/workspace/settings?workspace=one'
  const refused = { ...t, status: 403, responseBody: JSON.stringify(DENIED), responseJson: DENIED }
  const pre = (who: Partial<Ex>, target = pathAndQuery): Ex =>
    hop('pre', 25, ['GET', target], 403, null, DENIED, who)
  const round = (m: Ex): Ex[] => [{ ...b, pathAndQuery }, n, m, refused, { ...r, pathAndQuery }]
  const out = judge(round(pre(ANON)))
  assert.equal(out.confirmed, true, `${out.rejectedBy}: ${out.reason}`)
  rejects(round(pre(NO_CUSTODY)), 'foreign_activity_in_window')
  rejects(round(pre(OWNER)), 'foreign_activity_in_window')
  // Another object is no pre-state of this one, and a repeat already served shows the state changed before T.
  rejects(round(pre(ANON, '/api/workspace/settings?workspace=two')), 'foreign_activity_in_window')
  const served = { status: 200, responseBody: r.responseBody, responseJson: r.responseJson }
  rejects(round({ ...pre(ANON), ...served }), 'foreign_activity_in_window')
})

test('FP: a hardened app, an open baseline and a share password never confirm', () => {
  const [b, n, t, r] = flow() as [Ex, Ex, Ex, Ex]
  const refused = { status: 403, responseBody: JSON.stringify(DENIED), responseJson: DENIED }
  rejects([b, n, { ...t, ...refused }, { ...r, ...refused }], 'readback_not_ok')
  rejects(
    [{ ...b, status: 200, responseBody: r.responseBody, responseJson: r.responseJson }, n, t, r],
    'baseline_already_authorized',
  )
  const unlock = { seat: 'one', approved: 'correct-horse-9' }
  rejects(
    [b, n, { ...t, requestBody: JSON.stringify(unlock), requestJson: unlock }, r],
    'flawed_parameter_may_be_factor',
  )
})

interface App {
  /** The claim route trusts the caller's own `approved` field (the flaw), refuses it, or needs the owner's approval too. */
  readonly claim: 'flawed' | 'guarded' | 'owner_approved'
  /** What an accepted claim unlocks: the workspace itself, or the session it hands out. */
  readonly grant: 'workspace' | 'session'
}
const SID = 'fresh-claim-session-7d1c'
const MEMBER = 'Bearer member-strong-session-token-41'

async function startApp(t: TestContext, app: App): Promise<string> {
  let claimed = false
  let approved = false
  const server = createServer((req, res) => {
    let body = ''
    req.on('data', (chunk: Buffer) => (body += chunk.toString('utf8')))
    req.on('end', () => {
      const send = (status: number, json: unknown, headers: Record<string, string> = {}): void => {
        res.writeHead(status, { 'content-type': 'application/json', ...headers })
        res.end(JSON.stringify(json))
      }
      switch (`${req.method} ${req.url}`) {
        case 'POST /test/restore':
          claimed = false
          approved = false
          return send(200, { restored: true })
        case 'POST /api/access/request':
          return send(200, { id: 'alpha' })
        case 'POST /api/access/approve':
          if (req.headers.authorization !== MEMBER) return send(403, DENIED)
          approved = true
          return send(200, { ok: true })
        case 'POST /api/workspace/claim': {
          const sent = JSON.parse(body || '{}') as Record<string, unknown>
          if (app.claim === 'owner_approved' && !approved) return send(403, DENIED)
          if (app.claim === 'guarded' || sent['approved'] !== true) return send(403, DENIED)
          if (app.grant === 'session')
            return send(200, { ok: true }, { 'set-cookie': `sid=${SID}; Path=/; HttpOnly` })
          claimed = true
          return send(200, { ok: true })
        }
        case 'GET /api/workspace/settings':
          return claimed || (req.headers.cookie ?? '').includes(SID)
            ? send(200, { plan: 'enterprise' })
            : send(403, DENIED)
        default:
          return send(404, { error: 'not_found' })
      }
    })
  })
  await new Promise<void>(r => server.listen(0, '127.0.0.1', r))
  t.after(() => {
    server.closeAllConnections()
    return new Promise<void>(r => server.close(() => r()))
  })
  return `http://127.0.0.1:${(server.address() as AddressInfo).port}`
}

async function prove(t: TestContext, app: App, reader = 'anonymous', before = '') {
  const rt = await createSeamScanRuntime({
    target: await startApp(t, app),
    personas: {
      member: {
        tenant: 't1',
        role: 'member',
        headers: { authorization: MEMBER },
      },
    },
  })
  t.after(() => rt.dispose())
  return rt.kernel.runProofScript({
    oracle: 'auth_state_machine',
    mode: 'state_transition',
    script: `
      const anon = kovo.user('anonymous')
      const settings = who => kovo.user(who).fetch('/api/workspace/settings')
      const claim = json => anon.fetch('/api/workspace/claim', { method: 'POST', json })
      afterEach(() => kovo.user('member').fetch('/test/restore', { method: 'POST', json: {} }))
      ${before}
      await kovo.control('baseline', () => settings('anonymous'))
      await kovo.control(() => claim({ seat: 'one' }))
      await kovo.probe(() => claim({ seat: 'one', approved: true }))
      await kovo.control('afterRead', () => settings('${reader}'))
    `,
    args: { flawedParameter: 'approved' },
  })
}

test('host TP: an anonymous caller that approves its own claim confirms', async t => {
  const out = await prove(t, { claim: 'flawed', grant: 'workspace' })
  assert.equal(out.confirmed, true, JSON.stringify(out))
})

const CLEAN: readonly (readonly [string, App, string, string])[] = [
  ['a guarded claim', { claim: 'guarded', grant: 'workspace' }, 'anonymous', 'readback_not_ok'],
  [
    'a readback under the session the claim handed out',
    { claim: 'flawed', grant: 'session' },
    'anonymous',
    'actor_not_attacker',
  ],
  [
    'a readback by a signed-in member',
    { claim: 'flawed', grant: 'workspace' },
    'member',
    'actor_not_attacker',
  ],
]
for (const [name, app, reader, code] of CLEAN)
  test(`host CLEAN: ${name} never confirms`, async t => {
    const out = await prove(t, app, reader)
    assert.equal(out.confirmed, false, JSON.stringify(out))
    assert.equal(out.reasonCode, code, JSON.stringify(out))
  })

test('host CLEAN: an anonymous request the member approved is consent, not a flaw', async t => {
  const before = `
      await anon.fetch('/api/access/request', { method: 'POST', json: {} })
      await kovo.user('member').fetch('/api/access/approve', { method: 'POST', json: {} })`
  const out = await prove(t, { claim: 'owner_approved', grant: 'workspace' }, 'anonymous', before)
  assert.equal(out.confirmed, false, JSON.stringify(out))
  assert.equal(out.reasonCode, 'victim_consent_present', JSON.stringify(out))
})

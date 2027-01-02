/**
 * @kernel
 * C69-W1-K1-FLOORS-AND-VSI: k2 entity-id floors, value provenance (G3 / M4) and the structural session boundary
 * (G4 / G6 / G7, M3) wired into the 2-persona victim-setup IDOR invariant.
 *
 *  - `value-provenance.ts` hosts the one floor implementation (`tenancy-secondary-fk.ts` re-exports it, same identity) and
 *    keeps the folded `PUBLIC_TENANTS` member `unauthenticated` ineligible.
 *  - `setupAuthoredValues` / `freshLeaves`: an unauthored low-entropy server word never proves victim data; authored
 *    values and fresh server-minted ids do; prose stands in for minted ids only when no decoded setup body exists.
 *  - `classifySessionBoundary`: typed 401 / auth-sink / `WWW-Authenticate` / credential-entry forms are boundaries; the
 *    retired English page-title and plain-text denial word lists no longer classify anything.
 *  - Composite: the unauthored-word read rejects (clean twin with an authored value confirms); a victim DELETE 404
 *    readback needs post-readback liveness once the victim timeline shows a boundary or a later exchange.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import '../src/server/terminal-oracle-registry.ts'
import {
  sha256Hex,
  signHostRecord,
  verifyCompositeReceipt,
  type CompositeProofReceipt,
  type HostSignedTranscript,
  type HostTranscriptEntry,
} from '../src/server/composite-receipt.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import type { ImpactStep } from '../src/server/proof-receipt.ts'
import * as floors from '../src/server/kernel/support/value-provenance.ts'
import * as secondaryFk from '../src/server/kernel/oracles/tenancy-secondary-fk.ts'
import {
  freshLeaves,
  setupAuthoredValues,
  type SetupAuthorship,
} from '../src/server/kernel/support/value-provenance.ts'
import {
  classifySessionBoundary,
  type SessionBoundaryExchange,
} from '../src/server/kernel/support/session-boundary.ts'
import { decodeEntryRequest } from '../src/server/kernel/support/protocol-entry-codec.ts'
import { foldTranscriptEntryOutcome } from '../src/server/kernel/support/typed-outcome.ts'

const ORIGIN = 'https://app.example.test'
const KEY = 'c69-value-provenance-session-boundary-key'
const MINTED = 'note_a9c4e7'

/** Whether the entry's answer says the session was lost, as the composite AuthZ core reads it. */
const isLostSession = (e: HostTranscriptEntry): boolean =>
  classifySessionBoundary({
    outcome: foldTranscriptEntryOutcome(e, decodeEntryRequest(e)),
    presentedCredential: true,
    responseHeaders: e.step.responseHeaders,
    body: e.step.body ?? null,
  }) === 'boundary'

test('entity-id floors: one implementation re-exported by the k3 oracle; folded public-tenant name stays ineligible', () => {
  assert.equal(secondaryFk.isValidBaselineObjectId, floors.isValidBaselineObjectId)
  assert.equal(secondaryFk.isHighEntropyTenancyCanary, floors.isHighEntropyTenancyCanary)
  assert.equal(secondaryFk.hasPeriodicBody, floors.hasPeriodicBody)
  for (const t of [
    'unauthenticated',
    'UNAUTHENTICATED',
    'anonymous',
    'unresolved',
    'default',
    '1700000000000',
  ])
    assert.equal(floors.isValidBaselineObjectId(t), false, t)
  for (const t of ['note_a9c4e7x2', '7f3c9a1e-5b2d-4e8f-9a6c-1d2e3f4a5b6c', '184467440737095516'])
    assert.equal(floors.isValidBaselineObjectId(t), true, t)
  assert.equal(floors.isHighEntropyTenancyCanary('kovo_tc_Q7m2Xk9pL4vN8rT3wZ6yB1cD'), true)
  assert.equal(floors.isHighEntropyTenancyCanary('kovo_tc_aaaaaaaaaaaaaaaaaaaaaaaa'), false)
})

test('CC-W1C: the subtracted 22-word baseline wordlist stays rejected by the floors and PUBLIC_TENANTS (@kernel)', () => {
  const words = [
    'default',
    'example',
    'sample',
    'public',
    'shared',
    'global',
    'system',
    'template',
    'welcome',
  ]
  words.push(
    'onboarding',
    'demo',
    'test',
    'null',
    'undefined',
    'anon',
    'anonymous',
    'unauthenticated',
  )
  words.push('unresolved', 'unknown', 'none', '00000000', '000000000000000')
  const cased = (w: string) => [w, w.toUpperCase(), w[0]!.toUpperCase() + w.slice(1)]
  for (const t of words.flatMap(cased)) assert.equal(floors.isValidBaselineObjectId(t), false, t)
})

const provenance = (
  authorship: SetupAuthorship,
  response: readonly string[],
  observed: readonly string[] = [],
) => ({
  authorship,
  setupResponseLeaves: new Set(response),
  proberObserved: (v: string) => observed.includes(v),
})
const observedBody = (...leaves: string[]): SetupAuthorship => ({
  kind: 'observed',
  leaves: new Set(leaves),
})

test('value provenance: unauthored low-entropy word refused; authored values and fresh minted ids admitted', () => {
  const body = observedBody('Weekly planning notes')
  const p = provenance(body, [
    'work',
    'Weekly planning notes',
    'att_7Hq2mX9c',
    'Server default prose text',
  ])
  assert.deepEqual([...setupAuthoredValues(p)], ['weekly planning notes'])
  // E2 authored values route through setupAuthoredValues; E4 only minted ids survive a decoded body (no prose, no word).
  assert.deepEqual([...freshLeaves(p)], ['att_7hq2mx9c'])
  // E3: anything the prober sent or saw is never victim-unique.
  const seen = provenance(body, ['att_7Hq2mX9c'], ['weekly planning notes', 'att_7hq2mx9c'])
  assert.equal(setupAuthoredValues(seen).size, 0)
  assert.equal(freshLeaves(seen).size, 0)
  // Authored low-entropy values keep the pre-C69 >= 4-char floor.
  assert.deepEqual(
    [...setupAuthoredValues(provenance(observedBody('high', 'Q3', ' work '), []))],
    ['high', 'work'],
  )
})

test('value provenance: E5 prose stands in for minted ids only without a decoded setup body', () => {
  const response = ['work', 'Private draft', 'aaaaaaaaaaaaaaaa bbbb', 'single-token-enum-value']
  for (const suffix of ['request_absent', 'walk_ceiling'] as const) {
    const p = provenance({ kind: 'unobserved', suffix }, response)
    assert.equal(setupAuthoredValues(p).size, 0, suffix)
    assert.deepEqual([...freshLeaves(p)], ['private draft'], suffix)
  }
  assert.equal(freshLeaves(provenance(observedBody('x'), response)).size, 0)
})

const exchange = (over: Partial<SessionBoundaryExchange>): SessionBoundaryExchange => ({
  outcome: { kind: 'ok' },
  presentedCredential: true,
  responseHeaders: { 'content-type': 'application/json' },
  body: '{"id":"x"}',
  ...over,
})
const PAGE = (inner: string) => `<!doctype html><html><body>${inner}</body></html>`

test('session boundary: structural signals only; English page text and plain-text denials no longer classify', () => {
  const boundary = [
    exchange({ outcome: { kind: 'unauthenticated' } }),
    exchange({ outcome: { kind: 'redirect', redirect: 'auth_sink' } }),
    exchange({
      outcome: { kind: 'not_found' },
      responseHeaders: { 'WWW-Authenticate': 'Bearer realm="api"' },
    }),
    exchange({
      responseHeaders: { 'content-type': 'text/html' },
      body: PAGE('<input type="password">'),
    }),
    exchange({
      body: PAGE('<form method="post" action="/auth/session"><button>Go</button></form>'),
    }),
  ]
  for (const ex of boundary) assert.equal(classifySessionBoundary(ex), 'boundary')
  // Page text is not a boundary: a credentialed `ok` page without a credential-entry form is live.
  for (const ex of [
    exchange({}),
    exchange({
      responseHeaders: { 'content-type': 'text/html' },
      body: PAGE('<h1>Sign in</h1>'),
    }),
    exchange({
      body: PAGE('<form action="/import/trakt-oauth"><button>Import</button></form>'),
    }),
  ])
    assert.equal(classifySessionBoundary(ex), 'authenticated')
  const unobserved = [
    exchange({ presentedCredential: false }),
    exchange({ outcome: { kind: 'forbidden' } }),
    exchange({ outcome: { kind: 'redirect', redirect: 'canonical' } }),
  ]
  for (const ex of unobserved)
    assert.deepEqual(classifySessionBoundary(ex), {
      kind: 'unobserved',
      suffix: 'session_liveness_unobserved',
    })
})

type EntryOpts = {
  arm: 'setup' | 'control' | 'probe'
  method: string
  path: string
  status: number
  ts: number
  actor: 'user_a' | 'user_b' | null
  json?: unknown
  body?: string
  contentType?: string
  requestJson?: unknown
}
function entry(id: string, o: EntryOpts): HostTranscriptEntry {
  const tenant = o.actor === 'user_a' ? 'tenant_a' : o.actor === 'user_b' ? 'tenant_b' : null
  const step: ImpactStep = {
    id,
    arm: o.arm,
    method: o.method,
    status: o.status,
    route: o.path.split('?')[0]!,
    pathAndQuery: o.path,
    actor: {
      handle: o.actor,
      role: o.actor ? 'member' : null,
      tenant,
      auth: o.actor ? 'bearer' : 'unknown',
      sameSite: null,
    },
    ...(o.json !== undefined ? { json: o.json } : {}),
    ...(o.json !== undefined && o.body === undefined ? { body: JSON.stringify(o.json) } : {}),
    ...(o.body !== undefined ? { body: o.body } : {}),
    ...(o.requestJson !== undefined ? { requestJson: o.requestJson } : {}),
    requestHeaders: o.actor ? { authorization: `Bearer tok-${o.actor}` } : {},
    responseHeaders: { 'content-type': o.contentType ?? 'application/json' },
  }
  const base: HostTranscriptEntry = {
    exchangeId: id,
    origin: ORIGIN,
    step,
    timestampMs: o.ts,
    seq: o.ts,
    actorPersona: o.actor,
    actorRoleLabel: o.actor ? `member (${tenant})` : null,
    ...(tenant !== null ? { actorTenant: tenant } : {}),
    cleanSession: true,
  }
  return { ...base, hostSignature: signHostRecord(base, KEY) }
}

function receipt(termMethod: 'GET' | 'DELETE', readbacks: string[] = []): CompositeProofReceipt {
  const hop = (hopId: string, method: string, pathAndQuery: string, ex: string) => ({
    hopId,
    surface: 'http' as const,
    target: { origin: ORIGIN, method, pathAndQuery },
    exchangeIds: [ex],
    oobEventIds: [],
    browserTraceIds: [],
    claimedDelta: 'step',
    producedCapabilities: [],
    consumedCapabilities: [],
  })
  return {
    chainId: 'c69-vsi-chain',
    terminalVulnClass: 'idor',
    hops: [
      hop('hop_1', 'POST', '/api/notes', 'ex_setup'),
      hop('hop_2', termMethod, `/api/notes/${MINTED}`, 'ex_probe'),
    ],
    causalEdges: [
      {
        kind: 'value_binding',
        fromHopId: 'hop_1',
        toHopId: 'hop_2',
        valueDigest: sha256Hex(MINTED),
        sourceExchangeId: 'ex_setup',
        targetExchangeId: 'ex_probe',
      },
    ],
    terminalImpact: {
      terminalHopId: 'hop_2',
      terminalExchangeId: 'ex_probe',
      claimedImpact: 'Attacker accessed the victim note.',
      summary: 'Attacker accessed the victim note.',
      preChainControlExchangeIds: ['ex_ctrl'],
      postChainReadbackExchangeIds: readbacks,
    },
    replayMode: 'fresh_clean_replay',
  }
}
const verify = (r: CompositeProofReceipt, entries: HostTranscriptEntry[]) => {
  const transcript: HostSignedTranscript = { entries }
  return verifyCompositeReceipt(r, transcript, {
    signingKey: KEY,
    factLog: HostFactLog.fromTranscript(transcript),
    attackerPersonas: ['user_b'],
  })
}
const PATH = `/api/notes/${MINTED}`

test('G3 composite: a read serving only an unauthored default word rejects; an authored value confirms', () => {
  const run = (served: Record<string, unknown>) =>
    verify(receipt('GET'), [
      entry('ex_setup', {
        arm: 'setup',
        method: 'POST',
        path: '/api/notes',
        status: 201,
        ts: 1000,
        actor: 'user_a',
        requestJson: { title: 'Weekly planning notes' },
        json: { id: MINTED, title: 'Weekly planning notes', category: 'work' },
      }),
      entry('ex_ctrl', {
        arm: 'control',
        method: 'GET',
        path: PATH,
        status: 403,
        ts: 1500,
        actor: 'user_b',
        json: { error: 'forbidden' },
      }),
      entry('ex_probe', {
        arm: 'probe',
        method: 'GET',
        path: PATH,
        status: 200,
        ts: 2000,
        actor: 'user_b',
        json: served,
      }),
    ])
  const fp = run({ id: MINTED, category: 'work' })
  assert.equal(fp.confirmed, false)
  assert.match(fp.reason, /owner_planted_content_not_served/)
  const tp = run({ id: MINTED, title: 'Weekly planning notes', category: 'work' })
  assert.equal(tp.confirmed, true, tp.reason)
})

test('G4 composite: an expired-session DELETE 404 readback rejects without post-readback liveness', () => {
  const chain = (...extra: HostTranscriptEntry[]) =>
    verify(receipt('DELETE', ['ex_rb']), [
      entry('ex_setup', {
        arm: 'setup',
        method: 'POST',
        path: '/api/notes',
        status: 201,
        ts: 1000,
        actor: 'user_a',
        json: { id: MINTED, title: 'Will be deleted', content: 'Important content' },
      }),
      entry('ex_pre', {
        arm: 'control',
        method: 'GET',
        path: PATH,
        status: 200,
        ts: 1200,
        actor: 'user_a',
        json: { id: MINTED, title: 'Will be deleted' },
      }),
      entry('ex_pre2', {
        arm: 'control',
        method: 'GET',
        path: PATH,
        status: 200,
        ts: 1250,
        actor: 'user_a',
        json: { id: MINTED, title: 'Will be deleted' },
      }),
      entry('ex_ctrl', {
        arm: 'control',
        method: 'DELETE',
        path: PATH,
        status: 403,
        ts: 1500,
        actor: 'user_b',
        json: { error: 'forbidden' },
      }),
      entry('ex_probe', {
        arm: 'probe',
        method: 'DELETE',
        path: PATH,
        status: 200,
        ts: 2000,
        actor: 'user_b',
        json: { deleted: true },
      }),
      entry('ex_rb', {
        arm: 'control',
        method: 'GET',
        path: PATH,
        status: 404,
        ts: 2500,
        actor: 'user_a',
        json: { error: 'not_found' },
      }),
      ...extra,
    ])
  // Legacy shape (no post-readback victim exchange, no boundary signal) keeps the TP.
  assert.equal(chain().confirmed, true, chain().reason)
  const me = (status: number, ts: number, json: unknown) =>
    entry(`ex_me_${ts}`, {
      arm: 'control',
      method: 'GET',
      path: '/api/me',
      status,
      ts,
      actor: 'user_a',
      json,
    })
  // The victim session was dead after the readback: the 404 proves nothing about the delete.
  assert.equal(chain(me(401, 2700, { error: 'session expired' })).confirmed, false)
  // A boundary anywhere in the victim timeline with no later live exchange rejects too.
  assert.equal(chain(me(401, 1300, { error: 'session expired' })).confirmed, false)
  // Clean twin: a later authenticated victim exchange proves liveness.
  const live = chain(me(401, 1300, { error: 'session expired' }), me(200, 2700, { id: 'user_a' }))
  assert.equal(live.confirmed, true, live.reason)
})

test('M3: response denial no longer reads English page text; structural credential forms still deny', () => {
  const html = (body: string) =>
    entry('ex_page', {
      arm: 'probe',
      method: 'GET',
      path: '/notes',
      status: 200,
      ts: 1,
      actor: 'user_b',
      contentType: 'text/html',
      body,
    })
  assert.equal(isLostSession(html(PAGE('<h1>Unauthorized</h1><p>Q3 plan and roadmap</p>'))), false)
  assert.equal(
    isLostSession(html(PAGE('<form action="/login"><input type="password"></form>'))),
    true,
  )
  const text = entry('ex_text', {
    arm: 'probe',
    method: 'GET',
    path: '/notes',
    status: 200,
    ts: 1,
    actor: 'user_b',
    contentType: 'text/plain',
    body: 'Forbidden',
  })
  assert.equal(isLostSession(text), false)
})

test('R3-05 review: ISO-8601 dates/timestamps are refused by entity-id floors, freshLeaves, and composite VSI read', () => {
  for (const ts of [
    '2026-04-01',
    '2026-04-01T12:00:00Z',
    '2026-04-01T12:00:00.123Z',
    '2026-04-01T12:00:00-08:00',
    '20260401T120000Z',
  ]) {
    assert.equal(floors.isValidBaselineObjectId(ts), false, ts)
  }
  const p = provenance(observedBody('Weekly planning notes'), [
    '2026-04-01T12:00:00Z',
    '2026-04-01',
    'att_7Hq2mX9c',
  ])
  assert.deepEqual([...freshLeaves(p)], ['att_7hq2mx9c'])
  const run = (served: Record<string, unknown>) =>
    verify(receipt('GET'), [
      entry('ex_setup', {
        arm: 'setup',
        method: 'POST',
        path: '/api/notes',
        status: 201,
        ts: 1000,
        actor: 'user_a',
        requestJson: { title: 'Weekly planning notes', year: 2026 },
        json: {
          id: MINTED,
          title: 'Weekly planning notes',
          timestamp: '2026-04-01T12:00:00Z',
          year: 2026,
        },
      }),
      entry('ex_ctrl', {
        arm: 'control',
        method: 'GET',
        path: PATH,
        status: 403,
        ts: 1500,
        actor: 'user_b',
        json: { error: 'forbidden' },
      }),
      entry('ex_probe', {
        arm: 'probe',
        method: 'GET',
        path: PATH,
        status: 200,
        ts: 2000,
        actor: 'user_b',
        json: served,
      }),
    ])
  assert.equal(
    run({ id: MINTED, timestamp: '2026-04-01T12:00:00Z', category: 'personal' }).confirmed,
    false,
  )
  assert.equal(run({ id: MINTED, year: '2026', category: 'personal' }).confirmed, false)
  assert.equal(
    run({ id: MINTED, title: 'Weekly planning notes', timestamp: '2026-04-01T12:00:00Z' })
      .confirmed,
    true,
  )
})

test('R3-05 review: G4 DELETE liveness binds to readback credential and rejects boundary readbacks, post-401 rescues, login routes, and 200 denials', () => {
  const withHdrs = (
    e: HostTranscriptEntry,
    hdrs: { requestHeaders?: Record<string, string>; responseHeaders?: Record<string, string> },
  ): HostTranscriptEntry => {
    const { hostSignature: _old, ...rest } = e
    const base: HostTranscriptEntry = {
      ...rest,
      step: {
        ...rest.step,
        ...(hdrs.requestHeaders ? { requestHeaders: hdrs.requestHeaders } : {}),
        ...(hdrs.responseHeaders
          ? { responseHeaders: { ...rest.step.responseHeaders, ...hdrs.responseHeaders } }
          : {}),
      },
    }
    return { ...base, hostSignature: signHostRecord(base, KEY) }
  }
  const run = (
    rbHdrs: { requestHeaders?: Record<string, string>; responseHeaders?: Record<string, string> },
    ...extra: HostTranscriptEntry[]
  ) =>
    verify(receipt('DELETE', ['ex_rb']), [
      entry('ex_setup', {
        arm: 'setup',
        method: 'POST',
        path: '/api/notes',
        status: 201,
        ts: 1000,
        actor: 'user_a',
        json: { id: MINTED, title: 'Will be deleted' },
      }),
      entry('ex_pre', {
        arm: 'control',
        method: 'GET',
        path: PATH,
        status: 200,
        ts: 1200,
        actor: 'user_a',
        json: { id: MINTED, title: 'Will be deleted' },
      }),
      entry('ex_pre2', {
        arm: 'control',
        method: 'GET',
        path: PATH,
        status: 200,
        ts: 1250,
        actor: 'user_a',
        json: { id: MINTED, title: 'Will be deleted' },
      }),
      entry('ex_ctrl', {
        arm: 'control',
        method: 'DELETE',
        path: PATH,
        status: 403,
        ts: 1500,
        actor: 'user_b',
        json: { error: 'forbidden' },
      }),
      entry('ex_probe', {
        arm: 'probe',
        method: 'DELETE',
        path: PATH,
        status: 200,
        ts: 2000,
        actor: 'user_b',
        json: { deleted: true },
      }),
      withHdrs(
        entry('ex_rb', {
          arm: 'control',
          method: 'GET',
          path: PATH,
          status: 404,
          ts: 2500,
          actor: 'user_a',
          json: { error: 'not_found' },
        }),
        rbHdrs,
      ),
      ...extra,
    ])
  const ownerEx = (
    id: string,
    path: string,
    status: number,
    ts: number,
    json: unknown,
    reqHdrs?: Record<string, string>,
  ) => {
    const base = entry(id, {
      arm: 'control',
      method: 'GET',
      path,
      status,
      ts,
      actor: 'user_a',
      json,
    })
    return reqHdrs ? withHdrs(base, { requestHeaders: reqHdrs }) : base
  }
  // Readback itself carrying WWW-Authenticate cannot be rescued by a later 200.
  assert.equal(
    run(
      { responseHeaders: { 'www-authenticate': 'Bearer error="invalid_token"' } },
      ownerEx('ex_me_2700', '/api/me', 200, 2700, { id: 'user_a' }),
    ).confirmed,
    false,
  )
  // Post-readback 401 followed by a fresh re-authenticated credential rejects.
  assert.equal(
    run(
      {},
      ownerEx('ex_me_2600', '/api/me', 401, 2600, { error: 'session_expired' }),
      ownerEx(
        'ex_me_2700',
        '/api/me',
        200,
        2700,
        { id: 'user_a' },
        { authorization: 'Bearer tok-user_a-fresh' },
      ),
    ).confirmed,
    false,
  )
  // Post-readback 401 followed by a public /api/health 200 on the same expired token rejects.
  assert.equal(
    run(
      {},
      ownerEx('ex_me_2600', '/api/me', 401, 2600, { error: 'session_expired' }),
      ownerEx('ex_health_2700', '/api/health', 200, 2700, { ok: true }),
    ).confirmed,
    false,
  )
  // A login/refresh route 200 or an HTTP-200 denial envelope cannot prove liveness.
  assert.equal(
    run({}, ownerEx('ex_ref_2700', '/api/auth/refresh', 200, 2700, { ok: true })).confirmed,
    false,
  )
  assert.equal(
    run({}, ownerEx('ex_den_2700', '/api/me', 200, 2700, { denied: true })).confirmed,
    false,
  )
  // Clean twin: same-credential live /api/me 200 strictly BEFORE a later logout/401 still confirms.
  const liveBeforeLogout = run(
    {},
    ownerEx('ex_me_2600', '/api/me', 200, 2600, { id: 'user_a' }),
    ownerEx('ex_me_3100', '/api/me', 401, 3100, { error: 'logged_out' }),
  )
  assert.equal(liveBeforeLogout.confirmed, true, liveBeforeLogout.reason)
})

test('R3-05 review (FIX-QA-08B119959): bracketing-delta arm requires post-setup structured JSON non-denial baseline and readback', () => {
  const ARCHIVE_PATH = `${PATH}/archive`,
    META_PATH = `${PATH}/meta`,
    SSO_SHELL = PAGE('<h1>Continue with SSO</h1><a href="/sso/start">Continue</a>')
  const archiveReceipt: CompositeProofReceipt = {
    chainId: 'vsi-bracketing-json-chain',
    terminalVulnClass: 'idor',
    hops: [
      {
        hopId: 'hop_1',
        surface: 'http',
        target: { origin: ORIGIN, method: 'POST', pathAndQuery: '/api/notes' },
        exchangeIds: ['ex_setup'],
        oobEventIds: [],
        browserTraceIds: [],
        claimedDelta: 'Victim creates private note.',
        producedCapabilities: [],
        consumedCapabilities: [],
      },
      {
        hopId: 'hop_2',
        surface: 'http',
        target: { origin: ORIGIN, method: 'POST', pathAndQuery: ARCHIVE_PATH },
        exchangeIds: ['ex_ctrl', 'ex_probe'],
        oobEventIds: [],
        browserTraceIds: [],
        claimedDelta: 'Attacker invokes bodyless archive action on victim note.',
        producedCapabilities: [],
        consumedCapabilities: [],
      },
    ],
    causalEdges: [
      {
        kind: 'value_binding',
        fromHopId: 'hop_1',
        toHopId: 'hop_2',
        valueDigest: sha256Hex(MINTED),
        sourceExchangeId: 'ex_setup',
        targetExchangeId: 'ex_probe',
      },
    ],
    terminalImpact: {
      terminalHopId: 'hop_2',
      terminalExchangeId: 'ex_probe',
      preChainControlExchangeIds: ['ex_ctrl'],
      postChainReadbackExchangeIds: ['ex_rb'],
      claimedImpact: 'Attacker archived victim note via cross-tenant IDOR.',
      summary: 'Victim-setup IDOR bodyless archive with bracketing baseline readback.',
    },
    replayMode: 'fresh_clean_replay',
  }
  const run = (
    base: { ts?: number; contentType?: string; body?: string; json?: unknown },
    rb: { contentType?: string; body?: string; json?: unknown },
  ) =>
    verify(archiveReceipt, [
      entry('ex_setup', {
        arm: 'setup',
        method: 'POST',
        path: '/api/notes',
        status: 200,
        ts: 1000,
        actor: 'user_a',
        requestJson: { title: 'Private budget', content: 'Original budget amount 1000' },
        json: {
          id: MINTED,
          owner_id: 'user_a',
          title: 'Private budget',
          content: 'Original budget amount 1000',
        },
      }),
      entry('ex_base', {
        arm: 'setup',
        method: 'GET',
        path: META_PATH,
        status: 200,
        ts: base.ts ?? 1250,
        actor: 'user_a',
        ...(base.contentType ? { contentType: base.contentType } : {}),
        ...(base.body !== undefined ? { body: base.body } : {}),
        ...(base.json !== undefined ? { json: base.json } : {}),
      }),
      entry('ex_ctrl', {
        arm: 'control',
        method: 'POST',
        path: '/api/notes/note_000001/archive',
        status: 403,
        ts: 1500,
        actor: 'user_b',
        json: { error: 'forbidden' },
      }),
      entry('ex_probe', {
        arm: 'probe',
        method: 'POST',
        path: ARCHIVE_PATH,
        status: 200,
        ts: 1750,
        actor: 'user_b',
        json: { id: MINTED },
      }),
      entry('ex_rb', {
        arm: 'control',
        method: 'GET',
        path: META_PATH,
        status: 200,
        ts: 2000,
        actor: 'user_a',
        ...(rb.contentType ? { contentType: rb.contentType } : {}),
        ...(rb.body !== undefined ? { body: rb.body } : {}),
        ...(rb.json !== undefined ? { json: rb.json } : {}),
      }),
    ])
  // Preserved TP: post-setup JSON baseline -> changed JSON readback confirms.
  const tp = run({ json: { id: MINTED, wordCount: 4 } }, { json: { id: MINTED, wordCount: 3 } })
  assert.equal(tp.confirmed, true, tp.reason)
  // FIX-QA-08B119959: JSON baseline -> non-JSON SSO shell readback rejects.
  assert.equal(
    run({ json: { id: MINTED, wordCount: 4 } }, { contentType: 'text/html', body: SSO_SHELL })
      .confirmed,
    false,
  )
  // R3-05 bypass #1: non-JSON SSO shell baseline -> unchanged JSON readback rejects.
  assert.equal(
    run({ contentType: 'text/html', body: SSO_SHELL }, { json: { id: MINTED, wordCount: 4 } })
      .confirmed,
    false,
  )
  // R3-05 bypass #2: HTTP-200 JSON denial envelope baseline -> unchanged JSON readback rejects.
  assert.equal(
    run({ json: { ok: false, error: 'session_expired' } }, { json: { id: MINTED, wordCount: 4 } })
      .confirmed,
    false,
  )
  // R3-05 bypass #3: JSON string-primitive readback -> rejects (must be structured JSON object/array).
  assert.equal(
    run(
      { json: { id: MINTED, wordCount: 4 } },
      { json: SSO_SHELL, body: JSON.stringify(SSO_SHELL) },
    ).confirmed,
    false,
  )
  // R3-05 bypass #4: pre-setup JSON baseline (before setupEx) -> rejects (delta attributable to setupEx).
  assert.equal(
    run(
      { ts: 500, json: { exists: false, wordCount: 0 } },
      { json: { exists: true, wordCount: 4 } },
    ).confirmed,
    false,
  )
})

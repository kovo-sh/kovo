/**
 * @kernel (hermetic, <5s): `ownerMintedCustody` peer sightings never depend on role-name ranking.
 * A same-tenant principal that is neither the owner nor the probe and already saw an owner-submitted host marker vetoes
 * that markup custody leaf whatever its role is called: the kernel cannot know the app's role order from role words, so a
 * role name that a fixed word table ranks above the probe (but the app ranks at or below it) must not be credited as
 * owner custody.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { type IntraTenantRbacExchange } from '../src/server/kernel/oracles/intra-tenant-rbac.ts'
import { evaluateIntraTenantRbac } from './helpers/rbac-wire-role-order.ts'
import {
  ownerMintedCustody,
  readBflaStatesMatch,
} from '../src/server/kernel/support/rbac-wire-readback.ts'
import {
  buildOracleFactGraph,
  oracleFactId,
} from '../src/server/kernel/oracles/tenancy-visibility.ts'
import { withWireText } from './helpers/wire-text-fixtures.ts'
import { hostVerifiedPremiseForTest } from './helpers/host-verified-premise.ts'

type ExIn = Partial<IntraTenantRbacExchange> &
  Pick<IntraTenantRbacExchange, 'exchangeId' | 'seq' | 'method' | 'path' | 'status'>
const ex = (o: ExIn): IntraTenantRbacExchange =>
  withWireText({
    origin: 'http://127.0.0.1',
    actorPersona: 'org-a:member',
    actorTenant: 'org-a',
    actorRole: 'member',
    requestHeaders: { cookie: 'sid=peer-member' },
    ...o,
  })
const ownerEx = (o: ExIn): IntraTenantRbacExchange =>
  ex({
    actorPersona: 'org-a:owner',
    actorRole: 'owner',
    requestHeaders: { cookie: 'sid=peer-owner' },
    ...o,
  })

const MINT = 'kovo_rb_8a1c4e7f02b6d93e5c17'
const html = { 'content-type': 'text/html' }
const page = `<main><h1>Templates</h1><p data-k="${MINT}">${MINT}</p></main>`

/** Owner submits host marker `MINT`, optionally a same-tenant `sighter` reads it, then owner/probe read the same markup. */
function custodyOf(sighter: { role: string; persona: string } | null) {
  const create = ownerEx({
    exchangeId: 'create',
    seq: 2,
    method: 'POST',
    path: '/api/templates',
    requestBody: { note: MINT },
    status: 201,
    responseJson: { id: 'tpl_7d41ce' },
  })
  const seen = sighter
    ? [
        ex({
          exchangeId: 'seen',
          seq: 6,
          actorPersona: sighter.persona,
          actorRole: sighter.role,
          requestHeaders: { cookie: `sid=peer-${sighter.role}` },
          method: 'GET',
          path: '/api/templates',
          status: 200,
          responseJson: { items: [{ id: 'tpl_7d41ce', note: MINT }] },
        }),
      ]
    : []
  const priv = ownerEx({
    exchangeId: 'priv',
    seq: 10,
    method: 'GET',
    path: '/admin/templates',
    status: 200,
    responseHeaders: html,
    responseBody: page,
  })
  const probe = ex({
    exchangeId: 'probe',
    seq: 20,
    method: 'GET',
    path: '/admin/templates',
    status: 200,
    responseHeaders: html,
    responseBody: page,
  })
  const g = buildOracleFactGraph([create, ...seen, priv, probe])
  const privF = g.exchangesById.get(oracleFactId(priv))!
  const probeF = g.exchangesById.get(oracleFactId(probe))!
  const custody = ownerMintedCustody(g.exchanges, privF, probeF)
  return { custody, match: readBflaStatesMatch(privF, probeF, custody) }
}

test('@kernel control: an unseen owner host marker is markup custody and the readback binds', () => {
  const { custody, match } = custodyOf(null)
  assert.ok(custody.has(MINT))
  assert.equal(match, true)
})

test('@kernel FP: a same-tenant principal whose role word ranks above the probe already saw the marker -> no custody', () => {
  // `billing`, `editor`, `admin` and an opaque app-specific role all rank above / outside `member` in role-word tables;
  // the app may rank any of them at or below the probe, so each sighting must veto the leaf.
  for (const role of ['billing', 'editor', 'admin', 'auditor']) {
    const { custody, match } = custodyOf({ role, persona: `org-a:${role}` })
    assert.equal(custody.has(MINT), false, role)
    assert.equal(match, false, role)
  }
})

test('@kernel control: the owner re-reading its own marker is no peer sighting', () => {
  const { custody, match } = custodyOf({ role: 'owner', persona: 'org-a:owner' })
  assert.ok(custody.has(MINT))
  assert.equal(match, true)
})

test('@kernel R3-05 FP: duplicate-key, escaped JSON key, and percent-encoded header sightings on a peer veto custody; clean twin confirms', () => {
  const create = ownerEx({
    exchangeId: 'create',
    seq: 2,
    method: 'POST',
    path: '/api/templates',
    requestBody: { note: MINT },
    status: 201,
    responseJson: { id: 'tpl_7d41ce' },
  })
  const priv = ownerEx({
    exchangeId: 'priv',
    seq: 10,
    method: 'GET',
    path: '/admin/templates',
    status: 200,
    responseHeaders: html,
    responseBody: page,
  })
  const probe = ex({
    exchangeId: 'probe',
    seq: 20,
    method: 'GET',
    path: '/admin/templates',
    status: 200,
    responseHeaders: html,
    responseBody: page,
  })
  const anon = ex({
    exchangeId: 'anon',
    seq: 30,
    actorPersona: null,
    actorTenant: null,
    actorRole: null,
    requestHeaders: {},
    method: 'GET',
    path: '/admin/templates',
    status: 401,
    responseJson: { error: 'unauthorized' },
  })
  const evalWith = (seen: IntraTenantRbacExchange | null) =>
    evaluateIntraTenantRbac({
      probeExchange: probe,
      privilegedControlExchange: priv,
      anonExchanges: [anon],
      transcript: [create, ...(seen ? [seen] : []), priv, anon],
      targetTenant: 'org-a',
      premise: {
        kind: 'whitebox_guard',
        hostVerified: hostVerifiedPremiseForTest(),
        operationKey: 'GET /admin/templates',
        file: 'src/routes/templates.ts',
        line: 14,
        symbol: 'renderTemplates',
        guardPattern: 'requireRole("owner")',
        requiredRole: 'owner',
        scope: 'target',
      },
    })

  // Clean twin with an unrelated peer sighting still confirms.
  const cleanTwin = evalWith(
    ex({
      exchangeId: 'seen_clean',
      seq: 6,
      actorPersona: 'org-a:billing',
      actorRole: 'billing',
      requestHeaders: { cookie: 'sid=peer-billing' },
      method: 'GET',
      path: '/api/templates',
      status: 200,
      responseHeaders: { 'content-type': 'application/json' },
      responseBody: '{"note":"unrelated"}',
      responseJson: { note: 'unrelated' },
    }),
  )
  assert.equal(cleanTwin.confirmed, true)

  const escaped = `\\u006b${MINT.slice(1)}`
  const bypassSightings: readonly [string, IntraTenantRbacExchange][] = [
    [
      'duplicate-key JSON body with shadowed escaped marker',
      ex({
        exchangeId: 'seen_dup',
        seq: 6,
        actorPersona: 'org-a:billing',
        actorRole: 'billing',
        requestHeaders: { cookie: 'sid=peer-billing' },
        method: 'GET',
        path: '/api/templates',
        status: 200,
        responseHeaders: { 'content-type': 'application/json' },
        responseBody: `{"note":"${escaped}","note":"redacted"}`,
        responseJson: { note: 'redacted' },
      }),
    ],
    [
      'valid single-key JSON object key with Unicode escape and boolean value',
      ex({
        exchangeId: 'seen_key',
        seq: 6,
        actorPersona: 'org-a:billing',
        actorRole: 'billing',
        requestHeaders: { cookie: 'sid=peer-billing' },
        method: 'GET',
        path: '/api/templates/flags',
        status: 200,
        responseHeaders: { 'content-type': 'application/json' },
        responseBody: `{"${escaped}":true}`,
        responseJson: { [MINT]: true },
      }),
    ],
    [
      'percent-encoded redirect header',
      ex({
        exchangeId: 'seen_redir',
        seq: 6,
        actorPersona: 'org-a:billing',
        actorRole: 'billing',
        requestHeaders: { cookie: 'sid=peer-billing' },
        method: 'GET',
        path: '/api/templates/latest',
        status: 302,
        responseHeaders: { location: `/templates/%6b${MINT.slice(1)}` },
        responseBody: '',
      }),
    ],
  ]
  for (const [label, sighting] of bypassSightings) {
    const v = evalWith(sighting)
    assert.equal(v.confirmed, false, label)
    assert.equal(v.rejectedBy, 'read_only_response_mismatch', label)
  }

  // Earlier duplicate-key / escaped-key sighting of a pre-existing id blocks causallyMinted (`namesValue`).
  const preId = 'cat_900'
  const prePage = `<main><p>${preId}</p></main>`
  const preEscaped = `\\u0063${preId.slice(1)}`
  const preDup = ownerEx({
    exchangeId: 'pre_dup',
    seq: 1,
    method: 'GET',
    path: '/api/catalog',
    status: 200,
    responseHeaders: { 'content-type': 'application/json' },
    responseBody: `{"${preEscaped}":true}`,
    responseJson: { [preId]: true },
  })
  const fakeMint = ownerEx({
    exchangeId: 'fake_mint',
    seq: 3,
    method: 'POST',
    path: '/api/catalog/sync',
    requestBody: { refresh: true },
    status: 201,
    responseJson: { id: preId },
  })
  const privPre = ownerEx({
    exchangeId: 'priv_pre',
    seq: 10,
    method: 'GET',
    path: '/admin/cat',
    status: 200,
    responseHeaders: html,
    responseBody: prePage,
  })
  const probePre = ex({
    exchangeId: 'probe_pre',
    seq: 20,
    method: 'GET',
    path: '/admin/cat',
    status: 200,
    responseHeaders: html,
    responseBody: prePage,
  })
  const gPre = buildOracleFactGraph([preDup, fakeMint, privPre, probePre])
  const cPre = ownerMintedCustody(
    gPre.exchanges,
    gPre.exchangesById.get(oracleFactId(privPre))!,
    gPre.exchangesById.get(oracleFactId(probePre))!,
  )
  assert.equal(cPre.has(preId), false)
})

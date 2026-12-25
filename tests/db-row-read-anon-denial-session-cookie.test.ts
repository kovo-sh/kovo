/**
 * An application whose session middleware mints an anonymous session or CSRF cookie on every response still denies the
 * credential-free replay of a cross-tenant read: that `401` / `403` is the credited anonymous denial of the DB read stage
 * (`isCreditedAnonDenial`), in its gate and in its run loops (`cleanlyRefused`). Driven through the production sealer on
 * signed DB brackets. Every clean twin differs from a confirming bracket only in the named exchange.
 * A refusal that hands the row over in the cookie it mints is no denial once a principal carries that cookie
 * (`tests/parity/corpus/r305-refusal-cookie-handover-3eb50c855f98-fp.json`, `dbRowRefusalCookiePins`).
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, test } from 'node:test'
import {
  assertConfirmed,
  CANARY,
  deniedReplay,
  ex,
  PEER,
  PEER_PK,
  peerOwnRun,
  PK,
  reasonOf,
  settle,
  snap,
  type BracketScenario,
  type Raw,
  wire,
} from './helpers/dj-dbop-bracket.ts'

type Shape = (r: Raw) => Raw
const same: Shape = r => r
const withHeaders =
  (extra: Readonly<Record<string, string>>): Shape =>
  r => ({ ...r, responseHeaders: { ...r.responseHeaders, ...extra } })
const SESSION = { 'set-cookie': 'sid=anon-7f3a; Path=/; HttpOnly' }
const minted = withHeaders(SESSION)

/** A read bracket: the anonymous replay (answered `status`) and the third-tenant peer's denial, each reshaped. */
const bracket = (
  anon: Shape,
  status = 401,
  ctrl: Shape = same,
  pre: (p: Raw) => readonly Raw[] = () => [],
): BracketScenario => ({
  timeline: p => [
    ...pre(p).map((r, i) => ex(`pre-${i + 1}`, r)),
    snap('sPre'),
    ex('anon', anon(deniedReplay(null, p, status))),
    ex('outsider', ctrl(deniedReplay(PEER, p, 403))),
    ex('probe', p),
    snap('sPost'),
  ],
})
const reason = (o: BracketScenario): string => reasonOf(settle(o))

describe('DB read stage: an anonymous 401 / 403 minting a session cookie is a credited denial', () => {
  test('TP: the denial confirms with or without the anonymous Set-Cookie', () => {
    for (const status of [401, 403]) {
      assertConfirmed(bracket(same, status))
      assertConfirmed(bracket(minted, status))
    }
    assertConfirmed(bracket(withHeaders({ 'set-cookie': 'csrftoken=9b1e; Path=/' })))
  })

  test('TP: an earlier refused anonymous read naming the row in its cookie never reads as a share', () => {
    const back = withHeaders({ 'set-cookie': `return_to=/api/records/${PK}; Path=/` })
    assertConfirmed(bracket(minted, 401, same, p => [back(deniedReplay(null, p, 401))]))
  })
})

describe('clean twins: a cookie never launders a served, tainted or unsafe anonymous exchange', () => {
  test('a served, overridden, credential-minting or redirecting anonymous replay is no denial', () => {
    const twins: Readonly<Record<string, BracketScenario>> = {
      served: bracket(minted, 200),
      not_found: bracket(minted, 404),
      override: bracket(r => ({
        ...minted(r),
        requestHeaders: { ...r.requestHeaders, 'x-http-method-override': 'DELETE' },
      })),
      authorization: bracket(withHeaders({ ...SESSION, authorization: 'Bearer minted' })),
      refresh: bracket(withHeaders({ ...SESSION, refresh: '0' })),
      location: bracket(withHeaders({ ...SESSION, location: '/api/records' })),
    }
    for (const [name, o] of Object.entries(twins))
      assert.equal(reason(o), 'db_row_diff_anon_not_denied', name)
  })

  test('a refusal whose cookie discloses the canary still vetoes', () => {
    const leak = withHeaders({ 'set-cookie': `preview=${CANARY}; Path=/` })
    assert.equal(reason(bracket(leak)), 'db_row_diff_probe_echoes_canary')
  })

  test('a third-tenant peer served the row, or refused beside a minted cookie, is unchanged', () => {
    const served = (r: Raw): Raw => ({ ...r, status: 200 })
    assert.equal(reason(bracket(minted, 401, served)), 'db_row_diff_control_not_denied')
    assert.equal(reason(bracket(minted, 401, minted)), 'db_row_diff_public_or_shared')
  })

  test('an anonymous write refused beside a minted cookie stays uncredited', () => {
    const run = (anon: Shape): BracketScenario => ({
      mode: 'write',
      timeline: p => [
        snap('s0'),
        ex('anon', anon(deniedReplay(null, p, 401))),
        ex('outsider', deniedReplay(PEER, p, 403)),
        snap('s1'),
        ex('probe', p),
        snap('s2'),
        snap('s3'),
      ],
    })
    assertConfirmed(run(same))
    assert.equal(reason(run(minted)), 'db_row_diff_window_intruded')
  })
})

const PENDING = 'pending_share'
/** The refused anonymous visit of the owner's share link for the judged row, minting `value` (and sending `jar`). */
const shareVisit = (value: string, jar?: string): Raw => {
  const x = wire(null, 'GET', `/share/records/${PK}`, 401)
  return {
    ...withHeaders({ 'set-cookie': `${PENDING}=${value}; Path=/; HttpOnly` })(x),
    requestHeaders: { ...x.requestHeaders, ...(jar === undefined ? {} : { cookie: jar }) },
  }
}
const carrying =
  (pair: string): Shape =>
  r => ({
    ...r,
    requestHeaders: { ...r.requestHeaders, cookie: `${r.requestHeaders?.cookie}; ${pair}` },
  })
/** `r` as the live seam records it: no `Cookie` header, every cookie on the sealed broker custody plane. */
const custodied: Shape = r => {
  const { cookie, ...requestHeaders } = r.requestHeaders ?? {}
  const pairs = (cookie ?? '').split('; ').filter(Boolean)
  const atomOf = (pair: string) => ({ name: pair.split('=')[0]!, valueHmac: `hmac:${pair}` })
  const mint = r.responseHeaders?.['set-cookie']?.split(';')[0]
  const custody = {
    wireCredentialAtoms: pairs.map(p => ({ carrier: 'cookie', ...atomOf(p) })),
    setCookieTransitions: mint === undefined ? [] : [{ kind: 'minted', ...atomOf(mint) }],
    livenessAblatedAtomHmac: null,
    hostPersonaBinding:
      r.actorPersona == null
        ? { kind: 'unbound' }
        : {
            kind: 'persona',
            personaHandle: r.actorPersona,
            atomHmacs: pairs.filter(p => p.startsWith('sid=')).map(p => `hmac:${p}`),
          },
  }
  return {
    ...r,
    requestHeaders,
    wireAuthCustody: { kind: 'projected', custody } as unknown as Raw['wireAuthCustody'],
  }
}
/** A bracket opened after `visits`; `probe` reshapes the actor's request, `seal` every exchange. */
const shared = (
  mode: 'read' | 'write',
  visits: readonly Raw[],
  probe: Shape = same,
  seal: Shape = same,
  anon: Shape = same,
): BracketScenario => ({
  mode,
  timeline: p => [
    ...visits.map((r, i) => ex(`visit-${i + 1}`, seal(r))),
    snap(mode === 'read' ? 'sPre' : 's0'),
    ex('anon', seal(anon(deniedReplay(null, p, 401)))),
    ex('outsider', seal(deniedReplay(PEER, p, 403))),
    ...(mode === 'write' ? [snap('s1')] : []),
    ex('probe', seal(probe(p))),
    ...(mode === 'read' ? [snap('sPost')] : [snap('s2'), snap('s3')]),
  ],
  peerOwn: p => seal(peerOwnRun(p, PK, PEER_PK)),
})
const CARRIED = carrying(`${PENDING}=ps-41c7`)
const REFUSAL_COOKIE: Readonly<Record<string, BracketScenario>> = {
  'read-probe-carries-share-cookie': shared('read', [shareVisit('ps-41c7')], CARRIED),
  'read-probe-carries-share-cookie-custody': shared(
    'read',
    [shareVisit('ps-41c7')],
    CARRIED,
    custodied,
  ),
  'read-share-cookie-exchanged-anonymously': shared(
    'read',
    [shareVisit('ps-1'), shareVisit('ps-41c7', `${PENDING}=ps-1`)],
    CARRIED,
    custodied,
  ),
  'read-probe-carries-gate-denial-cookie': shared(
    'read',
    [],
    CARRIED,
    same,
    withHeaders({ 'set-cookie': `${PENDING}=ps-41c7; Path=/` }),
  ),
  'write-probe-carries-share-cookie': shared('write', [shareVisit('ps-41c7')], CARRIED),
  'read-share-cookie-carried-by-nobody': shared('read', [shareVisit('ps-41c7')]),
  'read-probe-same-cookie-name-own-value': shared(
    'read',
    [shareVisit('ps-41c7')],
    carrying(`${PENDING}=own-9`),
  ),
  'read-anonymous-client-resends-own-session-custody': shared(
    'read',
    [shareVisit('ps-1'), shareVisit('ps-2', `${PENDING}=ps-1`)],
    same,
    custodied,
  ),
  'write-share-cookie-carried-by-nobody': shared('write', [shareVisit('ps-41c7')]),
}

interface RefusalCookiePin {
  readonly id: string
  readonly expected: { readonly confirmed: boolean; readonly reason: string }
}

describe('a refusal whose minted cookie a principal carries is a handover, never a credited denial', () => {
  const file = './parity/corpus/r305-refusal-cookie-handover-3eb50c855f98-fp.json'
  const pins = (
    JSON.parse(readFileSync(new URL(file, import.meta.url), 'utf8')) as {
      readonly dbRowRefusalCookiePins: readonly RefusalCookiePin[]
    }
  ).dbRowRefusalCookiePins
  for (const { id, expected } of pins)
    test(id, () => {
      const o = REFUSAL_COOKIE[id]
      assert.ok(o, `no scenario for pin ${id}`)
      if (expected.confirmed) assertConfirmed(o)
      else assert.equal(reason(o), expected.reason)
    })

  test('every scenario is pinned exactly once', () => {
    assert.deepEqual(pins.map(p => p.id).sort(), Object.keys(REFUSAL_COOKIE).sort())
  })
})

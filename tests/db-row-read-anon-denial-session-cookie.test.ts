/**
 * An application whose session middleware mints an anonymous session or CSRF cookie on every response still denies the
 * credential-free replay of a cross-tenant read: that `401` / `403` is the credited anonymous denial of the DB read stage
 * (`isCreditedAnonDenial`), in its gate and in its run loops (`cleanlyRefused`). Driven through the production sealer on
 * signed DB brackets. Every clean twin differs from a confirming bracket only in the named exchange.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import {
  assertConfirmed,
  CANARY,
  deniedReplay,
  ex,
  PEER,
  PK,
  reasonOf,
  settle,
  snap,
  type BracketScenario,
  type Raw,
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

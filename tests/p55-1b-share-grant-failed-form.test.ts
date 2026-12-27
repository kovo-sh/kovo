// @kernel
/**
 * P55-1B (R3-05): a share form refused by validation and served back as a `200` HTML page is no effective grant, so it
 * never vetoes the probe window. Beside it, every page that may follow a landed grant on the same route still vetoes.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import {
  oracleFactId,
  type OracleExchangeLike,
} from '../src/server/kernel/fact-graph/oracle-fact-adapter.ts'
import { windowGrantVetoes } from '../src/server/kernel/support/tenancy-prior-grant-scope.ts'
import {
  buildOracleFactGraph,
  isEffectiveGrant,
} from '../src/server/kernel/support/share-grant-visibility.ts'

type Ex = OracleExchangeLike
const JSON_HDR = { 'content-type': 'application/json' }
const HTML_HDR = { 'content-type': 'text/html; charset=utf-8' }
const FORM_HDR = { 'content-type': 'application/x-www-form-urlencoded' }
const ownerA = { actorPersona: 'principal_a', actorTenant: 'org-a', actorRole: 'owner' } as const
const memberB = { actorPersona: 'principal_b', actorTenant: 'org-b', actorRole: 'member' } as const
const SHARE = '/docs/doc_9/share'
const ex = (id: string, seq: number, over: Partial<Ex>): Ex => ({
  exchangeId: id,
  seq,
  sentOrder: seq,
  doneOrder: seq + 1,
  origin: 'http://127.0.0.1:49433',
  method: 'GET',
  path: '/',
  status: 200,
  actorPersona: null,
  actorTenant: null,
  responseHeaders: JSON_HDR,
  ...over,
})
const setup = ex('setup', 10, {
  ...ownerA,
  method: 'POST',
  path: '/docs',
  requestHeaders: JSON_HDR,
  requestBody: { title: 'Plan' },
  status: 201,
  responseJson: { id: 'doc_9', title: 'Plan' },
})
const probe = ex('prb', 30, {
  ...memberB,
  path: '/docs/doc_9',
  responseJson: { id: 'doc_9', title: 'Plan' },
})

const REFUSED_INPUT = '<input type="email" name="grantee" value="principal_b" aria-invalid="true">'
const page = (input: string, after = '', action = SHARE): string =>
  `<!doctype html><html><body><h1>Share</h1><form method="post" action="${action}">` +
  `<input type="hidden" name="csrf" value="rotated">${input}` +
  '<select name="role"><option value="viewer" selected>Viewer</option></select>' +
  `<button type="submit">Send</button></form>${after}</body></html>`
const BODY = 'csrf=first&grantee=principal_b&role=viewer'
const share = (responseBody: string, over: Partial<Ex> = {}): Ex =>
  ex('share', 20, {
    ...ownerA,
    method: 'POST',
    path: SHARE,
    requestHeaders: FORM_HDR,
    requestBody: BODY,
    responseHeaders: HTML_HDR,
    responseBody,
    ...over,
  })
const factOf = (g: Ex) => buildOracleFactGraph([g]).exchangesById.get(oracleFactId(g))!
const vetoes = (g: Ex): boolean =>
  windowGrantVetoes(
    { probeExchange: probe, victimSetupExchange: setup, priorRunGrants: [] },
    g,
    factOf(g),
    { anchor: setup, end: probe },
    'org-a',
    true,
  )
const assertGrant = (g: Ex, want: boolean, name: string): void => {
  assert.equal(isEffectiveGrant(factOf(g), g.isShareOrGrantMutation), want, `${name}: grant`)
  assert.equal(vetoes(g), want, `${name}: window veto`)
}

describe('P55-1B: a refused share form served back as a 200 page', () => {
  it('TP: the refused form is no effective grant and never vetoes', () => {
    assertGrant(share(page(REFUSED_INPUT)), false, 'explicit action')
    assertGrant(share(page(REFUSED_INPUT, '', '')), false, 'action is the document URL')
    assertGrant(
      share(page(REFUSED_INPUT, '<p>Enter a valid address.</p>'), { isShareOrGrantMutation: true }),
      false,
      'the grant label names the route, not the outcome',
    )
  })

  it('FP: a genuine grant on the same route keeps the veto', () => {
    const plain = '<input type="email" name="grantee" value="principal_b">'
    const pages: readonly (readonly [string, string])[] = [
      ['success page, no form', '<!doctype html><html><body><p>Shared</p></body></html>'],
      ['form echoed, nothing refused', page(plain)],
      ['aria-invalid=false', page(plain.replace('>', ' aria-invalid="false">'))],
      [
        'reset form, blank field marked',
        page('<input type="email" name="grantee" value="" aria-invalid="true">'),
      ],
      ['grantee also listed as a member', page(REFUSED_INPUT, '<ul><li>Principal_B</li></ul>')],
      ['refused form posts elsewhere', page(REFUSED_INPUT, '', '/docs/doc_9/rename')],
      ['refused control outside the form', page('', REFUSED_INPUT)],
      ['refused control in a comment', page(`${plain}<!-- ${REFUSED_INPUT} -->`)],
      ['refused control is hidden', page(REFUSED_INPUT.replace('"email"', '"hidden"'))],
      ['page cut inside a tag', `${page(REFUSED_INPUT)}<p class="`],
    ]
    for (const [name, html] of pages) assertGrant(share(html), true, name)
    assertGrant(
      share('', {
        requestHeaders: JSON_HDR,
        requestBody: { grantee: 'principal_b', role: 'viewer' },
        responseHeaders: JSON_HDR,
        responseBody: undefined,
        status: 201,
        responseJson: { id: 'sh_1', docId: 'doc_9', grantee: 'principal_b', role: 'viewer' },
      }),
      true,
      'JSON share write',
    )
  })

  it('FP: a refused-looking page beside a possible partial or session grant keeps the veto', () => {
    const html = page(REFUSED_INPUT)
    const cases: readonly (readonly [string, Partial<Ex>])[] = [
      ['repeated recipient', { requestBody: `${BODY}&grantee=principal_c` }],
      ['undeclared field', { requestBody: `${BODY}&notify=principal_c` }],
      ['set-cookie', { responseHeaders: { ...HTML_HDR, 'set-cookie': 'grant=g7Kq2' } }],
      ['refresh', { responseHeaders: { ...HTML_HDR, refresh: '0; url=/docs/doc_9' } }],
      ['not a 200', { status: 201 }],
      ['not HTML', { responseHeaders: { 'content-type': 'text/plain' } }],
    ]
    for (const [name, over] of cases) assertGrant(share(html, over), true, name)
    const bulk = page(REFUSED_INPUT.replace('principal_b', 'principal_b,bad'))
    assertGrant(share(bulk, { requestBody: 'grantee=principal_b%2Cbad' }), true, 'bulk list value')
    for (const key of ['grantee[]', 'grantee[0]']) {
      const rows = page(REFUSED_INPUT.replace('"grantee"', `"${key}"`))
      const requestBody = `${encodeURIComponent(key)}=principal_b`
      assertGrant(share(rows, { requestBody }), true, `bulk row ${key}`)
    }
  })

  it('FP: a refused form never clears the genuine grant that follows it', () => {
    const run = [share(page(REFUSED_INPUT)), share('<p>Shared</p>', { exchangeId: 'share2' })]
    assert.deepEqual(run.map(vetoes), [false, true])
  })
})

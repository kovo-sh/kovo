/**
 * @kernel
 * Audit Round 5 `R5B-04` / `R5B-05` (R3-05 kernel lane), Rung-1 TP twins + clean twins over the pinned corpus rounds.
 *
 *  - R5B-04 (`tenancy-created-id-html-read.ts` `anchorLeaked`): an anonymous 2xx response vetoes the read-mode HTML
 *    anchor when any whole token of it names the object or it carries the canary, except at a proven non-identity
 *    position (`maxlength="42"`, `Date: ... 09:42:17`, `Content-Length: 42`; P0 8641fef4ad).
 *  - R5B-05 (`missing-authentication-unauth-read.ts` setup-write guard): the CWE-306 arm credits an anonymous setup
 *    write refused by the ONE `peerAnonRefused` rule (`tenancy-peer-isolation.ts`): a `401` / `403` or a cookie-session
 *    login bounce, never a PRG `302 /api/items/<id>`, a `404`, or a round whose other tenant reads the object.
 * Synthetic generic fixtures only (`owner_b` / `member_a`, `tenant-a` / `tenant-b`); defensive QA verification.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, it } from 'node:test'
import { createKernel } from '../src/server/kernel/index.ts'
import { corpusTenancyInput, type PinnedCorpusCase } from './helpers/ep-corpus-tenancy-input.ts'
import { judgeRecordedTenancy } from './helpers/recorded-tenancy-round.ts'

type Ex = PinnedCorpusCase['exchanges'][number]
type Case = PinnedCorpusCase & { readonly tenancyPin: { anon: string[] } }
const readCase = (id: string): Case =>
  JSON.parse(readFileSync(new URL(`./parity/corpus/${id}.json`, import.meta.url), 'utf8')) as Case
const kernel = createKernel()
const verdict = (c: Case): string => {
  const v = judgeRecordedTenancy(corpusTenancyInput(c))
  return v.confirmed ? 'confirmed' : `tenancy_canary/${v.rejectedBy}`
}
const patch = (c: Case, id: string, over: Partial<Ex>): Case => {
  const out = structuredClone(c) as Case & { exchanges: Ex[] }
  const at = out.exchanges.findIndex(e => e.id === id)
  assert.ok(at >= 0, `${c.id}: no exchange ${id}`)
  out.exchanges[at] = { ...out.exchanges[at]!, ...over }
  return out
}
/** `c` plus one anonymous `GET` control served `200` (an extra anonymous page of the round). */
const withAnonPage = (
  c: Case,
  path: string,
  body: string,
  headers: Record<string, string> = {},
): Case => {
  const out = structuredClone(c) as Case & { exchanges: Ex[] }
  const id = 'anon_extra'
  out.exchanges.push({
    id,
    arm: 'control',
    method: 'GET',
    pathAndQuery: path,
    persona: null,
    status: 200,
    responseHeaders: { 'content-type': 'text/html; charset=utf-8', ...headers },
    body,
  })
  out.tenancyPin.anon.push(id)
  return out
}

const HTML_TP = readCase('r305-r5k2-unauth-html-tp')
const HTML_FP = readCase('r305-r5k2-html-anchor-fp')
const UNAUTH_TP = readCase('r305-wru-gap1-missing-auth-read-private-note-tp')
const SETUP_FP = readCase('r305-r5k2-setup-redirect-fp')
const UNBOUND = 'tenancy_canary/victim_object_binding_missing'
const UNGUARDED = 'tenancy_canary/missing_same_operation_denied_control'
const CANARY = /kovo_tc_[0-9a-f]{32}/.exec(JSON.stringify(HTML_TP.exchanges))![0]

describe('R5B-04: the anonymous-response veto of the read-mode HTML anchor addresses the object', () => {
  it('TP twin: a noisy anonymous login landing (Date, maxlength="42") confirms (now an open policy, Tier 2)', () => {
    assert.equal(HTML_TP.expected.confirmed, false)
    assert.equal(verdict(HTML_TP), 'tenancy_canary/effect_policy_open')
  })

  it('TP twin: form-length, size, CSS-unit and Date noise on another anonymous page stays a confirm', () => {
    const noisy = withAnonPage(
      HTML_TP,
      '/about/',
      '<div style="width: 42px"><textarea maxlength="42" rows="42"></textarea><input size=42></div>',
      { date: 'Tue, 24 Mar 2026 09:42:17 GMT' },
    )
    assert.equal(verdict(noisy), 'tenancy_canary/effect_policy_open')
  })

  it('clean twin pin: an anonymous listing tagging `data-id="42"` rejects', () => {
    assert.equal(HTML_FP.expected.confirmed, false)
    assert.equal(verdict(HTML_FP), 'tenancy_canary/effect_policy_open')
  })

  const leaks: readonly (readonly [string, string, string, Record<string, string>?])[] = [
    ['an href to the object', '/recent/', '<a href="/submissions/42/">latest</a>'],
    ['a query href naming it', '/recent/', '<a href="/s?submission=42">latest</a>'],
    ['embedded JSON id key', '/recent/', '<script id="__NEXT_DATA__">{"submissionId":42}</script>'],
    ['a form control value', '/recent/', '<select><option value="42">latest</option></select>'],
    ['a visible text token', '/recent/', '<p>42 visitors</p>'],
    ['the canary', '/recent/', `<p>${CANARY}</p>`],
    ['an id-named header', '/recent/', '<p>ok</p>', { 'x-submission-id': '42' }],
    [
      'an unparsed JSON listing',
      '/api/public/submissions',
      ')]}\'\n[{"id":42}]',
      { 'content-type': 'application/json' },
    ],
    ['a JSON count', '/api/public/stats', '{"total":42}', { 'content-type': 'application/json' }],
  ]
  for (const [name, path, body, headers] of leaks)
    it(`clean twin: an anonymous 2xx carrying ${name} rejects`, () => {
      assert.notEqual(verdict(withAnonPage(HTML_TP, path, body, headers)), 'confirmed')
    })

  it('clean twin: the anonymous show-page read served 200 rejects', () => {
    assert.notEqual(
      verdict(
        patch(HTML_TP, 'anon_same_object', { status: 200, responseHeaders: {}, body: '<p>x</p>' }),
      ),
      'confirmed',
    )
  })
})

describe('R5B-05: the CWE-306 setup-write guard shares the peer login-bounce refusal', () => {
  const anonSetup = (status: number, headers: Record<string, string>) =>
    patch(UNAUTH_TP, 'anon_setup', { status, responseHeaders: headers, body: '' })
  const publicRead = (c: Case): Case => {
    const served = c.exchanges.find(e => e.id === 'prb')!
    return patch(c, 'tenant_b_read', { status: 200, body: served.body })
  }

  it('TP twin: the 401 setup guard still confirms', () => {
    assert.equal(verdict(UNAUTH_TP), 'confirmed')
  })

  for (const [name, status, location] of [
    ['302 /login', 302, '/login'],
    ['302 /login?next=', 302, '/login?next=/api/items'],
    ['303 /accounts/login/', 303, '/accounts/login/'],
  ] as const)
    it(`TP twin: a cookie-session ${name} setup bounce confirms; a public read of it rejects`, () => {
      const c = anonSetup(status, { location })
      assert.equal(verdict(c), 'confirmed')
      assert.equal(verdict(publicRead(c)), UNGUARDED)
    })

  it('clean twin pin: a PRG redirect of the anonymous setup write rejects', () => {
    assert.equal(SETUP_FP.expected.confirmed, false)
    assert.equal(verdict(SETUP_FP), UNGUARDED)
  })

  for (const [name, status, headers] of [
    ['PRG 302 to an object page', 302, { location: '/api/items/n2049' }],
    ['404', 404, { 'content-type': 'application/json' }],
    ['200', 200, { 'content-type': 'application/json' }],
  ] as const)
    it(`clean twin: an anonymous setup write answered ${name} rejects`, () => {
      assert.equal(verdict(anonSetup(status, headers)), UNGUARDED)
    })
})

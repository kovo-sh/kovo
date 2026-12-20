// @kernel
/**
 * DJ-7 S2e Wave-0 paired acceptance spec: the wire-proven FOLLOWED login bounce (`followed-login-bounce.ts`) and its
 * wiring into the one anonymous-replay refusal primitive (`anon-replay-refusal.ts`). Every gap code has a unit pin; every
 * credited reading has a paired clean twin that differs in one wire fact and is refused; the arm's fact graph is a
 * required member (pmr-76a4ff907d03), and a graph that never followed the bounce reads exactly as before (HEAD equivalence). Facts are built by the real oracle fact adapter (sealed custody included).
 *
 * `objectIds` scoping (brief requirement): the fact builder's `objectIds` are structured ids only (`entityId`, UUID /
 * prefixed path segments, id-keyed query parameters, id-keyed JSON fields), never raw HTML text, so an incidental number
 * or id printed in a landing page never vetoes the bounce, while the same id in the landing URL does (pinned below).
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { htmlFormScopes } from '../src/server/core/http/html-wire-codec.ts'
import type { OracleExchangeLike } from '../src/server/kernel/fact-graph/oracle-fact-adapter.ts'
import type { EvidenceFactGraph, FactExchange } from '../src/server/kernel/fact-graph/types.ts'
import { buildOracleFactGraph } from '../src/server/kernel/oracles/tenancy-visibility.ts'
import type { AnonStateRefusalInput } from '../src/server/kernel/support/anon-refusal-witness.ts'
import {
  anonArmOf,
  anonIdentityOf,
  anonReplayRefusal,
  type AnonRefusalScope,
  type AnonReplayArm,
} from '../src/server/kernel/support/anon-replay-refusal.ts'
import {
  followedLoginBounce,
  isCustomElementName,
  type FollowedBounceGap,
} from '../src/server/kernel/support/followed-login-bounce.ts'
import type { TenancyCanaryExchange } from '../src/server/kernel/support/tenancy-types.ts'

const ORIGIN = 'http://127.0.0.1:4410'
const ITEM = '/admin/items/item_a1/view'
const HTML = { 'content-type': 'text/html; charset=utf-8' }
const JSONH = { 'content-type': 'application/json' }
const TENANT: Readonly<Record<string, string>> = { owner_a: 'tenant-a', member_b: 'tenant-b' }
const page = (body: string): string =>
  `<!DOCTYPE html><html><head><title>App</title></head><body>${body}</body></html>`
const LOGIN_FORM =
  '<form method="POST" action="/admin/login"><input type="hidden" name="_token" value="t"><label>Email' +
  '<input type="email" name="email"></label><label>Password<input type="password" name="password" ' +
  'autocomplete="current-password"></label><input type="checkbox" name="remember"><button>Sign in</button></form>'
const LOGIN = page(`<main>${LOGIN_FORM}</main>`)

interface Ex {
  readonly id: string
  readonly method?: string
  readonly path?: string
  readonly persona?: string | null
  readonly status: number
  readonly headers?: Readonly<Record<string, string>>
  readonly body?: string
  readonly extra?: Partial<OracleExchangeLike>
}
const x = (e: Ex, seq: number): OracleExchangeLike => ({
  exchangeId: e.id,
  seq,
  origin: ORIGIN,
  method: e.method ?? 'POST',
  path: e.path ?? ITEM,
  requestHeaders: e.persona ? { authorization: `Bearer ${e.persona}` } : {},
  status: e.status,
  responseHeaders: e.headers ?? JSONH,
  responseBody: e.body ?? '',
  actorPersona: e.persona ?? null,
  actorTenant: e.persona ? TENANT[e.persona]! : null,
  actorRole: e.persona ? 'member' : null,
  credentialFingerprint: e.persona ? `fp-${e.persona}` : null,
  ...e.extra,
})
const RECORD = '{"id":"item_a1","secret":"s"}'
const OWNER: Ex = { id: 'owner', persona: 'owner_a', status: 200, body: RECORD }
const PROBE: Ex = { id: 'probe', persona: 'member_b', status: 200, body: RECORD }
const bounce = (location: string, over: Partial<Ex> = {}): Ex => ({
  id: 'denied',
  status: 302,
  headers: { ...HTML, location },
  ...over,
})
const landing = (html: string, over: Partial<Ex> = {}): Ex => ({
  id: 'landing',
  method: 'GET',
  path: '/admin/login',
  status: 200,
  headers: HTML,
  body: html,
  ...over,
})

interface World {
  readonly graph: EvidenceFactGraph
  readonly fact: (id: string) => FactExchange
  readonly ex: (id: string) => TenancyCanaryExchange
}
function world(exs: readonly Ex[]): World {
  const raw = exs.map((e, i) => x(e, i + 1))
  const graph = buildOracleFactGraph(raw)
  const at = (id: string): number => raw.findIndex(r => r.exchangeId === id)
  return {
    graph,
    fact: id => graph.exchangesById.get(`${id}#${at(id) + 1}`)!,
    ex: id => raw[at(id)]! as TenancyCanaryExchange,
  }
}
const isAnonLanding = (g: FactExchange): boolean =>
  anonIdentityOf({ labelledAnon: g.isAnonymous, fingerprint: null, fact: g }) !== 'credentialed'
const read = (exs: readonly Ex[], id = 'denied') => {
  const w = world(exs)
  return followedLoginBounce(w.fact(id), w.graph, isAnonLanding)
}
const gapOf = (exs: readonly Ex[]): FollowedBounceGap | 'bounce' => {
  const r = read(exs)
  return r.kind === 'bounce' ? 'bounce' : r.gap
}
const pool = (b: Ex, ...rest: readonly Ex[]): readonly Ex[] => [OWNER, PROBE, b, ...rest]
const gate = (html: string): FollowedBounceGap | 'bounce' =>
  gapOf(pool(bounce('/admin/login'), landing(html)))

describe('DJ-7 S2e followedLoginBounce: redirect, divergence and landing legs', () => {
  it('credits a same-origin bounce to a sealed standalone login form (the vulnerable shape)', () => {
    const r = read(pool(bounce('/admin/login'), landing(LOGIN)))
    assert.equal(r.kind, 'bounce')
    assert.deepEqual(r.kind === 'bounce' ? r.landingIds : null, ['landing#4'])
  })

  it('not_redirect: a 401, a 200 or a substantive 302 is no followed bounce (typed 3xx fold)', () => {
    assert.equal(
      gapOf(pool({ ...bounce('/admin/login'), status: 401 }, landing(LOGIN))),
      'not_redirect',
    )
    assert.equal(
      gapOf(pool({ ...bounce('/admin/login'), status: 200 }, landing(LOGIN))),
      'not_redirect',
    )
    // Any 3xx the typed status fold reads as `redirect` (a method-preserving 307 here) is a redirect leg.
    assert.equal(gapOf(pool({ ...bounce('/admin/login'), status: 307 }, landing(LOGIN))), 'bounce')
    const substantive = bounce('/admin/login', {
      headers: { ...JSONH, location: '/admin/login' },
      body: RECORD,
    })
    assert.equal(gapOf(pool(substantive, landing(LOGIN))), 'not_redirect')
  })

  it('header_integrity: a repeated Location header fails closed', () => {
    const b = bounce('/admin/login', {
      headers: { ...HTML, location: '/admin/login', Location: '/admin/login' },
    })
    assert.equal(gapOf(pool(b, landing(LOGIN))), 'header_integrity')
  })

  it('location_unattested: a missing or comma-folded Location', () => {
    assert.equal(gapOf(pool(bounce('', { headers: HTML }), landing(LOGIN))), 'location_unattested')
    assert.equal(gapOf(pool(bounce('/admin/login,/x'), landing(LOGIN))), 'location_unattested')
  })

  it('cross_origin: a target on another origin (an IdP is out of this leaf)', () => {
    assert.equal(
      gapOf(pool(bounce('http://127.0.0.2:4410/admin/login'), landing(LOGIN))),
      'cross_origin',
    )
  })

  it('self_target: a same-pathname post/redirect/get (302 /docs/1?x -> /docs/1)', () => {
    const docs = (e: Ex): Ex => ({ ...e, path: '/docs/1?x' })
    const exs = [
      docs(OWNER),
      docs(PROBE),
      docs(bounce('/docs/1')),
      landing(LOGIN, { path: '/docs/1' }),
    ]
    assert.equal(gapOf(exs), 'self_target')
    assert.equal(
      gapOf([docs(OWNER), docs(PROBE), docs(bounce('/docs/1?x')), landing(LOGIN)]),
      'self_target',
    )
  })

  it('no_divergent_principal: every credentialed copy of the request was redirected too (public PRG)', () => {
    const redirected = (e: Ex, n: number): Ex => ({
      ...e,
      status: 302,
      headers: { ...HTML, location: `/c/${n}` },
      body: '',
    })
    const exs = [redirected(OWNER, 1), redirected(PROBE, 2), bounce('/admin/login'), landing(LOGIN)]
    assert.equal(gapOf(exs), 'no_divergent_principal')
    // A credentialed 2xx on a different query is no divergence on the exact request.
    const other = [{ ...OWNER, path: `${ITEM}?v=2` }, bounce('/admin/login'), landing(LOGIN)]
    assert.equal(gapOf(other), 'no_divergent_principal')
  })

  it('principal_also_bounced (dialog-widget twin): a credentialed copy redirected to the same target', () => {
    const also: Ex = {
      id: 'owner2',
      persona: 'owner_a',
      status: 302,
      headers: { ...HTML, location: '/admin/login' },
    }
    assert.equal(
      gapOf([...pool(bounce('/admin/login'), landing(LOGIN)), also]),
      'principal_also_bounced',
    )
    const elsewhere: Ex = { ...also, headers: { ...HTML, location: '/admin/home' } }
    assert.equal(gapOf([...pool(bounce('/admin/login'), landing(LOGIN)), elsewhere]), 'bounce')
    // The veto is wider than the credit: a credentialed GET of the same URL, or an unreadable Location, also vetoes.
    const anyMethod: Ex = { ...also, method: 'GET' }
    assert.equal(
      gapOf([...pool(bounce('/admin/login'), landing(LOGIN)), anyMethod]),
      'principal_also_bounced',
    )
    const unreadable: Ex = { ...also, headers: { ...HTML, location: '/a,/b' } }
    assert.equal(
      gapOf([...pool(bounce('/admin/login'), landing(LOGIN)), unreadable]),
      'principal_also_bounced',
    )
  })

  it('no_anon_landing: a persona-only landing, or no GET of the target at all', () => {
    assert.equal(
      gapOf(pool(bounce('/admin/login'), landing(LOGIN, { persona: 'owner_a' }))),
      'no_anon_landing',
    )
    assert.equal(gapOf(pool(bounce('/admin/login'))), 'no_anon_landing')
    assert.equal(
      gapOf(pool(bounce('/admin/login'), landing(LOGIN, { method: 'POST' }))),
      'no_anon_landing',
    )
  })

  it('landing_not_html_200: every anonymous landing is a whole 2xx text/html page without Location', () => {
    assert.equal(
      gapOf(pool(bounce('/admin/login'), landing(LOGIN, { status: 404 }))),
      'landing_not_html_200',
    )
    assert.equal(
      gapOf(pool(bounce('/admin/login'), landing(LOGIN, { headers: JSONH }))),
      'landing_not_html_200',
    )
    // A 206 range slice (Content-Range) may hide the rest of the page.
    const slice = landing(LOGIN, {
      status: 206,
      headers: { ...HTML, 'content-range': `bytes 0-${LOGIN.length - 1}/9999` },
    })
    assert.equal(gapOf(pool(bounce('/admin/login'), slice)), 'landing_not_html_200')
    const second = landing(LOGIN, { id: 'landing2', status: 500 })
    assert.equal(
      gapOf(pool(bounce('/admin/login'), landing(LOGIN), second)),
      'landing_not_html_200',
    )
  })

  it('landing_body_unsealed: a truncated host binary custody never proves the page', () => {
    const cut = Buffer.from(`${LOGIN}<form method="post"><input type="password">`).toString(
      'base64',
    )
    const l = landing(LOGIN, { extra: { responseBinary: { bodyBase64: cut, truncated: true } } })
    assert.equal(gapOf(pool(bounce('/admin/login'), l)), 'landing_body_unsealed')
  })

  it('landing_links_object: the landing URL names the redirect object; raw page text never does', () => {
    const uuid = '3f2b8c1e-5a7d-4e9f-8b6c-2d1a0e9f7c35'
    const p = `/admin/items/${uuid}/view`
    const on = (e: Ex): Ex => ({ ...e, path: p })
    const w = world([
      on(OWNER),
      on(PROBE),
      on(bounce(`/session/${uuid}`)),
      landing(LOGIN, { path: `/session/${uuid}` }),
    ])
    assert.ok(w.fact('denied').objectIds.includes(uuid), 'structured path id is an object id')
    assert.equal(followedLoginBounce(w.fact('denied'), w.graph, isAnonLanding).kind, 'none')
    assert.equal(
      gapOf([
        on(OWNER),
        on(PROBE),
        on(bounce(`/session/${uuid}`)),
        landing(LOGIN, { path: `/session/${uuid}` }),
      ]),
      'landing_links_object',
    )
    // The same id printed in the landing page body is no structured link.
    const text = landing(page(`<p>ref ${uuid} 123</p>${LOGIN_FORM}`))
    const t = world([on(OWNER), on(PROBE), on(bounce('/admin/login')), text])
    assert.deepEqual(t.fact('landing').objectIds, [])
    assert.equal(followedLoginBounce(t.fact('denied'), t.graph, isAnonLanding).kind, 'bounce')
  })
})

describe('DJ-7 S2e credential gate (CG0-CG7) over the followed landing', () => {
  it('CG0: a tokenization cut (EOF inside a tag) fails closed', () => {
    assert.equal(gate(`${LOGIN}<a href="x`), 'not_credential_gate')
  })

  it('CG1: exactly one live password input (signup twin: two; template copy is inert)', () => {
    const two = page(
      '<form method="post"><input type="email"><input type="password"><input type="password"></form>',
    )
    assert.equal(gate(two), 'not_credential_gate')
    assert.equal(
      gate(page('<form method="post"><input type="email"></form>')),
      'not_credential_gate',
    )
    assert.equal(gate(page(`${LOGIN_FORM}<template><input type="password"></template>`)), 'bounce')
  })

  it('CG2: one form holds it; any other form has only hidden inputs (scope parity with htmlFormScopes)', () => {
    const logout =
      '<form method="post" action="/logout"><input type="hidden" name="t"><button>x</button></form>'
    const search = '<form action="/search"><input type="search" name="q"></form>'
    const comment =
      '<form method="post" action="/comments"><textarea name="body"></textarea></form>'
    const nested =
      '<form method="post"><form action="/evil"><input type="email"><input type="password"></form>'
    const cases: readonly (readonly [string, number, FollowedBounceGap | 'bounce'])[] = [
      [page(LOGIN_FORM + logout), 2, 'bounce'],
      [page(LOGIN_FORM + search), 2, 'not_credential_gate'],
      [page(`<nav>${LOGIN_FORM}</nav>${comment}`), 2, 'not_credential_gate'],
      // A nested `<form>` start tag is ignored by the form element pointer: one scope, fields stay in the outer form.
      [page(nested), 1, 'bounce'],
    ]
    for (const [html, scopes, want] of cases) {
      assert.equal(htmlFormScopes(html).length, scopes, html)
      assert.equal(gate(html), want, html)
    }
  })

  it('CG3: no visible field outside a form and no form= reassociation', () => {
    assert.equal(gate(page(`${LOGIN_FORM}<input name="q">`)), 'not_credential_gate')
    assert.equal(gate(page(`${LOGIN_FORM}<select name="s"></select>`)), 'not_credential_gate')
    assert.equal(gate(page(`${LOGIN_FORM}<input type="hidden" name="h">`)), 'bounce')
    assert.equal(gate(page(`${LOGIN_FORM}<button form="other">go</button>`)), 'not_credential_gate')
  })

  it('CG4: exactly one identifier + one password, no other typed input (share-passphrase twin)', () => {
    const pass = page(
      '<form method="post"><input type="password" name="passphrase"><button>Open</button></form>',
    )
    assert.equal(gate(pass), 'not_credential_gate')
    const twoIds = page(
      '<form method="post"><input name="org"><input type="email"><input type="password"></form>',
    )
    assert.equal(gate(twoIds), 'not_credential_gate')
    const number = page(
      '<form method="post"><input type="email"><input type="password"><input type="number"></form>',
    )
    assert.equal(gate(number), 'not_credential_gate')
    const area = page(
      '<form method="post"><input type="email"><input type="password"><textarea></textarea></form>',
    )
    assert.equal(gate(area), 'not_credential_gate')
    const upper = page(
      '<form method="post"><input TYPE="TEL"><input type="PassWord"><input type="IMAGE"></form>',
    )
    assert.equal(gate(upper), 'bounce')
  })

  it('CG5: new-password, disabled / hidden / inert controls are no current-credential gate', () => {
    const np = page(
      '<form method="post"><input type="email"><input type="password" autocomplete="new-password"></form>',
    )
    assert.equal(gate(np), 'not_credential_gate')
    for (const flag of ['disabled', 'hidden', 'inert']) {
      assert.equal(
        gate(
          page(`<form method="post"><input type="email"><input type="password" ${flag}></form>`),
        ),
        'not_credential_gate',
      )
      assert.equal(
        gate(
          page(`<form method="post" ${flag}><input type="email"><input type="password"></form>`),
        ),
        'not_credential_gate',
      )
    }
  })

  it('CG6: the form posts same-origin (method post; empty or same-origin action)', () => {
    const f = (attrs: string): string =>
      page(`<form ${attrs}><input type="email"><input type="password"></form>`)
    assert.equal(gate(f('method="get"')), 'not_credential_gate')
    assert.equal(gate(f('')), 'not_credential_gate')
    assert.equal(
      gate(f('method="post" action="http://127.0.0.2:4410/login"')),
      'not_credential_gate',
    )
    assert.equal(gate(f('method="post" action="//127.0.0.2:4410/login"')), 'not_credential_gate')
    assert.equal(gate(f('method="post" action="&#x2f;session"')), 'bounce')
    assert.equal(gate(f('method="post" action=""')), 'bounce')
    assert.equal(
      gate(`<base href="http://127.0.0.2:4410/">${f('method="post" action="login"')}`),
      'not_credential_gate',
    )
  })

  it('CG7: a dialog / hidden / inert / popover / aria-hidden ancestor (dialog-widget pin)', () => {
    assert.equal(gate(page(`<p>Public</p><dialog>${LOGIN_FORM}</dialog>`)), 'not_credential_gate')
    for (const flag of ['hidden', 'inert', 'popover', 'aria-hidden="true"'])
      assert.equal(gate(page(`<div ${flag}>${LOGIN_FORM}</div>`)), 'not_credential_gate', flag)
    assert.equal(
      gate(page(`<div><span aria-hidden="true">*</span></div><div>${LOGIN_FORM}</div>`)),
      'bounce',
    )
    // Unbalanced markup (no span tree): any concealing element anywhere fails closed.
    assert.equal(
      gate(`<div><p>${LOGIN_FORM}<span aria-hidden="true">*</span>`),
      'not_credential_gate',
    )
    assert.equal(gate(`<div><p>${LOGIN_FORM}`), 'bounce')
  })
})

const DENIED: AnonRefusalScope = { kind: 'denied_or_not_found' }
const stateScope = (anonFact: FactExchange): AnonRefusalScope => ({
  kind: 'state',
  witness: {
    anonFact: { ...anonFact, exchangeId: 'not-this-arm' },
  } as unknown as AnonStateRefusalInput,
})
/** pmr-210d3d4f2a8d: a refusal resting on the followed bounce names the landing exchange(s) it rests on. */
const VIA_LANDING = (...landingIds: readonly string[]) => ({
  kind: 'refused',
  basis: 'followed_bounce',
  landingIds,
})
const NOT_REFUSED = { kind: 'not_refused', cause: 'not_refused' }

// DJ-7 S2f: a server-rendered custom-element form wrapper (a valid custom element name declaring `method="post"` and an
// explicit same-origin `action` itself) reads as the form under every CG0-CG7 guard; every ambiguous shape fails closed.
const FIELDS =
  '<input type="hidden" name="_token" value="t"><label>Email<input type="email" name="email"></label>' +
  '<label>Password<input type="password" name="password"></label><button>Sign in</button>'
const vForm = (attrs: string, tag = 'v-form', inner = FIELDS): string =>
  `<${tag} ${attrs}>${inner}</${tag}>`
const POSTS = `method="POST" action="${ORIGIN}/admin/login"`
const V_LOGIN = page(`<main>${vForm(POSTS)}</main>`)

describe('DJ-7 S2f custom-element form wrapper under the credential gate', () => {
  it('isCustomElementName: the HTML Standard 4.13.2 ASCII grammar, never a tag-name list', () => {
    for (const ok of ['v-form', 'auth-box', 'x-1', 'a-b.c_d', 'my-el-2'])
      assert.equal(isCustomElementName(ok), true, ok)
    for (const bad of [
      'div',
      'form',
      'v-',
      '-ab',
      '1-ab',
      'V-form',
      'a-B',
      'ab',
      'a-b c',
      'a-b:c',
      '',
    ])
      assert.equal(isCustomElementName(bad), false, bad)
  })

  it('a closed <v-form> / <auth-box> wrapper with hidden CSRF + email + password is a login gate', () => {
    assert.equal(gate(V_LOGIN), 'bounce')
    assert.equal(gate(page(vForm('method="post" action="/admin/login"', 'auth-box'))), 'bounce')
    // A post-only logout form beside it carries only hidden inputs (CG2 parity with the native gate).
    const logout = '<form method="post" action="/logout"><input type="hidden" name="t"></form>'
    assert.equal(gate(page(vForm(POSTS) + logout)), 'bounce')
  })

  it('wrapper shape: unclosed, self-closing, non-hyphenated, GET, missing / empty / cross-origin action', () => {
    const cases = [
      page(`<main><v-form ${POSTS}>${FIELDS}</main>`),
      page(`<v-form ${POSTS}/>${FIELDS}`),
      page(vForm(POSTS, 'div')),
      page(vForm(`method="GET" action="${ORIGIN}/admin/login"`)),
      page(vForm('method="POST"')),
      page(vForm('method="POST" action=""')),
      page(vForm('method="POST" action="  "')),
      page(vForm('method="POST" action="https://other.example/login"')),
      `<base href="https://other.example/">${page(vForm('method="POST" action="login"'))}`,
      page(vForm(`method="POST" method="GET" action="${ORIGIN}/admin/login"`)),
    ]
    for (const html of cases) assert.equal(gate(html), 'not_credential_gate', html)
  })

  it('nesting: a <form> inside the wrapper, the wrapper inside a <form>, or a same-named element inside it', () => {
    const cases = [
      page(vForm(POSTS, 'v-form', `<form method="post">${FIELDS}</form>`)),
      page(`<form method="post" action="/admin/login">${vForm(POSTS)}</form>`),
      page(vForm(POSTS, 'v-form', `<v-form>${FIELDS}</v-form>`)),
      page(vForm(POSTS, 'v-form', `<v-form><input type="hidden"></v-form>${FIELDS}`)),
      page(vForm(POSTS, 'v-form', `${vForm(POSTS, 'auth-box')}`)),
      // An ancestor end tag closes the wrapper in the browser: unbalanced markup has no span tree, so it fails closed.
      page(`<div>${vForm(POSTS, 'v-form', '<input type="email"></div><input type="password">')}`),
    ]
    for (const html of cases) assert.equal(gate(html), 'not_credential_gate', html)
  })

  it('CG1-CG7 apply to the wrapper: signup, sibling form, dialog / hidden / popover, inert controls', () => {
    const two = `${FIELDS}<input type="password" name="password_confirmation">`
    const sibling = '<form action="/search"><input type="search" name="q"></form>'
    const cases = [
      page(vForm('method="POST" action="/register"', 'v-form', two)),
      page(vForm(POSTS) + sibling),
      page(`<p>Public</p><dialog>${vForm(POSTS)}</dialog>`),
      page(`<div hidden>${vForm(POSTS)}</div>`),
      page(`<div popover>${vForm(POSTS)}</div>`),
      page(vForm(`${POSTS} hidden`)),
      page(vForm(`${POSTS} aria-hidden="true"`)),
      page(vForm(`${POSTS} inert`)),
      page(vForm(POSTS, 'v-form', FIELDS.replace('name="password"', 'name="password" disabled'))),
      page(vForm(POSTS, 'v-form', `${FIELDS}<textarea></textarea>`)),
      page(`${vForm(POSTS)}<input name="q">`),
      `${V_LOGIN}<a href="x`,
    ]
    for (const html of cases) assert.equal(gate(html), 'not_credential_gate', html)
  })

  it('anonReplayRefusal: a guest_bound bounce to a <v-form> gate credits via its landing; its dialog twin does not', () => {
    const guest = '6'.repeat(64)
    const custody = {
      kind: 'projected',
      custody: {
        wireCredentialAtoms: [{ carrier: 'cookie', name: 'app_session', valueHmac: guest }],
        setCookieTransitions: [],
        livenessAblatedAtomHmac: null,
        hostPersonaBinding: { kind: 'unbound' },
        guestAtomHmacs: [guest],
      },
    } as unknown as OracleExchangeLike['wireAuthCustody']
    const g = bounce('/admin/login', { extra: { wireAuthCustody: custody } })
    const arm = (html: string): AnonReplayArm => {
      const w = world(pool(g, landing(html)))
      return anonArmOf(w.ex('denied'), w.fact('denied'), w.graph)
    }
    assert.equal(anonIdentityOf(arm(V_LOGIN)), 'guest_bound')
    assert.deepEqual(anonReplayRefusal(arm(V_LOGIN), DENIED, false), VIA_LANDING('landing#4'))
    assert.deepEqual(
      anonReplayRefusal(arm(page(`<dialog>${vForm(POSTS)}</dialog>`)), DENIED, false),
      { kind: 'not_refused', cause: 'not_credential_gate' },
    )
  })
})

describe('DJ-7 S2e anonReplayRefusal wiring (paired TP vs clean twin)', () => {
  const armOf = (w: World): AnonReplayArm => anonArmOf(w.ex('denied'), w.fact('denied'), w.graph)

  it('POST denied_or_not_found: admin-login shape and localized numeric login path both confirm', () => {
    for (const target of ['/admin/login', '/en/123/789-login/']) {
      const w = world(pool(bounce(target), landing(LOGIN, { path: target })))
      assert.equal(w.fact('denied').isReadOperation, false)
      assert.deepEqual(
        anonReplayRefusal(armOf(w), DENIED, false),
        VIA_LANDING('landing#4'),
        target,
      )
    }
  })

  it('clean twin: the same POST bounce whose landing is a public dialog widget is refused', () => {
    const w = world(
      pool(
        bounce('/explore'),
        landing(page(`<p>Catalogue</p><dialog>${LOGIN_FORM}</dialog>`), { path: '/explore' }),
      ),
    )
    assert.deepEqual(anonReplayRefusal(armOf(w), DENIED, false), NOT_REFUSED)
    const r = followedLoginBounce(w.fact('denied'), w.graph, isAnonLanding)
    assert.equal(r.kind === 'none' ? r.gap : r.kind, 'not_credential_gate')
  })

  it('GET read bounce: a read state arm credits via its landing; a write state arm still needs the state witness', () => {
    const get = (e: Ex): Ex => ({ ...e, method: 'GET' })
    const w = world([get(OWNER), get(PROBE), get(bounce('/admin/login')), landing(LOGIN)])
    assert.equal(w.fact('denied').isReadOperation, true)
    assert.deepEqual(
      anonReplayRefusal(armOf(w), stateScope(w.fact('denied')), false),
      VIA_LANDING('landing#4'),
    )
    assert.deepEqual(anonReplayRefusal(armOf(w), DENIED, false), VIA_LANDING('landing#4'))
    const post = world(pool(bounce('/admin/login'), landing(LOGIN)))
    assert.deepEqual(
      anonReplayRefusal(armOf(post), stateScope(post.fact('denied')), false),
      NOT_REFUSED,
    )
    // Clean twin of the read: the credentialed principals were redirected too.
    const redirected = (e: Ex): Ex => ({
      ...get(e),
      status: 302,
      headers: { ...HTML, location: '/admin/login' },
    })
    const twin = world([
      redirected(OWNER),
      redirected(PROBE),
      get(bounce('/admin/login')),
      landing(LOGIN),
    ])
    assert.deepEqual(
      anonReplayRefusal(armOf(twin), stateScope(twin.fact('denied')), false),
      NOT_REFUSED,
    )
  })

  it('a followed bounce never lifts auth_denied, unauthenticated or write_protected', () => {
    const w = world(pool(bounce('/admin/login'), landing(LOGIN)))
    for (const scope of [
      { kind: 'auth_denied' },
      { kind: 'unauthenticated' },
      { kind: 'write_protected', ambientFree: true },
    ] as const)
      assert.deepEqual(anonReplayRefusal(armOf(w), scope, false), NOT_REFUSED, scope.kind)
    assert.equal(anonReplayRefusal(armOf(w), DENIED, true).kind, 'not_refused')
  })

  it('guest_bound arm: a followed bounce is auth-shaped; its clean twin (persona-only landing) is not', () => {
    const guest = '5'.repeat(64)
    const custody = {
      kind: 'projected',
      custody: {
        wireCredentialAtoms: [{ carrier: 'cookie', name: 'app_session', valueHmac: guest }],
        setCookieTransitions: [],
        livenessAblatedAtomHmac: null,
        hostPersonaBinding: { kind: 'unbound' },
        guestAtomHmacs: [guest],
      },
    } as unknown as OracleExchangeLike['wireAuthCustody']
    const g = bounce('/portal/gate', { extra: { wireAuthCustody: custody } })
    const w = world(pool(g, landing(LOGIN, { path: '/portal/gate' })))
    assert.equal(anonIdentityOf(armOf(w)), 'guest_bound')
    assert.deepEqual(anonReplayRefusal(armOf(w), DENIED, false), VIA_LANDING('landing#4'))
    // A guest POST state arm still needs the state witness: the followed bounce credits only a READ state arm.
    assert.deepEqual(
      anonReplayRefusal(armOf(w), stateScope(w.fact('denied')), false),
      NOT_REFUSED,
    )
    // The same guest arm in a graph that never followed the bounce (no landing recorded) earns no credit, and
    // pmr-210d3d4f2a8d: a guest arm's failed followed reading names its own typed gap.
    assert.deepEqual(anonReplayRefusal(armOf(world(pool(g))), DENIED, false), {
      kind: 'not_refused',
      cause: 'no_anon_landing',
    })
    const twin = world(pool(g, landing(LOGIN, { path: '/portal/gate', persona: 'owner_a' })))
    assert.deepEqual(anonReplayRefusal(armOf(twin), DENIED, false), {
      kind: 'not_refused',
      cause: 'no_anon_landing',
    })
  })

  it('graph required: a graph that never followed the bounce reads exactly as HEAD did (no followed credit)', () => {
    const w = world(pool(bounce('/admin/login')))
    const scopes: readonly AnonRefusalScope[] = [
      DENIED,
      stateScope(w.fact('denied')),
      { kind: 'auth_denied' },
      { kind: 'unauthenticated' },
      { kind: 'write_protected', ambientFree: false },
    ]
    for (const scope of scopes)
      assert.deepEqual(anonReplayRefusal(armOf(w), scope, false), NOT_REFUSED, scope.kind)
    // A graph carrying no followed bounce changes nothing either (401 stays the HEAD reading).
    const u = world(pool({ ...bounce('/admin/login'), status: 401, headers: JSONH }))
    assert.deepEqual(anonReplayRefusal(armOf(u), DENIED, false), { kind: 'refused', basis: 'status' })
    // pmr-76a4ff907d03: no caller can build a graph-less arm, so no oracle reads the same arm differently.
    void (() =>
      // @ts-expect-error the sealed fact graph is a required AnonReplayArm member
      anonArmOf(w.ex('denied'), w.fact('denied')))
  })
})

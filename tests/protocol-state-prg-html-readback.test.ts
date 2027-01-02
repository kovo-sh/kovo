/**
 * ORACLE-SHAPE-B2 (@kernel, R3-05): `protocol-state` admits `302` / `303` Post-Redirect-Get writes and WHATWG HTML
 * text-node readbacks on server-rendered apps.
 *
 * A same-origin, non-login PRG bounce is an accepted write, never proof of persistence: the strictly-ordered
 * before-absent -> write -> after-present readback delta on the same reader still decides. An HTML readback credits the
 * canary only as one WHOLE text node in the tokenizer's data state; a form-control echo (`value` attribute, textarea
 * body), a flash sentence, a comment, a raw-text body, an attribute value or inert template content never counts.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, it } from 'node:test'

import {
  evaluateAuthorityTwinMassAssign,
  evaluateCsrfBypass,
  type AuthorityTwinMassAssignInput,
  type CsrfBypassInput,
  type ProtocolExchange,
} from '../src/server/kernel/oracles/protocol-state.ts'
import { PRE_W1_ARM_IDENTITY } from './helpers/pre-w1-arm-identity.ts'

const ORIGIN = 'https://app.example.test'
const CROSS = 'https://evil.example.net'
const CANARY = 'kovo-csrf-canary-b2e41f7c09'
const WRITE = '/posts'
const READ = '/posts'
const HTML = { 'content-type': 'text/html; charset=utf-8' }
const FORM = { 'content-type': 'application/x-www-form-urlencoded' }

type Wire = ProtocolExchange & {
  readonly armIdentity: typeof PRE_W1_ARM_IDENTITY
  readonly requestHeaders?: Readonly<Record<string, string>>
  readonly responseHeaders?: Readonly<Record<string, string>>
  readonly requestBody?: string
  readonly responseBody?: string
}

const ex = (
  exchangeId: string,
  seq: number,
  method: string,
  pathAndQuery: string,
  status: number,
  extra: Partial<Wire>,
): Wire => ({
  exchangeId,
  seq,
  origin: ORIGIN,
  method,
  pathAndQuery,
  status,
  armIdentity: PRE_W1_ARM_IDENTITY,
  // An observed empty request header plane unless the arm records its own (never an unrecorded one).
  requestHeaders: {},
  ...extra,
})

const victim = { principalId: 'victim', credentialFingerprint: 'fp-victim' }

/** Server-rendered index page (Rails / Django scaffold shape). */
const page = (rows: string): string =>
  `<!DOCTYPE html><html><head><title>Posts</title></head><body><table>${rows}</table></body></html>`
const BEFORE_PAGE = page('<tr><td>first post</td></tr>')
const AFTER_PAGE = page(`<tr><td>first post</td></tr><tr><td>${CANARY}</td></tr>`)

const redirect = (location: string) => ({ ...HTML, location })

interface Opts {
  readonly probeStatus?: number
  readonly probeLocation?: string
  readonly validStatus?: number
  readonly beforeBody?: string
  readonly afterBody?: string
}

function csrf(o: Opts = {}): CsrfBypassInput {
  return {
    canary: CANARY,
    validCsrfControl: ex('csrf-valid', 1, 'POST', WRITE, o.validStatus ?? 302, {
      ...victim,
      csrfToken: 'valid',
      requestOrigin: ORIGIN,
      requestHeaders: FORM,
      requestBody: 'title=control-title',
      responseHeaders: redirect('/posts/1'),
      responseBody: '',
    }),
    unauthControl: ex('csrf-unauth', 2, 'POST', WRITE, 401, {
      csrfToken: 'missing',
      requestOrigin: CROSS,
      requestHeaders: FORM,
      requestBody: 'title=unauth-title',
      responseJson: { error: 'login_required' },
    }),
    beforeReadback: ex('csrf-before', 3, 'GET', READ, 200, {
      principalId: 'victim',
      responseHeaders: HTML,
      responseBody: o.beforeBody ?? BEFORE_PAGE,
    }),
    crossOriginProbe: ex('csrf-probe', 4, 'POST', WRITE, o.probeStatus ?? 302, {
      ...victim,
      credentialCarrier: 'cookie',
      csrfToken: 'missing',
      requestOrigin: CROSS,
      requestHeaders: { ...FORM, origin: CROSS, 'sec-fetch-site': 'cross-site' },
      requestBody: `title=${CANARY}`,
      responseHeaders: redirect(o.probeLocation ?? '/posts/2'),
      responseBody: '',
    }),
    afterReadback: ex('csrf-after', 5, 'GET', READ, 200, {
      principalId: 'victim',
      responseHeaders: HTML,
      responseBody: o.afterBody ?? AFTER_PAGE,
    }),
    transcript: [],
    sessionCookieSameSite: 'None',
  }
}

const rejects = (o: Opts, code: string) => {
  const v = evaluateCsrfBypass(csrf(o))
  assert.equal(v.confirmed, false, v.reason)
  assert.equal(v.rejectedBy, `csrf_bypass_${code}`, v.reason)
}

describe('ORACLE-SHAPE-B2 csrf_bypass: PRG write + HTML text-node readback (@kernel)', () => {
  it('Rails POST -> 302 PRG, index-page <td> text node shows the new canary: confirms', () => {
    const v = evaluateCsrfBypass(csrf())
    assert.equal(v.confirmed, true, v.reason)
    assert.deepEqual(
      (v.evidence.afterCanaryPaths as string[]).map(p => p.split('@')[0]),
      ['html_text_node'],
    )
  })

  it('Django POST -> 303 PRG, show-page text node beside markup (whitespace-padded): confirms', () => {
    const show = (title: string) =>
      `<html><body><p>\n  <strong>Title:</strong>\n  ${title}\n</p></body></html>`
    const v = evaluateCsrfBypass(
      csrf({ probeStatus: 303, beforeBody: show('first post'), afterBody: show(CANARY) }),
    )
    assert.equal(v.confirmed, true, v.reason)
  })

  it('POST -> 302 to the login page is never an accepted write (fail closed)', () => {
    for (const loc of ['/users/sign_in', '/login', '/accounts/login/?next=/posts/'])
      rejects({ probeLocation: loc, afterBody: BEFORE_PAGE }, 'probe_rejected')
  })

  it('a login-redirected probe stays rejected even if the after page changed', () => {
    rejects({ probeLocation: '/users/sign_in' }, 'probe_rejected')
  })

  it('cross-origin, 301 / 307 / 308 redirects are not PRG writes', () => {
    rejects({ probeLocation: `${CROSS}/posts/2` }, 'probe_rejected')
    for (const probeStatus of [301, 307, 308]) rejects({ probeStatus }, 'probe_rejected')
    rejects({ validStatus: 307 }, 'valid_control_failed')
  })

  it('PRG with an unchanged after-read rejects (state_not_persisted)', () => {
    rejects({ afterBody: BEFORE_PAGE }, 'state_not_persisted')
  })

  it('canary only echoed into a form control (old-input redirect-back) rejects', () => {
    const form = (inner: string) =>
      page(`<tr><td>first post</td></tr><form method="post" action="/posts">${inner}</form>`)
    rejects({ afterBody: form(`<input name="title" value="${CANARY}">`) }, 'state_not_persisted')
    rejects(
      { afterBody: form(`<textarea name="title">${CANARY}</textarea>`) },
      'state_not_persisted',
    )
    // A whole text node does not outweigh a form-control echo on the same page.
    const both = form(`<input name="title" value="${CANARY}"><p>${CANARY}</p>`)
    rejects({ afterBody: both }, 'state_not_persisted')
  })

  it('canary inside a flash sentence, comment, script, title, attribute or template rejects', () => {
    const bodies = [
      page(`<tr><td>first post</td></tr><div class="flash">Could not save ${CANARY}.</div>`),
      page(`<tr><td>first post</td></tr><!-- ${CANARY} -->`),
      page(`<tr><td>first post</td></tr><script>var t = '${CANARY}'</script>`),
      `<html><head><title>${CANARY}</title></head><body><p>first post</p></body></html>`,
      page(`<tr><td>first post</td></tr><a title="x>${CANARY}<b">edit</a>`),
      page(`<tr><td>first post</td></tr><template><td>${CANARY}</td></template>`),
      page(`<tr><td>a > ${CANARY}</td></tr>`),
    ]
    for (const afterBody of bodies) rejects({ afterBody }, 'state_not_persisted')
  })

  it('a char-referenced canary already in the before page is preexisting state', () => {
    const encoded = `&#${CANARY.charCodeAt(0)};${CANARY.slice(1)}`
    rejects({ beforeBody: page(`<tr><td>${encoded}</td></tr>`) }, 'canary_preexisting')
  })

  it('a char-referenced spelling hiding an extra occurrence in the after page fails closed', () => {
    const encoded = `&#${CANARY.charCodeAt(0)};${CANARY.slice(1)}`
    const afterBody = page(`<tr><td>${CANARY}</td></tr><input value="${encoded}">`)
    rejects({ afterBody }, 'state_not_persisted')
  })

  it('an HTML before-read beside a JSON after-read never mixes coordinate spaces', () => {
    const v = evaluateCsrfBypass({
      ...csrf(),
      afterReadback: ex('csrf-after', 5, 'GET', READ, 200, {
        principalId: 'victim',
        responseHeaders: { 'content-type': 'application/json' },
        responseBody: JSON.stringify([{ title: CANARY }]),
      }),
    })
    assert.equal(v.confirmed, false)
    assert.equal(v.rejectedBy, 'csrf_bypass_readback_failed')
  })
})

describe('ORACLE-SHAPE-B2 authority_twin_mass_assign: PRG writes keep the JSON readback delta (@kernel)', () => {
  const RES = '/api/v1/profile'
  const read = (id: string, seq: number, body: object): Wire =>
    ex(id, seq, 'GET', RES, 200, { principalId: 'alice', responseJson: body })
  const write = (id: string, seq: number, body: object, location: string): Wire =>
    ex(id, seq, 'PATCH', RES, 302, {
      principalId: 'alice',
      requestJson: body,
      responseHeaders: { location },
    })
  const input = (location: string, after: object): AuthorityTwinMassAssignInput => ({
    vulnClass: 'prototype_pollution',
    restrictedWritePath: ['__proto__', 'polluted'],
    restrictedReadPath: ['polluted'],
    attackerValue: 'kovo-pp-canary-7d1e2a',
    benignFieldPath: ['bio'],
    benignValue: 'benign-bio',
    beforeReadback: read('ma-before', 1, { bio: 'old' }),
    benignControlWrite: write('ma-benign', 2, { bio: 'benign-bio' }, '/profile'),
    cleanTwinReadback: read('ma-twin', 3, { bio: 'benign-bio' }),
    probeWrite: write(
      'ma-probe',
      4,
      JSON.parse('{"bio":"benign-bio","__proto__":{"polluted":"kovo-pp-canary-7d1e2a"}}') as object,
      location,
    ),
    afterReadback: read('ma-after', 5, after),
    transcript: [],
  })

  it('PRG probe whose restricted value persisted confirms; login-redirected probe rejects', () => {
    const persisted = { bio: 'benign-bio', polluted: 'kovo-pp-canary-7d1e2a' }
    const ok = evaluateAuthorityTwinMassAssign(input('/profile', persisted))
    assert.equal(ok.confirmed, true, ok.reason)
    const login = evaluateAuthorityTwinMassAssign(input('/users/sign_in', persisted))
    assert.equal(login.confirmed, false)
    assert.equal(login.rejectedBy, 'authority_twin_mass_assign_probe_rejected')
  })

  it('PRG probe whose readback never shows the value rejects', () => {
    const v = evaluateAuthorityTwinMassAssign(input('/profile', { bio: 'benign-bio' }))
    assert.equal(v.confirmed, false)
    assert.equal(v.rejectedBy, 'authority_twin_mass_assign_restricted_not_persisted')
  })
})

describe('ORACLE-SHAPE-B2 R3-05 corpus pin (@kernel)', () => {
  const CASE = 'tests/parity/corpus/r305-oracle-shape-b2-prg-login-redirect-fp.json'
  const c = JSON.parse(readFileSync(new URL(`../${CASE}`, import.meta.url), 'utf8')) as {
    side: string
    expected: { confirmed: boolean }
    c13Pins: {
      id: string
      side: 'tp' | 'fp'
      expectedRejectedBy?: string
      input: CsrfBypassInput
    }[]
  }

  it('rejecting FP case with a confirming clean twin; every c13Pin holds', () => {
    assert.equal(c.side, 'fp')
    assert.equal(c.expected.confirmed, false)
    assert.ok(c.c13Pins.some(p => p.side === 'tp') && c.c13Pins.some(p => p.side === 'fp'))
    for (const pin of c.c13Pins) {
      const v = evaluateCsrfBypass(pin.input)
      assert.equal(v.confirmed, pin.side === 'tp', `${pin.id}: ${v.reason}`)
      if (pin.side === 'fp') assert.equal(v.rejectedBy, pin.expectedRejectedBy, pin.id)
    }
  })
})

describe('ORACLE-SHAPE-B2 R3-05 independent review hardening (@kernel)', () => {
  const REVIEW_CASE =
    'tests/parity/corpus/r305-oracle-shape-b2-review-prg-location-and-html-readback-fp.json'
  const reviewCorpus = JSON.parse(
    readFileSync(new URL(`../${REVIEW_CASE}`, import.meta.url), 'utf8'),
  ) as {
    side: string
    expected: { confirmed: boolean }
    c13Pins: {
      id: string
      side: 'tp' | 'fp'
      expectedRejectedBy?: string
      input: CsrfBypassInput
    }[]
  }

  it('review corpus pin rejects every bypass class and confirms the clean twin', () => {
    assert.equal(reviewCorpus.side, 'fp')
    assert.equal(reviewCorpus.expected.confirmed, false)
    assert.ok(reviewCorpus.c13Pins.some(p => p.side === 'tp'))
    assert.ok(reviewCorpus.c13Pins.filter(p => p.side === 'fp').length >= 6)
    for (const pin of reviewCorpus.c13Pins) {
      const v = evaluateCsrfBypass(pin.input)
      assert.equal(v.confirmed, pin.side === 'tp', `${pin.id}: ${v.reason}`)
      if (pin.side === 'fp') assert.equal(v.rejectedBy, pin.expectedRejectedBy, pin.id)
    }
  })

  it('PRG Location with control chars, comma-folded multi-Location, relative auth sink, auth x-action-redirect, or JSON failure envelope rejects', () => {
    for (const probeLocation of [
      '/users/\nsign_in',
      '/users/\rsign_in',
      '/users/\tsign_in',
      '/posts/2\n',
      '/posts/2, https://evil.example.net/login',
      '/posts\\2',
    ]) {
      rejects({ probeLocation }, 'probe_rejected')
    }
    const base = csrf()
    const rel = (path: string, loc: string) =>
      evaluateCsrfBypass({
        ...base,
        validCsrfControl: { ...base.validCsrfControl!, pathAndQuery: path },
        unauthControl: { ...base.unauthControl!, pathAndQuery: path },
        crossOriginProbe: {
          ...base.crossOriginProbe!,
          pathAndQuery: path,
          responseHeaders: redirect(loc),
        },
      })
    for (const loc of ['.', './', 'callback']) {
      const v = rel('/auth/settings', loc)
      assert.equal(v.confirmed, false, loc)
      assert.equal(v.rejectedBy, 'csrf_bypass_probe_rejected', loc)
    }
    const actionAuth = evaluateCsrfBypass({
      ...base,
      crossOriginProbe: {
        ...base.crossOriginProbe!,
        responseHeaders: { ...redirect('/posts/2'), 'x-action-redirect': '/login;replace' },
      },
    })
    assert.equal(actionAuth.confirmed, false)
    assert.equal(actionAuth.rejectedBy, 'csrf_bypass_probe_rejected')

    const jsonFail = evaluateCsrfBypass({
      ...base,
      crossOriginProbe: {
        ...base.crossOriginProbe!,
        responseBody: JSON.stringify({ ok: false, error: 'csrf_failed' }),
      },
    })
    assert.equal(jsonFail.confirmed, false)
    assert.equal(jsonFail.rejectedBy, 'csrf_bypass_probe_rejected')
  })

  it('non-text/html readbacks (text/plain, application/javascript, missing Content-Type) fail closed', () => {
    const base = csrf()
    const headerCases: readonly Readonly<Record<string, string>>[] = [
      { 'content-type': 'text/plain' },
      { 'content-type': 'application/javascript' },
      { 'content-type': 'application/xml' },
      {},
    ]
    for (const headers of headerCases) {
      const v = evaluateCsrfBypass({
        ...base,
        beforeReadback: ex('csrf-before', 3, 'GET', READ, 200, {
          principalId: 'victim',
          responseHeaders: headers,
          responseBody: 'first',
        }),
        afterReadback: ex('csrf-after', 5, 'GET', READ, 200, {
          principalId: 'victim',
          responseHeaders: headers,
          responseBody: `<span>${CANARY}</span>`,
        }),
      })
      assert.equal(v.confirmed, false)
      assert.equal(v.rejectedBy, 'csrf_bypass_readback_failed')
    }
  })

  it('leading-zero, semicolon-less, and HTML5 underscore character references veto preexisting and form-echo canaries', () => {
    const leadDec = `&#00000${CANARY.charCodeAt(0)};${CANARY.slice(1)}`
    const leadHex = `&#x00000${CANARY.charCodeAt(0).toString(16)};${CANARY.slice(1)}`
    const noSemi = `&#${CANARY.charCodeAt(0)}${CANARY.slice(1)}`
    rejects({ beforeBody: page(`<tr><td>${leadDec}</td></tr>`) }, 'canary_preexisting')
    rejects({ beforeBody: page(`<tr><td>${leadHex}</td></tr>`) }, 'canary_preexisting')
    rejects({ beforeBody: page(`<tr><td>${noSemi}</td></tr>`) }, 'canary_preexisting')
    rejects(
      { afterBody: page(`<tr><td>${CANARY}</td></tr><input value="${leadHex}">`) },
      'state_not_persisted',
    )
    const uCanary = 'kovo_csrf_canary_b2e41f7c09'
    const base = csrf()
    for (const ref of ['&lowbar;', '&UnderBar;']) {
      const v = evaluateCsrfBypass({
        ...base,
        canary: uCanary,
        crossOriginProbe: { ...base.crossOriginProbe!, requestBody: `title=${uCanary}` },
        beforeReadback: ex('csrf-before', 3, 'GET', READ, 200, {
          principalId: 'victim',
          responseHeaders: HTML,
          responseBody: page(`<tr><td>kovo${ref}csrf_canary_b2e41f7c09</td></tr>`),
        }),
        afterReadback: ex('csrf-after', 5, 'GET', READ, 200, {
          principalId: 'victim',
          responseHeaders: HTML,
          responseBody: page(`<tr><td>${uCanary}</td></tr>`),
        }),
      })
      assert.equal(v.confirmed, false, ref)
      assert.equal(v.rejectedBy, 'csrf_bypass_canary_preexisting', ref)
    }
    // Single-pass decoding: double-encoded literal `&#...` in before does not false-negative.
    const doubleEnc = evaluateCsrfBypass(
      csrf({
        beforeBody: page(`<tr><td>&amp;#00000${CANARY.charCodeAt(0)};${CANARY.slice(1)}</td></tr>`),
      }),
    )
    assert.equal(doubleEnc.confirmed, true, doubleEnc.reason)
  })

  it('foreign-content SVG CDATA rejects while a closed SVG CDATA before a real <td> confirms', () => {
    rejects(
      { afterBody: `<!DOCTYPE html><html><body><svg><![CDATA[>${CANARY}<x]]></svg></body></html>` },
      'state_not_persisted',
    )
    const ok = evaluateCsrfBypass(
      csrf({
        afterBody: `<!DOCTYPE html><html><body><svg><![CDATA[icon]]></svg><table><tr><td>${CANARY}</td></tr></table></body></html>`,
      }),
    )
    assert.equal(ok.confirmed, true, ok.reason)
  })

  it('authority_twin_mass_assign PRG probe also rejects control-char and relative auth-sink Locations', () => {
    const read = (id: string, seq: number, body: object): Wire =>
      ex(id, seq, 'GET', '/api/v1/profile', 200, { principalId: 'alice', responseJson: body })
    const write = (id: string, seq: number, path: string, body: object, location: string): Wire =>
      ex(id, seq, 'PATCH', path, 302, {
        principalId: 'alice',
        requestJson: body,
        responseHeaders: { location },
      })
    const persisted = { bio: 'benign-bio', polluted: 'kovo-pp-canary-7d1e2a' }
    const make = (path: string, location: string): AuthorityTwinMassAssignInput => ({
      vulnClass: 'prototype_pollution',
      restrictedWritePath: ['__proto__', 'polluted'],
      restrictedReadPath: ['polluted'],
      attackerValue: 'kovo-pp-canary-7d1e2a',
      benignFieldPath: ['bio'],
      benignValue: 'benign-bio',
      beforeReadback: read('ma-before', 1, { bio: 'old' }),
      benignControlWrite: write('ma-benign', 2, path, { bio: 'benign-bio' }, '/profile'),
      cleanTwinReadback: read('ma-twin', 3, { bio: 'benign-bio' }),
      probeWrite: write(
        'ma-probe',
        4,
        path,
        JSON.parse(
          '{"bio":"benign-bio","__proto__":{"polluted":"kovo-pp-canary-7d1e2a"}}',
        ) as object,
        location,
      ),
      afterReadback: read('ma-after', 5, persisted),
      transcript: [],
    })
    for (const [path, loc] of [
      ['/api/v1/profile', '/users/\nsign_in'],
      ['/api/v1/profile', '/profile, https://evil.example.net/login'],
      ['/auth/profile', '.'],
    ] as const) {
      const v = evaluateAuthorityTwinMassAssign(make(path, loc))
      assert.equal(v.confirmed, false, `${path} -> ${loc}`)
      assert.equal(v.rejectedBy, 'authority_twin_mass_assign_probe_rejected', `${path} -> ${loc}`)
    }
  })

  it('review2 corpus pin rejects comment-split flash, unobserved PRG envelopes, cross-coordinate JSON, and folded Content-Type', () => {
    const REVIEW2_CASE =
      'tests/parity/corpus/r305-oracle-shape-b2-review2-comment-flash-and-envelope-fp.json'
    const c2 = JSON.parse(readFileSync(new URL(`../${REVIEW2_CASE}`, import.meta.url), 'utf8')) as {
      side: string
      expected: { confirmed: boolean }
      c13Pins: {
        id: string
        side: 'tp' | 'fp'
        expectedRejectedBy?: string
        input: CsrfBypassInput
      }[]
    }
    assert.equal(c2.side, 'fp')
    assert.equal(c2.expected.confirmed, false)
    assert.ok(c2.c13Pins.some(p => p.side === 'tp'))
    assert.ok(c2.c13Pins.filter(p => p.side === 'fp').length >= 6)
    for (const pin of c2.c13Pins) {
      const v = evaluateCsrfBypass(pin.input)
      assert.equal(v.confirmed, pin.side === 'tp', `${pin.id}: ${v.reason}`)
      if (pin.side === 'fp') assert.equal(v.rejectedBy, pin.expectedRejectedBy, pin.id)
    }
  })

  it('HTML comment / bogus-comment / PI / CDATA-end separators before canary fail closed while real start/end tags confirm', () => {
    const flashBodies = [
      page(`<div class="flash">Could not save <!-- -->${CANARY}</div>`),
      page(`<div class="flash">Could not save <!-- --!>${CANARY}</div>`),
      page(`<div class="flash">Could not save <!-- </strong>-->${CANARY}</div>`),
      page(`<div class="flash">Could not save <!foo>${CANARY}</div>`),
      page(`<div class="flash">Could not save <?pi ?>${CANARY}</div>`),
      page(`<div class="flash">Could not save </>${CANARY}</div>`),
      `<!DOCTYPE html><html><body><svg><![CDATA[Could not save ]]>${CANARY}</svg></body></html>`,
      `<!DOCTYPE html><html><body><svg><![CDATA[Could not save > </foo]]>${CANARY}</svg></body></html>`,
    ]
    for (const afterBody of flashBodies) rejects({ afterBody }, 'state_not_persisted')
    for (const afterBody of [
      page(`<tr><td data-x=>${CANARY}</td></tr>`),
      page(`<tr><td disabled>${CANARY}</td></tr>`),
      page(`<p><strong>Title:</strong> ${CANARY}</p>`),
    ]) {
      const ok = evaluateCsrfBypass(csrf({ afterBody }))
      assert.equal(ok.confirmed, true, ok.reason)
    }
  })

  it('truncated or repeated-key JSON 302 PRG responses fail closed on csrf_bypass and authority_twin_mass_assign', () => {
    const base = csrf()
    const dupKey = evaluateCsrfBypass({
      ...base,
      crossOriginProbe: {
        ...base.crossOriginProbe!,
        responseBody: '{"ok":true,"ok":false}',
      },
    })
    assert.equal(dupKey.confirmed, false)
    assert.equal(dupKey.rejectedBy, 'csrf_bypass_probe_rejected')

    const trunc = evaluateCsrfBypass({
      ...base,
      crossOriginProbe: {
        ...base.crossOriginProbe!,
        responseHeaders: { ...redirect('/posts/2'), 'content-length': '200' },
        responseBody: '{"ok":false',
      },
    })
    assert.equal(trunc.confirmed, false)
    assert.equal(trunc.rejectedBy, 'csrf_bypass_probe_rejected')

    const read = (id: string, seq: number, body: object): Wire =>
      ex(id, seq, 'GET', '/api/v1/profile', 200, { principalId: 'alice', responseJson: body })
    const maTrunc = evaluateAuthorityTwinMassAssign({
      vulnClass: 'prototype_pollution',
      restrictedWritePath: ['__proto__', 'polluted'],
      restrictedReadPath: ['polluted'],
      attackerValue: 'kovo-pp-canary-7d1e2a',
      benignFieldPath: ['bio'],
      benignValue: 'benign-bio',
      beforeReadback: read('ma-before', 1, { bio: 'old' }),
      benignControlWrite: ex('ma-benign', 2, 'PATCH', '/api/v1/profile', 302, {
        principalId: 'alice',
        requestJson: { bio: 'benign-bio' },
        responseHeaders: { location: '/profile' },
      }),
      cleanTwinReadback: read('ma-twin', 3, { bio: 'benign-bio' }),
      probeWrite: ex('ma-probe', 4, 'PATCH', '/api/v1/profile', 302, {
        principalId: 'alice',
        requestJson: JSON.parse(
          '{"bio":"benign-bio","__proto__":{"polluted":"kovo-pp-canary-7d1e2a"}}',
        ) as object,
        responseHeaders: { location: '/profile', 'content-length': '200' },
        responseBody: '{"ok":false',
      }),
      afterReadback: read('ma-after', 5, { bio: 'benign-bio', polluted: 'kovo-pp-canary-7d1e2a' }),
      transcript: [],
    })
    assert.equal(maTrunc.confirmed, false)
    assert.equal(maTrunc.rejectedBy, 'authority_twin_mass_assign_probe_rejected')
  })

  it('HTML-before + JSON-object-after and comma-folded text/html Content-Type fail closed with readback_failed', () => {
    const base = csrf()
    const htmlThenJsonObj = evaluateCsrfBypass({
      ...base,
      afterReadback: ex('csrf-after', 5, 'GET', READ, 200, {
        principalId: 'victim',
        responseHeaders: { 'content-type': 'application/json' },
        responseBody: JSON.stringify({ title: CANARY }),
      }),
    })
    assert.equal(htmlThenJsonObj.confirmed, false)
    assert.equal(htmlThenJsonObj.rejectedBy, 'csrf_bypass_readback_failed')

    const foldedCt = evaluateCsrfBypass({
      ...base,
      beforeReadback: ex('csrf-before', 3, 'GET', READ, 200, {
        principalId: 'victim',
        responseHeaders: { 'content-type': 'text/html; charset=utf-8, text/plain' },
        responseBody: BEFORE_PAGE,
      }),
      afterReadback: ex('csrf-after', 5, 'GET', READ, 200, {
        principalId: 'victim',
        responseHeaders: { 'content-type': 'text/html; charset=utf-8, text/plain' },
        responseBody: AFTER_PAGE,
      }),
    })
    assert.equal(foldedCt.confirmed, false)
    assert.equal(foldedCt.rejectedBy, 'csrf_bypass_readback_failed')
  })
})

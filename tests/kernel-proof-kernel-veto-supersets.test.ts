/**
 * C71-W3-M4-VETO-SUPERSETS: strictly additive veto widenings (2)-(6) in the proof kernel. Each case below passed the veto
 * on the base kernel and now trips it; each clean twin still passes. Widening (1) (`swapsQueryObjectId` over any key) is
 * deferred: see plans/C71-W3-M4-VETO-SUPERSETS.md.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { hasNonceInExecutableMarkupContext } from '../src/server/oracle-invariants.ts'
import { DEFAULT_ORACLE_SPEC_REGISTRY } from '../src/server/oracle-spec.ts'
import {
  assertLegitimateControl,
  type ControlLegitimacyExchange,
} from '../src/server/proof-kernel/control-legitimacy.ts'
import { decodeHtmlCharRefs } from '../src/server/core/http/html-char-refs.ts'
import {
  carrierEchoesSignedUrlNeedles,
  carrierReflectsExpressionOutput,
  decodeHtmlAndNumericEntities,
  extractSignedUrlNeedlesFromResponse,
  hasTraversalOrSeparatorDifferential,
  normalizeRequestCarrier,
} from '../src/server/proof-kernel/reflection.ts'

test('(2) signed-URL needles: every inline-URL query value >= 16 chars, whatever its key', () => {
  const value = 'k7Qp2Lx9Vb4Nd8Rt'
  const needles = extractSignedUrlNeedlesFromResponse({
    responseBody: JSON.stringify({
      link: `https://files.example.test/o/f1?grant=${value}&n=short`,
    }),
  })
  assert.ok(needles.includes(value), 'non-signature-named long query value is a needle')
  assert.ok(!needles.includes('short'), 'values under 16 chars stay out')
  const carrier = normalizeRequestCarrier({ pathAndQuery: `/api/files/f2?grant=${value}` })
  assert.equal(carrierEchoesSignedUrlNeedles(carrier, needles), true)
  const clean = normalizeRequestCarrier({ pathAndQuery: '/api/files/f2?grant=Zz0Yy1Xx2Ww3Vv4U' })
  assert.equal(carrierEchoesSignedUrlNeedles(clean, needles), false)
})

test('(3) WHATWG character references: named, legacy semicolon-less and numeric forms decode', () => {
  assert.equal(
    decodeHtmlCharRefs('&notin; &copy2 &#x41;&#66 &CounterClockwiseContourIntegral;', 'text'),
    '∉ ©2 AB ∳',
  )
  assert.equal(
    decodeHtmlCharRefs('&#128;&#150;', 'text'),
    '€–',
    'C1 references remap through windows-1252',
  )
  assert.equal(
    decodeHtmlCharRefs('&amp;lt;', 'text'),
    '<',
    'two passes fold a doubly escaped reference',
  )
  // Superset of the former decoder: invalid scalars stay as written and case-folded `;` names still decode.
  assert.equal(decodeHtmlCharRefs('&#0;&#xD800;&#99999999;', 'text'), '&#0;&#xD800;&#99999999;')
  assert.equal(decodeHtmlCharRefs('&Amp;&lT;&NBSP;', 'text'), '&< ')
  assert.equal(decodeHtmlCharRefs('&bogus; & &#;', 'text'), '&bogus; & &#;')
  // Attribute values keep legacy names before `=` / alphanumerics literal (a browser never decodes them).
  assert.equal(
    decodeHtmlCharRefs('?a=1&copy=2&lang=x &ltscript>', 'attribute'),
    '?a=1&copy=2&lang=x &ltscript>',
  )
  assert.equal(decodeHtmlAndNumericEntities('&ltscript>&lt;b&gt;&copy,'), '&ltscript><b>©,')
  assert.equal(decodeHtmlCharRefs('&ltscript>', 'text'), '<script>')
})

test('(3) anti-reflection reads semicolon-less numeric references (a carrier spelling the expected output vetoes)', () => {
  const challenge = { operandA: 7, operandB: 7, operator: '*' as const, expectedOutput: '49' }
  assert.equal(carrierReflectsExpressionOutput(normalizeRequestCarrier('4&#57'), challenge), true)
  assert.equal(
    carrierReflectsExpressionOutput(normalizeRequestCarrier('{{7*7}}'), challenge),
    false,
  )
})

test('(4) Unicode letter/number core: a non-ASCII needle split by punctuation still vetoes', () => {
  const needle = 'ключ-доступа-приложения'
  const echoed = normalizeRequestCarrier({ pathAndQuery: '/api/x?v=КЛЮЧ.доступа_приложения' })
  assert.equal(carrierEchoesSignedUrlNeedles(echoed, [needle]), true)
  const other = normalizeRequestCarrier({ pathAndQuery: '/api/x?v=другое.значение_ответа' })
  assert.equal(carrierEchoesSignedUrlNeedles(other, [needle]), false)
})

const spec = DEFAULT_ORACLE_SPEC_REGISTRY.get('auth_bypass')!
const ROUTE = '/api/files/report'
const ex = (
  id: string,
  status: number,
  more: Partial<ControlLegitimacyExchange> = {},
): ControlLegitimacyExchange => ({
  id,
  method: 'GET',
  route: ROUTE,
  pathAndQuery: ROUTE,
  actorHandle: null,
  actorRole: null,
  actorAuth: 'unknown',
  status,
  requestHeaders: { accept: 'application/json' },
  body: status === 200 ? '{"file":{"name":"report.pdf","size":2048}}' : '{"error":"unauthorized"}',
  ...more,
})

test('(5) any RFC 9110 auth scheme (DPoP, custom) is stripped before the prior-issued-token match', () => {
  const issued = 'eyJhbGciOiJFUzI1NiJ9.parity-dpop-token-7f3a'
  const login = ex('login', 200, {
    method: 'POST',
    route: '/api/login',
    pathAndQuery: '/api/login',
    requestJson: { username: 'alice' },
    body: JSON.stringify({ access_token: issued, token_type: 'DPoP' }),
  })
  const control = ex('ctl', 401)
  // A scheme-prefixed credential replayed in a request field (the base kernel stripped only 4 English scheme names).
  const run = (credential: string) => {
    const probe = ex('prb', 200, {
      pathAndQuery: `${ROUTE}?access=${encodeURIComponent(credential)}`,
    })
    return assertLegitimateControl({ spec, control, probe, allEntries: [login, control, probe] })
  }
  for (const scheme of ['DPoP', 'dpop', 'MAC', 'Bearer']) {
    const res = run(`${scheme} ${issued}`)
    assert.equal(res.ok, false, scheme)
    assert.match(res.reason, /credential issued by a prior 2xx login/)
  }
  assert.equal(
    run('DPoP eyJhbGciOiJFUzI1NiJ9.unissued-forged-0b6d').ok,
    true,
    'unissued token passes',
  )
})

test('(6) differing roles reject whenever either is a role outside the rank map; anon labels fold to no role', () => {
  const run = (controlRole: string | null, probeRole: string | null) => {
    const control = ex('ctl', 401, { actorRole: controlRole })
    const probe = ex('prb', 200, {
      actorRole: probeRole,
      requestHeaders: { 'x-forwarded-user': 'svc' },
    })
    return assertLegitimateControl({ spec, control, probe, allEntries: [control, probe] })
  }
  for (const [ctl, prb] of [
    [null, 'superuser'],
    ['editor', null],
    ['viewer', 'billing-admin'],
    ['editor', 'auditor'],
  ] as const) {
    const res = run(ctl, prb)
    assert.equal(res.ok, false, `${ctl} -> ${prb}`)
    assert.match(res.reason, /unranked role privileges/)
  }
  assert.equal(run('member', 'owner').ok, false, 'ranked escalation still rejects')
  for (const [ctl, prb] of [
    [null, null],
    ['editor', 'Editor'],
    ['admin', 'viewer'],
    ['anon', null],
    ['unauthenticated', 'anon'],
  ] as const)
    assert.equal(run(ctl, prb).ok, true, `${ctl} -> ${prb}`)
})

test('R3-05 review: attribute-mode entity decoding stays 1-pass exact WHATWG in confirm-direction markup checks', () => {
  const nonce = 'kovo_nonce_7f3a91c2'
  // Case-folded non-WHATWG names and double-escaped entities never decode in a browser attribute value.
  assert.equal(
    decodeHtmlAndNumericEntities('&COLON;&lT;&amp;colon;&amp;NewLine;&amp;lt;'),
    '&COLON;&lT;&colon;&NewLine;&lt;',
  )
  for (const inert of [
    `<a href="javascript&COLON;${nonce}()">go</a>`,
    `<a href="javascript&amp;colon;${nonce}()">go</a>`,
    `<button onclick="// note &amp;NewLine; ${nonce}()">go</button>`,
    `<iframe srcdoc="&lT;script&gT;${nonce}()&lT;/script&gT;"></iframe>`,
    `<iframe srcdoc="&amp;lt;script&amp;gt;${nonce}()&amp;lt;/script&amp;gt;"></iframe>`,
  ]) {
    assert.equal(
      hasNonceInExecutableMarkupContext(inert, nonce),
      false,
      `inert attribute must reject: ${inert}`,
    )
  }
  // Genuine single-encoded WHATWG attribute entities and nested srcdoc layers still confirm.
  for (const active of [
    `<a href="javascript&colon;${nonce}()">go</a>`,
    `<iframe srcdoc="&lt;script&gt;${nonce}()&lt;/script&gt;"></iframe>`,
    `<iframe srcdoc="&lt;a href=&quot;javascript&amp;colon;${nonce}()&quot;&gt;"></iframe>`,
  ]) {
    assert.equal(
      hasNonceInExecutableMarkupContext(active, nonce),
      true,
      `active attribute must confirm: ${active}`,
    )
  }
})

test('R3-05 review: confirm-direction traversal differential ignores HTML character references (wire encodings only)', () => {
  const ctlJson = normalizeRequestCarrier({
    pathAndQuery: '/api/presign',
    requestJson: { folder: 'reports' },
  })
  for (const nonTraversal of [
    'archive&sol;2026',
    'archive&bsol;2026',
    'archive&period;&period;2026',
    'archive&#47;2026',
  ]) {
    const prb = normalizeRequestCarrier({
      pathAndQuery: '/api/presign',
      requestJson: { folder: nonTraversal },
    })
    assert.equal(
      hasTraversalOrSeparatorDifferential(ctlJson, prb, 'single_param'),
      false,
      nonTraversal,
    )
    assert.equal(
      hasTraversalOrSeparatorDifferential(ctlJson, prb, 'any_component'),
      false,
      nonTraversal,
    )
  }
  const ctlQuery = normalizeRequestCarrier({ pathAndQuery: '/api/presign?folder=reports' })
  const prbQueryEntity = normalizeRequestCarrier({
    pathAndQuery: '/api/presign?folder=archive%26sol%3B2026',
  })
  assert.equal(hasTraversalOrSeparatorDifferential(ctlQuery, prbQueryEntity, 'single_param'), false)
  assert.equal(
    hasTraversalOrSeparatorDifferential(ctlQuery, prbQueryEntity, 'any_component'),
    false,
  )
  // Genuine wire-level traversal still confirms, however its dots and separators are encoded.
  // c60-f24963b2a1: a separator with no `..`, encoded or not, only names a nested folder.
  for (const [folder, expected] of [
    ['../archive', true],
    ['..%2farchive', true],
    ['%2e%2e%2farchive', true],
    ['\\u002e\\u002e\\u002farchive', true],
    ['．．/archive', true],
    ['archive/2026', false],
    ['archive\\2026', false],
    ['archive%2f2026', false],
    ['archive\\u002f2026', false],
  ] as const) {
    const prb = normalizeRequestCarrier({
      pathAndQuery: '/api/presign',
      requestJson: { folder },
    })
    for (const mode of ['single_param', 'any_component'] as const)
      assert.equal(
        hasTraversalOrSeparatorDifferential(ctlJson, prb, mode),
        expected,
        `${mode}: ${folder}`,
      )
  }
})

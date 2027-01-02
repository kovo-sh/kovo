/**
 * Declared `csrf: { from, to }` bindings (<5s, $0, loopback): every source kind against every target through the real
 * `createSeamScanRuntime` -> `CodingProveHost` -> broker, the fail-closed resolutions, and the `csrf_bypass` proof
 * (vulnerable app and clean twin) whose probe never receives a bound token.
 */
import assert from 'node:assert/strict'
import type { IncomingMessage, ServerResponse } from 'node:http'
import { describe, it, type TestContext } from 'node:test'
import { brokerCsrfSecretLabel } from '../src/server/boundary/transport/broker-csrf-attestation.ts'
import type { ProofScriptOutcome } from '../src/server/core/ports/kovo-scan-runtime.ts'
import {
  bindCsrfRequest,
  type CsrfBinding,
  type CsrfBindingPort,
  type CsrfBindingSource,
  type CsrfSourceExchange,
  parseCsrfBinding,
  resolveCsrfBinding,
  shouldApplyCsrfBinding,
} from '../src/server/verify/coding-prove/prove-csrf-binding.ts'
import { boundTokenStayedLiteral } from '../src/server/verify/coding-prove/prove-csrf-token-carrier.ts'
import { injectBoundField } from '../src/server/verify/coding-prove/prove-form-carriers.ts'
import { renderKovoSdkDts } from '../src/server/verify/coding-prove/kovo-sdk-dts.ts'
import {
  normalizeProveHttpCall,
  normalizeUserFetchCall,
  type ProveHttpRequest,
} from '../src/server/verify/coding-prove/prove-sandbox-api.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'

const TOKEN = 'guard-5c08e1a7d2'
const DECOY = 'decoy-91bb03f6aa'

const page = (o: Partial<CsrfSourceExchange> = {}): CsrfSourceExchange => ({
  exchangeId: 'ex-1',
  status: 200,
  responseHeaders: {},
  responseBody: '',
  ...o,
})

/** A port whose every read answers `answer`; `reads` lists the paths fetched. */
function portOf(answer: CsrfSourceExchange, earlier: readonly CsrfSourceExchange[] = []) {
  const reads: string[] = []
  const issued = [...earlier]
  const port: CsrfBindingPort = {
    read: async path => {
      reads.push(path)
      issued.push(answer)
      return answer
    },
    issued: () => issued,
  }
  return { port, reads }
}

const FULL_PAGE = page({
  responseHeaders: {
    'x-guard': TOKEN,
    'x-csrf-token': DECOY,
    'set-cookie': `guard=${TOKEN}; Path=/`,
  },
})
const SOURCES: readonly (readonly [CsrfBindingSource, CsrfSourceExchange])[] = [
  [{ kind: 'cookie', name: 'guard', primePath: '/src' }, FULL_PAGE],
  [{ kind: 'header', name: 'X-Guard', fromPath: '/src' }, FULL_PAGE],
  [
    { kind: 'json', pointer: '/a/guard', fromPath: '/src' },
    page({ responseBody: JSON.stringify({ csrf: DECOY, a: { guard: TOKEN } }) }),
  ],
  [
    { kind: 'form_field', name: 'guard', fromPath: '/src' },
    page({
      responseBody: `<input name="csrf_token" value="${DECOY}"><input name="guard" value="${TOKEN}">`,
    }),
  ],
]

/** Each body carrier, and the token as that body's `guard` field. */
const BODIES: readonly (readonly [Record<string, unknown>, (req: ProveHttpRequest) => unknown])[] =
  [
    [{ json: { a: 1 } }, r => (r.json as Record<string, unknown>)['guard']],
    [{ body: { a: 1 } }, r => (JSON.parse(r.body ?? '') as Record<string, unknown>)['guard']],
    [{ form: { a: 1 } }, r => new URLSearchParams(r.body).get('guard')],
    [
      { multipart: [{ name: 'a', value: '1' }] },
      r => r.multipartParts?.find(p => p.name === 'guard')?.value,
    ],
  ]

const bound = async (
  binding: CsrfBinding,
  init: Record<string, unknown>,
  port: CsrfBindingPort,
): Promise<ProveHttpRequest> => {
  const call = normalizeUserFetchCall('alice', '/w?x=1#f', {
    method: 'POST',
    ...init,
    csrf: binding,
  })
  return (await bindCsrfRequest('token_allowed', call.csrf, call.req, port)).req
}

describe('every declared source reaches every declared target', () => {
  for (const [from, answer] of SOURCES) {
    it(`from ${from.kind}`, async () => {
      const { port, reads } = portOf(answer)
      const header = await bound(
        { from, to: { kind: 'header', name: 'X-Send' } },
        { json: {} },
        port,
      )
      assert.equal(header.headers?.['X-Send'], TOKEN)
      const query = await bound({ from, to: { kind: 'query', name: 'g' } }, { json: {} }, port)
      assert.equal(query.url, `/w?x=1&g=${TOKEN}#f`)
      for (const [init, fieldOf] of BODIES) {
        const before = structuredClone(init)
        const req = await bound({ from, to: { kind: 'body_field', name: 'guard' } }, init, port)
        assert.equal(fieldOf(req), TOKEN)
        assert.deepEqual(init, before, 'the caller object is not mutated')
      }
      assert.equal(reads.length, 2 + BODIES.length, 'one source GET per request')
    })
  }

  it('a meta tag is a form_field, and entities decode as a browser reads them', async () => {
    const from = { kind: 'form_field', name: 'guard', fromPath: '/src' } as const
    const found = await resolveCsrfBinding(
      from,
      portOf(page({ responseBody: '<meta name="guard" content="a&amp;b">' })).port,
    )
    assert.ok(found.kind === 'resolved')
    assert.equal(found.value, 'a&b')
    assert.equal(found.receipt.sourceExchangeId, 'ex-1')
  })

  it('a field the request already sets, or a body that holds no field, is refused', () => {
    const req = { url: '/w?g=1', headers: { 'x-send': '1' }, json: { guard: 1 } }
    for (const to of [
      { kind: 'header', name: 'X-Send' },
      { kind: 'query', name: 'g' },
      { kind: 'body_field', name: 'guard' },
    ] as const)
      assert.throws(() => injectBoundField(req, to, TOKEN), /already sets/)
    const body = { kind: 'body_field', name: 'guard' } as const
    assert.throws(() => injectBoundField({ url: '/w' }, body, TOKEN), /form: \{\}/)
    assert.throws(() => injectBoundField({ url: '/w', json: [1] }, body, TOKEN), /form: \{\}/)
  })
})

describe('an unresolved source fails closed', () => {
  it('401, 403 and a redirect are session_expired', async () => {
    for (const [from] of SOURCES)
      for (const status of [401, 403, 302]) {
        const headers = {
          ...FULL_PAGE.responseHeaders,
          ...(status === 302 ? { location: '/enter' } : {}),
        }
        const found = await resolveCsrfBinding(
          from,
          portOf(page({ status, responseHeaders: headers })).port,
        )
        assert.ok(found.kind === 'session_expired', `${from.kind} ${status}: ${found.kind}`)
        assert.deepEqual(
          [found.status, found.fromPath, found.location],
          [status, '/src', status === 302 ? '/enter' : undefined],
        )
      }
  })

  it('a wrong name is token_absent, though a token sits under another name', async () => {
    const wrong: readonly CsrfBindingSource[] = [
      { kind: 'cookie', name: 'nope', primePath: '/src' },
      { kind: 'header', name: 'nope', fromPath: '/src' },
      { kind: 'json', pointer: '/nope', fromPath: '/src' },
      { kind: 'form_field', name: 'nope', fromPath: '/src' },
    ]
    for (const [i, from] of wrong.entries()) {
      const found = await resolveCsrfBinding(from, portOf(SOURCES[i]![1]).port)
      assert.ok(found.kind === 'token_absent', from.kind)
      assert.equal(found.sourceKind, from.kind)
      assert.match(found.expectedName, /nope/)
    }
  })

  it('two different values under one form name are no answer; a cleared or masked cookie is none either', async () => {
    const two = page({ responseBody: '<input name="g" value="a1"><input name="g" value="b2">' })
    const field = { kind: 'form_field', name: 'g', fromPath: '/src' } as const
    assert.equal((await resolveCsrfBinding(field, portOf(two).port)).kind, 'token_absent')
    const cookie = { kind: 'cookie', name: 'guard' } as const
    const later = (line: string) => [FULL_PAGE, page({ responseHeaders: { 'set-cookie': line } })]
    for (const line of ['guard=; Max-Age=0', 'guard=[redacted:vault:session]']) {
      const { port, reads } = portOf(page(), later(line))
      assert.equal((await resolveCsrfBinding(cookie, port)).kind, 'token_absent', line)
      assert.deepEqual(reads, [], 'no primePath, no GET')
    }
    assert.equal(
      (await resolveCsrfBinding(cookie, portOf(page(), [FULL_PAGE]).port)).kind,
      'resolved',
    )
  })
})

describe('a binding is never applied where the token must be missing', () => {
  const binding: CsrfBinding = {
    from: { kind: 'header', name: 'x-guard', fromPath: '/src' },
    to: { kind: 'header', name: 'x-send' },
  }

  it("csrf: 'omit' and an absence proof send no token and read no source", async () => {
    assert.equal(shouldApplyCsrfBinding('token_allowed', binding), true)
    assert.equal(shouldApplyCsrfBinding('csrf_absence', binding), false)
    for (const csrf of ['omit', 'auto', undefined] as const)
      assert.equal(shouldApplyCsrfBinding('token_allowed', csrf), false)
    const { port, reads } = portOf(FULL_PAGE)
    const req = { url: '/w', headers: {}, json: {} }
    const absence = await bindCsrfRequest('csrf_absence', binding, req, port)
    assert.deepEqual(absence, { kind: 'unbound', req: { ...req, csrf: 'omit' } })
    const omit = { ...req, csrf: 'omit' } as const
    assert.deepEqual(await bindCsrfRequest('token_allowed', 'omit', omit, port), {
      kind: 'unbound',
      req: omit,
    })
    assert.deepEqual(reads, [])
  })

  it('malformed bindings and one-request senders are refused by name', () => {
    const { from, to } = binding
    for (const [raw, why] of [
      [{ from }, /csrf\.to/],
      [{ from, to, header: 'x' }, /csrf\.header/],
      [{ from: { ...from, regex: 'x' }, to }, /csrf\.from\.regex/],
      [{ from: { ...from, fromPath: '//other.test/x' }, to }, /own origin/],
      [{ from: { ...from, fromPath: '/\\other.test/x' }, to }, /own origin/],
      [{ from: { ...from, fromPath: 'https://other.test/x' }, to }, /own origin/],
      [{ from, to: { kind: 'header', name: 'a b' } }, /valid header name/],
      [{ from: { kind: 'guess' }, to }, /csrf\.from\.kind/],
    ] as const)
      assert.throws(() => parseCsrfBinding(raw), why)
    assert.throws(
      () => normalizeProveHttpCall('alice', '/w', { csrf: binding }),
      /plain user\.fetch/,
    )
  })

  it('a masked token is never sent in a query, where the broker cannot swap it', async () => {
    const masked = `[redacted:${brokerCsrfSecretLabel('s-alice', 'guard', TOKEN)}]`
    const { port } = portOf(page({ responseHeaders: { 'x-guard': masked } }))
    const to = { kind: 'query', name: 'g' } as const
    await assert.rejects(bound({ ...binding, to }, { json: {} }, port), /cannot send it in a query/)
    assert.equal((await bound(binding, { json: {} }, port)).headers?.['x-send'], masked)
  })

  it('a masked token outside the carrier the broker fills is reported as literal', () => {
    const sent = { wireRequest: { literalPlaceholderCarriers: ['x-send', 'guard'] } } as never
    assert.equal(boundTokenStayedLiteral(sent, { kind: 'header', name: 'X-Send' }), true)
    assert.equal(boundTokenStayedLiteral(sent, { kind: 'body_field', name: 'guard' }), true)
    assert.equal(boundTokenStayedLiteral(sent, { kind: 'header', name: 'x-other' }), false)
  })

  it('kovo.d.ts declares the binding', () => {
    const dts = renderKovoSdkDts()
    assert.match(dts, /csrf\?: 'auto' \| 'omit' \| CsrfBinding/)
    assert.match(dts, /interface CsrfBinding \{/)
  })
})

// ------------------------------------------------------------------ real wire

const SID = 'victim-session-7f21'
type Variant = 'vuln' | 'clean'
interface Seen {
  /** Every field and header that held the token. */
  readonly carriers: readonly string[]
  readonly guard: string | null
}

async function appFor(t: TestContext) {
  const seen: Seen[] = []
  const bios = new Map<string, string>()
  const app = await listenDisposable(t, (req: IncomingMessage, res: ServerResponse) => {
    let raw = ''
    req.on('data', (c: Buffer) => (raw += c.toString('utf8')))
    req.on('end', () => {
      const send = (status: number, body: unknown, headers: Record<string, string> = {}) => {
        res.writeHead(status, { 'content-type': 'application/json', ...headers })
        res.end(typeof body === 'string' ? body : JSON.stringify(body))
      }
      const [, variant = '', leaf] = new URL(req.url ?? '/', 'http://loopback').pathname.split('/')
      if (!(req.headers.cookie ?? '').includes(`sid=${SID}`)) return send(401, { error: 'login' })
      if (leaf === 'form') {
        const sid = `sid=${SID}; Path=/; Secure; SameSite=None`
        const html = `<form method="post"><input type="hidden" name="guard" value="${TOKEN}"></form>`
        return send(200, html, { 'content-type': 'text/html', 'set-cookie': sid })
      }
      if (leaf === 'token') return send(200, { guard: TOKEN }, { 'x-guard': TOKEN })
      if (leaf === 'known')
        // Names the broker recognizes and binds itself.
        return send(
          200,
          `<form method="post"><input type="hidden" name="csrf_token" value="${TOKEN}"></form>`,
          {
            'content-type': 'text/html',
            'set-cookie': `XSRF-TOKEN=${TOKEN}; Path=/`,
          },
        )
      if (leaf === 'gone') return send(302, {}, { location: '/enter' })
      if (req.method === 'GET')
        return send(200, { profile: { bio: bios.get(variant) ?? 'initial' } })
      const form = new URLSearchParams(raw)
      const known = form.get('csrf_token') ?? (req.headers['x-xsrf-token'] as string | undefined)
      const guard =
        form.get('guard') ?? (req.headers['x-guard'] as string | undefined) ?? known ?? null
      const carriers = [
        ...['guard', 'csrf_token'].filter(n => form.get(n) === TOKEN),
        ...['x-guard', 'x-xsrf-token'].filter(n => req.headers[n] === TOKEN),
      ]
      seen.push({ carriers, guard })
      if (variant === 'clean' && guard !== TOKEN) return send(403, { error: 'guard' })
      bios.set(variant, form.get('bio') ?? '')
      return send(200, { ok: true })
    })
  })
  const rt = await createSeamScanRuntime({
    target: app.origin,
    personas: { victim: { tenant: 't1', role: 'member', cookies: { sid: SID } } },
  })
  t.after(() => rt.dispose())
  const prove = async (script: string, variant: Variant): Promise<ProofScriptOutcome> =>
    (await rt.kernel.runProofScript({
      oracle: 'csrf_bypass',
      script,
      args: { base: `/${variant}` },
    })) as ProofScriptOutcome
  return { seen, prove }
}

/** The control and the probe declare the same binding: only the control may carry the token. */
const csrfProof = (from: string, to: string): string => `
  const c = kovo.mint('mutationCanary')
  const url = kovo.args.base + '/profile'
  const victim = kovo.user('victim')
  const csrf = { from: ${from}, to: ${to} } satisfies CsrfBinding
  await kovo.control(() => victim.fetch(url, { method: 'POST', form: { bio: 'ctl-bio-1' }, csrf }))
  await kovo.control('unauthControl', () => kovo.user('anonymous').fetch(url, { method: 'POST', form: { bio: 'anon' }, csrf: 'omit' }))
  await kovo.control('beforeRead', () => victim.fetch(url))
  const headers = { origin: 'https://fixture-m.invalid', 'sec-fetch-site': 'cross-site', 'sec-fetch-mode': 'navigate' }
  await kovo.probe(() => victim.fetch(url, { method: 'POST', form: { bio: c }, headers, csrf }))
  await kovo.control('afterRead', () => victim.fetch(url))`

const FORM = "{ kind: 'form_field', name: 'guard', fromPath: kovo.args.base + '/form' }"
const FIELD = "{ kind: 'body_field', name: 'guard' }"

describe('a declared binding through the prove host', () => {
  it('confirms the vulnerable app and not its clean twin', async t => {
    const { seen, prove } = await appFor(t)
    const vuln = await prove(csrfProof(FORM, FIELD), 'vuln')
    assert.equal(vuln.confirmed, true, JSON.stringify([vuln.reasonCode, vuln.hint]))
    assert.ok(
      seen.some(s => s.guard === TOKEN),
      'the control carried the bound token',
    )
    assert.ok(
      seen.some(s => s.guard === null),
      'the probe carried none',
    )
    const clean = await prove(csrfProof(FORM, FIELD), 'clean')
    assert.equal(clean.confirmed, false)
    assert.match(clean.reasonCode ?? '', /csrf_bypass_probe_rejected/, String(clean.hint))
  })

  it('binds a response header and a JSON leaf on the live wire', async t => {
    const { seen, prove } = await appFor(t)
    const path = "kovo.args.base + '/token'"
    for (const from of [
      `{ kind: 'header', name: 'x-guard', fromPath: ${path} }`,
      `{ kind: 'json', pointer: '/guard', fromPath: ${path} }`,
    ]) {
      seen.length = 0
      await prove(csrfProof(from, "{ kind: 'header', name: 'x-guard' }"), 'clean')
      assert.equal(seen[0]?.guard, TOKEN, from)
    }
  })

  it('binds a token under a name the broker also binds, to that carrier or to another', async t => {
    const { seen, prove } = await appFor(t)
    const path = "kovo.args.base + '/known'"
    const field = `{ kind: 'form_field', name: 'csrf_token', fromPath: ${path} }`
    for (const [from, to, carrier] of [
      [field, "{ kind: 'body_field', name: 'csrf_token' }", 'csrf_token'],
      [field, "{ kind: 'header', name: 'x-guard' }", 'x-guard'],
      [
        `{ kind: 'cookie', name: 'XSRF-TOKEN', primePath: ${path} }`,
        "{ kind: 'header', name: 'X-XSRF-TOKEN' }",
        'x-xsrf-token',
      ],
    ] as const) {
      seen.length = 0
      const out = await prove(csrfProof(from, to), 'clean')
      assert.ok(
        seen[0]?.carriers.includes(carrier),
        JSON.stringify([from, out.reasonCode, out.hint]),
      )
      assert.doesNotMatch(JSON.stringify(out), /csrf_binding_masked/)
    }
  })

  it('an unresolved token names its cause and sends no write', async t => {
    const { seen, prove } = await appFor(t)
    for (const [from, why] of [
      ["{ kind: 'form_field', name: 'nope', fromPath: kovo.args.base + '/form' }", /token_absent/],
      [
        "{ kind: 'form_field', name: 'guard', fromPath: kovo.args.base + '/gone' }",
        /session_expired/,
      ],
    ] as const) {
      const out = await prove(csrfProof(from, FIELD), 'clean')
      assert.equal(out.confirmed, false)
      assert.match(JSON.stringify(out), why)
      assert.deepEqual(seen, [])
    }
  })
})

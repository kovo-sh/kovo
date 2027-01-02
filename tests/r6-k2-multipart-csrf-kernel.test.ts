/**
 * @kernel V6C-N2 (<5s, $0): `csrf_bypass` over `multipart/form-data`. The kernel reads a text-only envelope framed by its
 * one header-declared boundary, pairs the controls field by field (never by their random boundaries), and leaves every
 * other multipart body unobserved. Section 1 replays the R3-05 corpus pins, section 2 the two readers, section 3 the
 * real `createSeamScanRuntime` -> `CodingProveHost` -> kernel path over loopback, vulnerable and clean twins.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, it, type TestContext } from 'node:test'
import type { ProofScriptOutcome } from '../src/server/core/ports/kovo-scan-runtime.ts'
import { evaluateProtocolStateOracle } from '../src/server/kernel/oracles/protocol-state.ts'
import { sealArms, UNOBSERVED } from '../src/server/kernel/support/protocol-state-arms-view.ts'
import { textMultipartOf } from '../src/server/kernel/support/request-plane-diffs.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'

interface Pin {
  readonly id: string
  readonly side: 'tp' | 'fp'
  readonly oracle: 'csrf_bypass'
  readonly expectedRejectedBy?: string
  readonly input: unknown
}
interface Corpus {
  readonly id: string
  readonly side: 'tp' | 'fp'
  readonly expected: { readonly confirmed: boolean }
  readonly r6k2Pins: readonly Pin[]
}
const FP_CASES = [
  'r305-r6k2-dup-part-fp',
  'r305-r6k2-missing-boundary-fp',
  'r305-r6k2-binary-part-fp',
  'r305-r6k2-encoding-confusion-fp',
  'r305-r6k2-proto-part-fp',
  'r305-p0-k2-multipart-later-delimiter-framing-8bad32527eaa-fp',
  'r305-review-0db9b694f9-multipart-header-spelling-fp',
] as const
const TP_CASE = 'r305-r6k2-multipart-csrf-tp'
const corpus = (id: string): Corpus =>
  JSON.parse(readFileSync(new URL(`./parity/corpus/${id}.json`, import.meta.url), 'utf8')) as Corpus
const verdict = (p: Pin) =>
  evaluateProtocolStateOracle({ oracle: p.oracle, input: p.input } as never)

describe('R3-05 corpus pins (@kernel)', () => {
  for (const id of [...FP_CASES, TP_CASE])
    it(`${id} settles every variant`, () => {
      const c = corpus(id)
      assert.equal(c.expected.confirmed, c.side === 'tp')
      assert.ok(c.r6k2Pins.some(p => p.side === 'tp'))
      assert.equal(
        c.r6k2Pins.some(p => p.side === 'fp'),
        c.side === 'fp',
      )
      for (const p of c.r6k2Pins) {
        const v = verdict(p)
        assert.equal(v.confirmed, p.side === 'tp', `${p.id}: ${v.rejectedBy} ${v.reason}`)
        if (p.side === 'fp') assert.equal(v.rejectedBy, p.expectedRejectedBy, p.id)
      }
    })

  it('a refused probe or an unpersisted canary never confirms', () => {
    const tp = corpus(TP_CASE).r6k2Pins[0]!
    const variant = (edit: (input: Record<string, Record<string, unknown>>) => void) => {
      const input = structuredClone(tp.input) as Record<string, Record<string, unknown>>
      edit(input)
      return verdict({ ...tp, input }).rejectedBy
    }
    const refused = variant(i => {
      i.crossOriginProbe!.status = 403
    })
    assert.equal(refused, 'csrf_bypass_probe_rejected')
    const dropped = variant(i => {
      i.afterReadback!.responseBody = i.beforeReadback!.responseBody
    })
    assert.equal(dropped, 'csrf_bypass_state_not_persisted')
  })
})

const B = '----KovoBoundaryd4'
const TYPE = `multipart/form-data; boundary=${B}`
const field = (name: string, value: string): string =>
  `Content-Disposition: form-data; name="${name}"\r\n\r\n${value}`
const envelope = (...parts: readonly string[]): string =>
  `${parts.map(p => `--${B}\r\n${p}\r\n`).join('')}--${B}--\r\n`

/** The arms view's request reading (the policy's urlencoded reader is never reached by a multipart body). */
function payload(requestHeaders: Record<string, string>, requestBody: string): unknown {
  const arm = { exchangeId: 'x1', seq: 1, origin: 'https://app.example.test', method: 'POST' }
  const ex = { ...arm, pathAndQuery: '/p', status: 200, requestHeaders, requestBody }
  const av = sealArms([ex as never], {
    decodeJson: t => JSON.parse(t) as unknown,
    accepted: () => true,
    writeAccepted: () => true,
    responseJsonReading: () => ({ kind: 'observed', value: undefined }),
    formFields: () => assert.fail('urlencoded reader'),
  })
  return av!.requestPayload(ex as never)
}

describe('the one multipart field reading (@kernel)', () => {
  it('reads text parts in wire order and keeps a `__proto__` part as own data', () => {
    const read = payload(
      { 'content-type': TYPE },
      envelope(field('__proto__', 'x'), field('a', '1')),
    )
    assert.deepEqual(Object.entries(read as object), [
      ['__proto__', 'x'],
      ['a', '1'],
    ])
    assert.equal(Object.getPrototypeOf(read), Object.prototype)
    assert.equal(({} as Record<string, unknown>).x, undefined)
  })

  it('every counterexample body is unobserved', () => {
    const ok = field('bio', 'c')
    const bad: readonly (readonly [string, Record<string, string>, string])[] = [
      ['repeated part name', { 'content-type': TYPE }, envelope(ok, field('bio', 'd'))],
      [
        'repeated __proto__',
        { 'content-type': TYPE },
        envelope(field('__proto__', 'a'), field('__proto__', 'b')),
      ],
      ['no declared boundary', { 'content-type': 'multipart/form-data' }, envelope(ok)],
      ['repeated content-type', { 'content-type': TYPE, 'Content-Type': TYPE }, envelope(ok)],
      ['unclosed', { 'content-type': TYPE }, `--${B}\r\n${ok}\r\n`],
      [
        'nameless part',
        { 'content-type': TYPE },
        envelope(ok, 'Content-Disposition: form-data\r\n\r\nx'),
      ],
      ['file part', { 'content-type': TYPE }, envelope(ok, field('f"; filename="a.txt', 'x'))],
      [
        'digest leaf',
        { 'content-type': TYPE },
        envelope(ok, field('f', `[binary sha256:${'ab'.repeat(32)} bytes:3]`)),
      ],
    ]
    for (const [name, headers, body] of bad) assert.equal(payload(headers, body), UNOBSERVED, name)
  })

  it('refuses framing that server parsers read differently', () => {
    const ok = field('bio', 'c')
    assert.equal(textMultipartOf(TYPE, envelope(ok))?.parts.length, 1)
    // A bare LF inside a value is data, not framing.
    assert.equal(textMultipartOf(TYPE, envelope(field('bio', 'a\nb'), ok))?.parts[0]?.value, 'a\nb')
    const encoded = ok.replace('\r\n\r\n', '\r\nContent-Transfer-Encoding: base64\r\n\r\n')
    const json = ok.replace('\r\n\r\n', '\r\nContent-Type: application/json\r\n\r\n')
    for (const body of [
      `preamble\r\n${envelope(ok)}`,
      `${envelope(ok)}${envelope(field('bio', 'd'))}`,
      envelope(ok).replaceAll('\r\n', '\n'),
      envelope(field('bio', `c\n--${B}\nx`)),
      envelope(field('b\\"io', 'c')),
      envelope(encoded),
      // P0 0db9b694f9: the shared decoder accepts a bare LF or padding on every delimiter line, not only the first.
      envelope(ok, field('b', 'd')).replace(`d\r\n--${B}--`, `d\n--${B}--`),
      envelope(ok, field('b', 'd')).replace(`c\r\n--${B}\r\n`, `c\r\n--${B}\n`),
      envelope(ok, field('b', 'd')).replace(`c\r\n--${B}\r\n`, `c\r\n--${B}\t\r\n`),
      envelope(ok).replace(`--${B}\r\n`, `--${B} \r\n`),
      envelope(ok.replace('\r\n\r\n', '\nContent-Type: text/plain\r\n\r\n')),
      envelope(ok.replace('\r\n\r\n', '\r\nContent-Type: text/plain\r\r\n\r\n')),
      envelope(` ${ok}`),
      envelope(ok.replace('Disposition:', 'Disposition :')),
      envelope(json),
      // R3-05 review of 0db9b694f9: a disposition a strict parser errors on names no field there.
      ...[
        'name = "bio"',
        '=x; name="bio"',
        '; name="bio"',
        'name=bio',
        'name="bio";',
        'NAME="bio"',
      ].map(x => envelope(ok.replace('name="bio"', x))),
      envelope(ok.replace('\r\n\r\n', '\r\nContent-Type: text / plain\r\n\r\n')),
    ])
      assert.equal(textMultipartOf(TYPE, body), null, JSON.stringify(body))
    const typed = (type: string, b = B) => textMultipartOf(type, envelope(ok).replaceAll(B, b))
    for (const type of [
      `multipart/form-data;boundary=${B}`,
      `Multipart/Form-Data; boundary="${B}"`,
    ])
      assert.equal(typed(type)?.parts.length, 1, type)
    for (const type of [TYPE.replace('=', ' = '), TYPE.replace('; ', '; =x; '), `${TYPE};`])
      assert.equal(typed(type), null, type)
    for (const b of ['b'.repeat(71), 'a b', 'a/b'])
      assert.equal(typed(`multipart/form-data; boundary="${b}"`, b), null, b)
  })

  it('an unauth control adding a field only a verbatim replay may carry never binds', () => {
    const tp = corpus(TP_CASE).r6k2Pins.find(p => p.id === 'unauth-is-verbatim-replay-tp')!
    const input = structuredClone(tp.input) as Record<string, Record<string, unknown>>
    const unauth = input.unauthControl!
    unauth.requestBody = String(unauth.requestBody).replace('tok-5c1e90b7', 'tok-other')
    assert.equal(verdict({ ...tp, input }).rejectedBy, 'csrf_bypass_target_mismatch')
  })
})

type Variant = 'vuln' | 'clean'
const [SID, SIG] = ['victim-session-7ac20e91d4b8f635', '4f0e6b1da9c27358e2b4']

/** Settings app over `FormData`: only the clean twin checks the anti-forgery field on cross-origin posts too. */
async function runtimeFor(t: TestContext) {
  const saved = new Map<Variant, string>()
  const app = await listenDisposable(t, (req, res) => {
    const chunks: Buffer[] = []
    req.on('data', (c: Buffer) => chunks.push(c))
    req.on('end', () => {
      const variant: Variant = req.url!.startsWith('/clean') ? 'clean' : 'vuln'
      const json = (status: number, body: unknown): void => {
        const cookie = `sid=${SID}; Path=/; Secure; SameSite=None`
        res.writeHead(status, { 'content-type': 'application/json', 'set-cookie': cookie })
        res.end(JSON.stringify(body))
      }
      if (!(req.headers.cookie ?? '').includes(`sid=${SID}`)) return json(401, { error: 'login' })
      if (req.method !== 'POST') return json(200, { theme: saved.get(variant) ?? 'initial' })
      const headers = { 'content-type': req.headers['content-type'] ?? '' }
      void new Response(Buffer.concat(chunks), { headers }).formData().then(
        f => {
          const checked = variant === 'clean' || req.headers.origin === `http://${req.headers.host}`
          if (checked && f.get('f_91a') !== SIG) return json(403, { error: 'refused' })
          saved.set(variant, String(f.get('theme')))
          return json(200, { ok: true })
        },
        () => json(400, { error: 'body' }),
      )
    })
  })
  const rt = await createSeamScanRuntime({
    target: app.origin,
    personas: { victim: { tenant: 't1', role: 'member', cookies: { sid: SID } } },
  })
  t.after(() => rt.dispose())
  return async (variant: Variant, unauth: 'script' | 'host') =>
    (await rt.kernel.runProofScript({
      oracle: 'csrf_bypass',
      script: script(unauth),
      args: { base: `/${variant}`, own: app.origin, sig: SIG },
    })) as ProofScriptOutcome
}

const script = (unauth: 'script' | 'host'): string => `
  const c = kovo.mint('mutationCanary')
  const url = kovo.args.base + '/settings'
  const post = (who, fields, origin) => {
    const body = new FormData()
    for (const [k, v] of Object.entries(fields)) body.append(k, v)
    const crossSite = { 'sec-fetch-site': 'cross-site', 'sec-fetch-mode': 'navigate' }
    const headers = origin === kovo.args.own ? { origin } : { origin, ...crossSite }
    return kovo.user(who).fetch(url, { method: 'POST', body, headers, csrf: 'omit' })
  }
  const own = kovo.args.own
  await post('victim', { theme: 'dark' }, own)
  await kovo.control(() => post('victim', { f_91a: kovo.args.sig, theme: 'dark' }, own))
  ${unauth === 'script' ? "await kovo.control('unauthControl', () => post('anonymous', { theme: 'dark' }, own))" : ''}
  await kovo.probe(() => post('victim', { theme: c }, 'https://fixture-m.invalid'), { observe: () => kovo.user('victim').fetch(url) })`

const brief = (o: ProofScriptOutcome): string => JSON.stringify([o.reasonCode, o.hint])

describe('live FormData hops through the prove host', () => {
  for (const unauth of ['script', 'host'] as const)
    it(`confirms the vulnerable twin only (${unauth} unauth control)`, async t => {
      const prove = await runtimeFor(t)
      const vuln = await prove('vuln', unauth)
      assert.equal(vuln.confirmed, true, brief(vuln))
      const clean = await prove('clean', unauth)
      assert.equal(clean.confirmed, false, brief(clean))
      assert.match(clean.reasonCode ?? '', /csrf_bypass_probe_rejected/, brief(clean))
    })
})

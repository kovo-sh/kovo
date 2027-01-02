/**
 * Rung-1 (<5s, $0) `csrf_bypass` token-carrier custody over Post/Redirect/Get controls and live byte-transport
 * `FormData` hops: a PRG control pins an opaque carrier whose omission was denied; an all-text multipart body reads as
 * its form fields while any binary / file part keeps the whole body opaque (the probe stays `valid`); two hops whose
 * `Content-Type` differs only by its random boundary share one frame. Pinned at the labeller and end to end through
 * the real `createSeamScanRuntime` -> `CodingProveHost` -> untouched `protocol_state` kernel, each with a clean twin.
 */
import assert from 'node:assert/strict'
import type { IncomingMessage, ServerResponse } from 'node:http'
import { describe, it, type TestContext } from 'node:test'
import type { ProofScriptOutcome } from '../src/server/core/ports/kovo-scan-runtime.ts'
import { csrfTokenStateOf } from '../src/server/verify/coding-prove/prove-csrf-token-carrier.ts'
import {
  requestBodyViewOf,
  requestJsonOf,
} from '../src/server/verify/coding-prove/prove-csrf-request-view.ts'
import type { ProveWireBody } from '../src/server/verify/coding-prove/prove-http-body.ts'
import { proveWireBodyTranscript } from '../src/server/verify/coding-prove/prove-recorded-wire-body.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'

const [SIG, CANARY, APP, CROSS] = [
  '9d03be71c4a2f85e60b7',
  'cnry_5e1a9c',
  'http://app.test',
  'http://cross-site.test',
]
const FORM = 'application/x-www-form-urlencoded'

interface Hop {
  readonly body: string | ProveWireBody
  readonly type?: string
  readonly status?: number
  readonly location?: string
  readonly origin?: string
}

const ex = (seq: number, o: Hop) => {
  const text = typeof o.body === 'string'
  const type = o.type ?? (text ? FORM : undefined)
  const recorded = {
    exchangeId: `ex-${seq}`,
    seq,
    origin: APP,
    method: 'POST',
    path: '/settings',
    pathAndQuery: '/settings',
    query: {},
    // The byte transport owns the multipart boundary: such a hop records no `Content-Type`.
    requestHeaders: {
      cookie: 'sid=s1',
      origin: o.origin ?? APP,
      ...(type === undefined ? {} : { 'content-type': type }),
    },
    requestBody: typeof o.body === 'string' ? o.body : proveWireBodyTranscript(o.body),
    requestJson: undefined,
    ...(typeof o.body === 'string' ? {} : { wireRequestBody: o.body }),
    status: o.status ?? 200,
    responseHeaders: o.location === undefined ? {} : { location: o.location },
    responseBody: '',
    responseJson: undefined,
    actorPersona: 'alice',
    credentialFingerprint: 'fp-alice',
    wireRequest: { hostAddedHeaders: [], csrf: 'not_bound' },
  }
  return recorded
}

/** Control, same-origin omission hop, cross-origin probe: the opaque carrier is attested by the differential alone. */
function stateOf(control: Hop, omission: Hop, probe: Hop): ReturnType<typeof csrfTokenStateOf> {
  const exchanges = [ex(1, control), ex(2, omission), ex(3, { origin: CROSS, ...probe })]
  return csrfTokenStateOf({
    armOf: ex => ex as never,
    state: { exchanges } as never,
    control: exchanges[0] as never,
    probe: exchanges[2] as never,
    canary: CANARY,
    resourceData: [] as never,
  })
}

const parts = (fields: Record<string, string>): ProveWireBody => ({
  multipartParts: Object.entries(fields).map(([name, value]) => ({ name, value })),
})

describe('omission pinning on a Post/Redirect/Get control', () => {
  const control: Hop = {
    body: `f_91a=${SIG}&theme=dark`,
    status: 303,
    location: '/settings/saved',
  }
  const omitted: Hop = { body: 'theme=dark', status: 419 }
  const probe: Hop = { body: `theme=${CANARY}` }

  it('a 302 / 303 PRG control pins the omitted carrier', () => {
    assert.equal(stateOf(control, omitted, probe), 'missing')
    assert.equal(stateOf({ ...control, status: 302 }, omitted, probe), 'missing')
  })

  it('a login bounce, canonical move, cross-origin or 307 redirect pins nothing', () => {
    for (const location of ['/login', '/settings/', 'http://elsewhere.test/saved'])
      assert.equal(stateOf({ ...control, location }, omitted, probe), null, location)
    assert.equal(stateOf({ ...control, status: 307 }, omitted, probe), null)
  })

  it('an accepted omission pins nothing and a probe keeping the carrier is valid', () => {
    assert.equal(stateOf(control, { ...omitted, status: 200 }, probe), null)
    assert.equal(stateOf(control, { ...control, body: 'theme=dark' }, probe), null)
    assert.equal(stateOf(control, omitted, { body: `f_91a=${SIG}&theme=${CANARY}` }), 'valid')
  })
})

describe('byte-transport multipart bodies', () => {
  const control: Hop = { body: parts({ f_91a: SIG, theme: 'dark' }) }
  const omitted: Hop = { body: parts({ theme: 'dark' }), status: 403 }

  it('all-text parts read as ordered form fields, repeated names kept', () => {
    const body = {
      multipartParts: [
        { name: 'tag', value: 'a' },
        { name: 'tag', value: 'b' },
      ],
    }
    const view = requestBodyViewOf(ex(1, { body }) as never)
    assert.ok(view.kind === 'decoded' && view.body.format === 'form')
    assert.deepEqual(view.body.pairs, [
      ['tag', 'a'],
      ['tag', 'b'],
    ])
    assert.deepEqual(
      { ...(requestJsonOf(ex(1, { body }) as never) as object) },
      { tag: ['a', 'b'] },
    )
  })

  it('a dropped text part is missing; a kept or moved token is valid', () => {
    assert.equal(stateOf(control, omitted, { body: parts({ theme: CANARY }) }), 'missing')
    const kept = parts({ f_91a: SIG, theme: CANARY })
    assert.equal(stateOf(control, omitted, { body: kept }), 'valid')
    const moved = parts({ other: SIG, theme: CANARY })
    assert.equal(stateOf(control, omitted, { body: moved }), 'valid')
  })

  it('any binary or file part, or a raw byte body, is opaque: the probe is valid', () => {
    const text = { name: 'theme', value: CANARY }
    const opaque: readonly ProveWireBody[] = [
      { multipartParts: [text, { name: 'file', contentBase64: 'AQID', filename: 'a.bin' }] },
      { multipartParts: [text, { name: 'raw', contentBase64: 'AQID' }] },
      { multipartParts: [text, { name: 'file', value: 'x', filename: `${SIG}.txt` }] },
      { multipartParts: [text, { name: 'neither' }] },
      { bodyBase64: Buffer.from(`f_91a=${SIG}&theme=${CANARY}`).toString('base64') },
    ]
    for (const body of opaque) {
      // A declared form type never makes the digest transcript of a byte body a readable form.
      const hop = { body, type: 'bodyBase64' in body ? FORM : undefined } as Hop
      assert.deepEqual(requestBodyViewOf(ex(1, hop) as never), { kind: 'opaque_binary' })
      assert.equal(requestJsonOf(ex(1, hop) as never), undefined)
      assert.equal(stateOf(control, omitted, hop), 'valid')
    }
  })
})

describe('same-origin frame compares the media essence', () => {
  const envelope = (boundary: string, fields: Record<string, string>): Hop => ({
    type: `multipart/form-data; boundary=${boundary}`,
    body:
      Object.entries(fields)
        .map(
          ([k, v]) =>
            `--${boundary}\r\nContent-Disposition: form-data; name="${k}"\r\n\r\n${v}\r\n`,
        )
        .join('') + `--${boundary}--\r\n`,
  })
  const control = envelope('----KovoA1', { f_91a: SIG, theme: 'dark' })
  const probe = envelope('----KovoC3', { theme: CANARY })

  it('per-hop random boundaries share one frame', () => {
    const omitted = { ...envelope('----KovoB2', { theme: 'dark' }), status: 403 }
    assert.equal(stateOf(control, omitted, probe), 'missing')
  })

  it('another media type or another Origin is a second difference and pins nothing', () => {
    assert.equal(stateOf(control, { body: 'theme=dark', status: 403 }, probe), null)
    const foreign = { ...envelope('----KovoB2', { theme: 'dark' }), status: 403, origin: CROSS }
    assert.equal(stateOf(control, foreign, probe), null)
  })
})

type Variant = 'vuln' | 'clean'
const VICTIM_SID = 'victim-session-4be1c07a9d2f58e3'

/** Settings app: the same-origin form needs the opaque field; only the clean twin also needs it cross-origin. */
function route(
  saved: Map<Variant, string>,
  own: string,
  variant: Variant,
  req: IncomingMessage,
  fields: FormData | null,
  res: ServerResponse,
): void {
  const json = (status: number, body: unknown): void => {
    res.writeHead(status, {
      'content-type': 'application/json',
      'set-cookie': `sid=${VICTIM_SID}; Path=/; Secure; SameSite=None`,
    })
    res.end(JSON.stringify(body))
  }
  if (!(req.headers.cookie ?? '').includes(`sid=${VICTIM_SID}`))
    return json(401, { error: 'login_required' })
  if (fields === null) return json(200, { theme: saved.get(variant) ?? 'initial' })
  const checks = variant === 'clean' || req.headers.origin === own
  if (checks && fields.get('f_91a') !== SIG) return json(403, { error: 'refused' })
  saved.set(variant, String(fields.get('theme') ?? ''))
  res.writeHead(303, { location: `/${variant}/saved` })
  res.end()
}

async function runtimeFor(t: TestContext) {
  const saved = new Map<Variant, string>()
  const wireTypes: string[] = []
  const app = await listenDisposable(t, (req, res) => {
    const chunks: Buffer[] = []
    req.on('data', (c: Buffer) => chunks.push(c))
    req.on('end', () => {
      const variant = new URL(req.url ?? '/', 'http://loopback').pathname.split('/')[1]
      if (variant !== 'vuln' && variant !== 'clean') return void res.writeHead(404).end()
      const type = req.headers['content-type'] ?? ''
      const own = `http://${req.headers.host}`
      if (req.method !== 'POST') return route(saved, own, variant, req, null, res)
      wireTypes.push(type)
      const body = new Response(Buffer.concat(chunks), { headers: { 'content-type': type } })
      void body.formData().then(
        f => route(saved, own, variant, req, f, res),
        () => res.writeHead(400).end(),
      )
    })
  })
  const rt = await createSeamScanRuntime({
    target: app.origin,
    personas: { victim: { tenant: 't1', role: 'member', cookies: { sid: VICTIM_SID } } },
  })
  t.after(() => rt.dispose())
  const prove = async (carrier: 'form' | 'multipart', variant: Variant) =>
    (await rt.kernel.runProofScript({
      oracle: 'csrf_bypass',
      script: script(carrier),
      args: { base: `/${variant}`, own: app.origin, sig: SIG },
    })) as ProofScriptOutcome
  return { prove, wireTypes }
}

const script = (carrier: 'form' | 'multipart'): string => `
  const c = kovo.mint('mutationCanary')
  const url = kovo.args.base + '/settings'
  const post = (who, fields, origin) => {
    let body = new URLSearchParams(fields)
    if (${JSON.stringify(carrier)} === 'multipart') {
      body = new FormData()
      for (const [k, v] of Object.entries(fields)) body.append(k, v)
    }
    const crossSite = { 'sec-fetch-site': 'cross-site', 'sec-fetch-mode': 'navigate' }
    const headers = origin === kovo.args.own ? { origin } : { origin, ...crossSite }
    return kovo.user(who).fetch(url, { method: 'POST', body, headers, csrf: 'omit' })
  }
  const own = kovo.args.own
  await post('victim', { theme: 'dark' }, own)
  await kovo.control(() => post('victim', { f_91a: kovo.args.sig, theme: 'dark' }, own))
  await kovo.control('unauthControl', () => post('anonymous', { theme: 'dark' }, own))
  await kovo.probe(() => post('victim', { theme: c }, 'https://fixture-m.invalid'), { observe: () => kovo.user('victim').fetch(url) })`

const brief = (out: ProofScriptOutcome): string =>
  JSON.stringify({ confirmed: out.confirmed, rc: out.reasonCode, h: out.hint })

describe('csrf_bypass through the prove host', () => {
  it('a PRG form control confirms on the vulnerable twin only', async t => {
    const { prove } = await runtimeFor(t)
    const vuln = await prove('form', 'vuln')
    assert.equal(vuln.confirmed, true, brief(vuln))
    const clean = await prove('form', 'clean')
    assert.equal(clean.confirmed, false, brief(clean))
    assert.match(clean.reasonCode ?? '', /csrf_bypass_probe_rejected/, brief(clean))
  })

  it('live FormData hops pass carrier custody and reach the kernel; the clean twin never confirms', async t => {
    const { prove, wireTypes } = await runtimeFor(t)
    const vuln = await prove('multipart', 'vuln')
    assert.ok(wireTypes.length > 0 && wireTypes.every(x => x.startsWith('multipart/form-data;')))
    assert.notEqual(vuln.reasonCode, 'missing_protocol_state_custody', brief(vuln))
    assert.doesNotMatch(vuln.reasonCode ?? '', /token_not_bypassed/, brief(vuln))
    const clean = await prove('multipart', 'clean')
    assert.equal(clean.confirmed, false, brief(clean))
  })
})

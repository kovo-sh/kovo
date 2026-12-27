/**
 * C-44 (T-K7b): `jwt_oauth_bypass` over a JWT in one query / form / JSON body slot (`JwtWireCarrier`).
 *
 * Section 1 drives the real entrypoint (`createSeamScanRuntime` -> `CodingProveHost` -> broker -> loopback wire ->
 * untouched kernel) against a lax app that decodes the token without verifying it and its signature-verifying clean twin.
 * Section 2 settles the same wire shapes on `kernel.evaluateCausalProof` and pins every fail-closed guard: a repeated
 * query / JSON / form key, a second distinct JWS, an invalid control that differs outside the slot, a credential-free
 * control that keeps the slot, ambient credentials, and a target-served token.
 */
import assert from 'node:assert/strict'
import { createHmac, randomBytes } from 'node:crypto'
import { readFileSync } from 'node:fs'
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http'
import type { AddressInfo } from 'node:net'
import { after, before, describe, test } from 'node:test'
import type { ProofScriptOutcome } from '../src/server/core/ports/kovo-scan-runtime.ts'
import {
  readRequestSlot,
  requestSlotJws,
  type JwtWireCarrier,
  type RequestSlotCarrier,
  type SlotRequest,
} from '../src/server/kernel/support/jwt-wire-carrier.ts'
import { createKernel, type JwtOauthBypassCausalRequest } from '../src/server/kernel/index.ts'
import type { KernelInputSnapshotInsert, KernelInputSnapshotRow } from '../src/server/store.ts'
import { liveKernelKisTaps } from '../src/server/verify/adjudicator/v11-claim-adjudicator.ts'
import { evaluateCausalProofWithKis } from '../src/server/verify/coding-prove/causal/producer-kit.ts'
import { evaluateSnapshot } from '../src/server/verify/diagnostics/counterfactual-diff.ts'
import { liveKisSink } from '../src/server/verify/replay/live-kis-sink.ts'
import { inlineInsertedSnapshotJson, parseKernelInputSnapshot } from './helpers/kis-inline-read.ts'
import { withKisReadBack } from './helpers/kis-read-back.ts'
import { isJwtWireCarrier } from '../src/server/verify/replay/kis-causal-jwt.ts'
import {
  forgedJws,
  GARBAGE_TOKEN as GARBAGE,
  jwtCausalVerdict,
  sha256,
} from './helpers/jwt-causal-pin.ts'
import {
  FORGED,
  JSON_BODY,
  OTHER,
  QUERY,
  slotCorpusPins,
  slotRequestOf,
  type SlotRound,
} from './helpers/jwt-slot-round.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'

const b64u = (v: unknown) => Buffer.from(JSON.stringify(v)).toString('base64url')
const FORM = 'application/x-www-form-urlencoded'

// ---- 1. real entrypoint ----

const SID = 'member-session-91c4e7a2d8b35f60'
const KEY = 'app-a-signing-key'
const signed = (claims: unknown): string => {
  const head = `${b64u({ alg: 'HS256', typ: 'JWT' })}.${b64u(claims)}`
  return `${head}.${createHmac('sha256', KEY).update(head).digest('base64url')}`
}
const GENUINE = signed({ sub: 'user-7', scope: 'reader' })

let origin = ''
let rt: Awaited<ReturnType<typeof createSeamScanRuntime>> | null = null

const verifies = (token: string): boolean => {
  const [h, c, s] = token.split('.')
  return createHmac('sha256', KEY).update(`${h}.${c}`).digest('base64url') === s
}
const decodes = (token: string): boolean => {
  try {
    const claims: unknown = JSON.parse(
      Buffer.from(token.split('.')[1] ?? '', 'base64url').toString(),
    )
    return typeof claims === 'object' && claims !== null && 'sub' in claims
  } catch {
    return false // garbage: the lax app refuses an undecodable token too
  }
}

const notes = new Map<string, string>()

/** `/<variant>/notes[/<id>]` (body `token`, JSON or form), `/<variant>/me?token=` and `POST /<variant>/graphql` (`variables.token`); `/<variant>/link` issues a genuine token. */
async function handle(req: IncomingMessage, res: ServerResponse): Promise<void> {
  const chunks: Buffer[] = []
  for await (const c of req) chunks.push(c as Buffer)
  const body = Buffer.concat(chunks).toString()
  const url = new URL(req.url ?? '/', 'http://loopback')
  const [, variant, route, id] = url.pathname.split('/')
  const send = (status: number, v: unknown) => {
    res.writeHead(status, { 'content-type': 'application/json' })
    res.end(JSON.stringify(v))
  }
  const session = (req.headers.cookie ?? '').includes(`sid=${SID}`)
  if (route === 'link')
    return session ? send(200, { share: GENUINE }) : send(401, { error: 'login' })
  if (route === 'notes') {
    const form = (req.headers['content-type'] ?? '').startsWith(FORM)
    const sent: Record<string, unknown> = form
      ? Object.fromEntries(new URLSearchParams(body))
      : JSON.parse(body || '{}')
    const given = typeof sent['token'] === 'string' ? sent['token'] : ''
    if (!session && !(variant === 'vuln' ? decodes(given) : verifies(given)))
      return send(401, { error: 'invalid_token' })
    if (id === undefined) {
      const minted = `n-${randomBytes(8).toString('hex')}`
      notes.set(minted, 'draft')
      return send(201, { id: minted, title: 'draft' })
    }
    if (req.method !== 'GET') notes.set(id, String(sent['title']))
    return send(200, { id, title: notes.get(id) })
  }
  const token =
    route === 'graphql'
      ? String(JSON.parse(body || '{}')?.variables?.token ?? '')
      : (url.searchParams.get('token') ?? '')
  const ok = session || (variant === 'vuln' ? decodes(token) : verifies(token))
  if (!ok) return send(401, { error: 'invalid_token' })
  const me = { id: 'user-7', plan: 'team-private-plan' }
  send(200, route === 'graphql' ? { data: { me } } : { user: me })
}
const server = createServer((req, res) => void handle(req, res))

before(async () => {
  await new Promise<void>(r => server.listen(0, '127.0.0.1', r))
  origin = `http://127.0.0.1:${(server.address() as AddressInfo).port}`
  rt = await createSeamScanRuntime({
    target: origin,
    personas: { member: { tenant: 't1', role: 'member', cookies: { sid: SID } } },
  })
})
after(async () => {
  await rt?.dispose()
  server.closeAllConnections()
  await new Promise<void>(r => server.close(() => r()))
})

const prove = (script: string, variant: 'vuln' | 'clean'): Promise<ProofScriptOutcome> =>
  rt!.kernel.runProofScript({
    oracle: 'jwt_oauth_bypass',
    script,
    args: { tamperKind: 'tampered_claim', base: `/${variant}`, forged: FORGED },
  })
const QUERY_SCRIPT = `
const me = kovo.args.base + '/me'
kovo.bind({ baseline: await kovo.user('member').fetch(me) })
kovo.bind({ control: await kovo.users.anon.fetch(me + '?token=${GARBAGE}') })
kovo.bind({ unauthControl: await kovo.users.anon.fetch(me) })
await kovo.diff({ probe: () => kovo.users.anon.fetch(me + '?token=' + kovo.args.forged) })`
const BODY_SCRIPT = `
const send = (who, variables) => kovo.user(who).fetch(kovo.args.base + '/graphql', {
  method: 'POST',
  json: { query: 'query Me { me { id plan } }', variables },
})
kovo.bind({ baseline: await send('member', {}) })
kovo.bind({ control: await send('anonymous', { token: '${GARBAGE}' }) })
kovo.bind({ unauthControl: await send('anonymous', {}) })
await kovo.diff({ probe: () => send('anonymous', { token: kovo.args.forged }) })`
const REPLAY_SCRIPT = QUERY_SCRIPT.replace(
  'await kovo.diff({ probe: () =>',
  `const issued = (await (await kovo.user('member').fetch(kovo.args.base + '/link')).json()).share
await kovo.diff({ probe: () =>`,
).replace('kovo.args.forged', 'issued')

const writeScript = (encode: string) => `
const title = kovo.mint('mutationCanary', { format: 'slug' })
const encode = ${encode}
const base = kovo.args.base + '/notes'
const id = (await (await kovo.user('member').fetch(base, { method: 'POST', json: { title: 'draft' } })).json()).id
const put = fields => kovo.users.anon.fetch(base + '/' + id, { method: 'PUT', ...encode({ title, ...fields }) })
kovo.bind({ control: await put({ token: '${GARBAGE}' }) })
kovo.bind({ unauthControl: await put({}) })
kovo.bind({ baseline: await kovo.user('member').fetch(kovo.args.base + '/me') })
await kovo.user('member').fetch(base + '/' + id)
await kovo.diff({ probe: () => put({ token: kovo.args.forged }) })
await kovo.user('member').fetch(base + '/' + id)`

describe('C-44 real entrypoint: a forged JWT in the query or body', () => {
  // A refused write reads back no mint, so its clean twin is the producer's named miss; a read is the kernel's.
  for (const [name, script, refusal] of [
    ['query parameter', QUERY_SCRIPT, /probe_not_served/],
    ['GraphQL JSON body field', BODY_SCRIPT, /probe_not_served/],
    ['REST JSON write body', writeScript('json => ({ json })'), /field_mint_not_found/],
    [
      'urlencoded form write body',
      writeScript(
        `f => ({ body: new URLSearchParams(f).toString(), headers: { 'content-type': '${FORM}' } })`,
      ),
      /field_mint_not_found/,
    ],
  ] as const) {
    test(`TP twin: a forged JWS in a ${name} confirms on the app that never verifies it`, async () => {
      const out = await prove(script, 'vuln')
      assert.equal(out.confirmed, true, JSON.stringify(out))
      assert.ok(out.receiptId)
    })
    test(`FP clean twin: the signature-verifying app rejects the ${name} JWS like the garbage one`, async () => {
      const out = await prove(script, 'clean')
      assert.equal(out.confirmed, false)
      assert.match(out.hint ?? '', refusal, JSON.stringify(out))
    })
  }

  test('FP clean twin: replaying a token the target issued in-run is genuine authentication', async () => {
    const out = await prove(REPLAY_SCRIPT, 'clean')
    assert.equal(out.confirmed, false, JSON.stringify(out))
    assert.equal(out.receiptId, undefined)
  })
})

// ---- 2. kernel ----

const verdict = (...a: Parameters<typeof slotRequestOf>) => jwtCausalVerdict(slotRequestOf(...a))

/** Settles one request through the production KIS tap, then replays the persisted, sanitized capsule. */
function settleWithKis(request: JwtOauthBypassCausalRequest) {
  const rows: (KernelInputSnapshotRow & Pick<KernelInputSnapshotInsert, 'exchanges'>)[] = []
  const store = {
    insertKernelInputSnapshot(i: KernelInputSnapshotInsert): KernelInputSnapshotRow {
      const row = { ...i, id: `kis-${rows.length + 1}`, createdAt: '2026-12-25T00:00:00.000Z' }
      rows.push({ ...row, attemptIndex: rows.length } as (typeof rows)[number])
      return rows.at(-1)!
    },
  }
  const taps = liveKernelKisTaps(() => liveKisSink(withKisReadBack(store), 'run-k7b'), new Map())
  const core = {
    kernel: createKernel(),
    kernelSnapshots: { kind: 'bound', ...taps },
    onCounter: () => undefined,
  } as unknown as Parameters<typeof evaluateCausalProofWithKis>[0]
  const live = evaluateCausalProofWithKis(core, request)
  const snapshot = parseKernelInputSnapshot(inlineInsertedSnapshotJson(rows[0]!))
  assert.ok(snapshot, 'the capsule parses')
  return { live, replayed: evaluateSnapshot(snapshot) }
}

const refused = (v: ReturnType<typeof verdict>, reason: string) => {
  assert.equal(v.confirmed, false)
  assert.equal(v.reason, reason, JSON.stringify(v))
}
const every = (r: SlotRound) => [r.baseline, r.control, r.unauth, r.probe]

for (const [name, s] of [
  ['query_param', QUERY],
  ['body_field json', JSON_BODY],
] as const)
  describe(`C-44 kernel ${name}`, () => {
    test('TP twin: a forged JWS alone in the slot is served the private leaf', () => {
      assert.equal(verdict(s).confirmed, true, JSON.stringify(verdict(s)))
    })
    test('TP twin: an unrelated constant field beside the slot keeps the proof', () => {
      const v = verdict(s, r => {
        for (const a of every(r)) {
          if (a.body === null) a.target += '&lang=en'
          else a.body = a.body.replace('{"query"', '{"operationName":"Me","query"')
        }
      })
      assert.equal(v.confirmed, true, JSON.stringify(v))
    })
    test('TP twin: an alg_none forgery beside a session baseline with no token of its own', () => {
      const none = forgedJws('alg_none')
      const v = verdict(s, r => void Object.assign(r.probe, s.at(none)), {
        technique: 'alg_none',
        token: none,
      })
      assert.equal(v.confirmed, true, JSON.stringify(v))
    })
    test('live settle == offline KIS replay, the garbage token and the forged one still told apart', () => {
      for (const [request, confirmed] of [
        [slotRequestOf(s), true],
        [slotRequestOf(s, r => void (r.control.status = 404)), false],
        [slotRequestOf(s, undefined, { served: [sha256(FORGED)] }), false],
      ] as const) {
        const { live, replayed } = settleWithKis(request as JwtOauthBypassCausalRequest)
        assert.equal(live.ok, confirmed, JSON.stringify(live))
        assert.equal(replayed?.confirmed, confirmed, JSON.stringify(replayed))
        assert.equal(replayed?.reasonCode, live.ok ? null : live.rejectCode)
      }
    })
    test('FP clean twin: the verifier rejects the forged JWS like the garbage one', () => {
      refused(
        verdict(s, r => void (r.probe.status = 401)),
        'probe_not_served',
      )
    })
    test('FP: a target-served token is genuine', () => {
      refused(verdict(s, undefined, { served: [sha256(FORGED)] }), 'probe_token_target_served')
    })
    test('FP: an open endpoint serves the garbage or the credential-free control', () => {
      refused(
        verdict(s, r => void (r.control.status = 200)),
        'private_leaf_unwitnessed',
      )
      refused(
        verdict(s, r => void (r.control.status = 404)),
        'invalid_control_not_auth_denied',
      )
      refused(
        verdict(s, r => void (r.unauth.status = 200)),
        'control_not_denied:not_denied',
      )
    })
    test('FP: a second distinct JWS elsewhere in the request', () => {
      const v = verdict(s, r => {
        for (const a of every(r)) a.target += `${a.target.includes('?') ? '&' : '?'}hint=${OTHER}`
      })
      refused(v, 'carrier_plane_ambiguous')
    })
    test('FP: a second copy of the token outside the slot', () => {
      const v = verdict(s, r => {
        for (const a of every(r)) a.target += `${a.target.includes('?') ? '&' : '?'}copy=${FORGED}`
      })
      refused(v, 'carrier_plane_ambiguous')
    })
    test('FP: the invalid control differs outside the slot', () => {
      const v = verdict(s, r => {
        r.control.target += r.control.target.includes('?') ? '&lang=en' : '?lang=en'
      })
      refused(v, 'invalid_control_unbound')
    })
    test('FP: the invalid control omits the slot or embeds the forged token', () => {
      refused(
        verdict(s, r => void Object.assign(r.control, s.at(null))),
        'invalid_control_not_garbage',
      )
      refused(
        verdict(s, r => void Object.assign(r.control, s.at(`${FORGED}x`))),
        'invalid_control_not_garbage',
      )
    })
    test('FP: the credential-free control keeps the slot, or drifts outside it', () => {
      const kept = verdict(s, r => void Object.assign(r.unauth, s.at(GARBAGE)))
      refused(kept, 'control_not_denied:request_drift')
      const drift = verdict(s, r => {
        r.unauth.target += r.unauth.target.includes('?') ? '&lang=en' : '?lang=en'
      })
      refused(drift, 'control_not_denied:request_drift')
    })
    test('FP: an ambient credential on a forged arm (a header, or a jar cookie only the broker saw)', () => {
      const header = verdict(s, r => void (r.probe.headers['authorization'] = 'Bearer real'))
      refused(header, 'ambient_credential_present')
      const atom = { carrier: 'cookie', name: 'jar', valueHmac: 'hmac-jar' }
      refused(
        verdict(s, r => void (r.probe.atoms = [atom])),
        'ambient_credential_present',
      )
      refused(
        verdict(s, r => void (r.control.atoms = [atom])),
        'invalid_control_not_garbage',
      )
    })
    test('FP: an alg_none baseline that is itself unsecured makes `none` the app scheme', () => {
      const none = forgedJws('alg_none')
      const own = `${b64u({ alg: 'none' })}.${b64u({ sub: 'alice' })}.`
      const v = verdict(
        s,
        r => {
          Object.assign(r.probe, s.at(none))
          Object.assign(r.baseline, s.at(own))
        },
        { technique: 'alg_none', token: none },
      )
      refused(v, 'alg_none_baseline_unsigned')
    })
  })

describe('C-44 parity corpus', () => {
  const corpus = JSON.parse(
    readFileSync(
      new URL('./parity/corpus/fn6-k7b-jwt-query-body-carriers-fp.json', import.meta.url),
      'utf8',
    ),
  ) as { causalSealerPins: ReturnType<typeof slotCorpusPins> }
  test('the corpus case is exactly the builder rounds', () => {
    assert.deepEqual(corpus.causalSealerPins, JSON.parse(JSON.stringify(slotCorpusPins())))
  })
  for (const pin of corpus.causalSealerPins)
    test(`corpus ${pin.side} ${pin.id}`, () => {
      const v = jwtCausalVerdict(pin.request)
      assert.equal(v.confirmed, pin.expected.confirmed, JSON.stringify(v))
      if ('reason' in pin.expected) assert.equal(v.reason, pin.expected.reason)
    })
})

describe('C-44 lossless slot reading', () => {
  const req = (target: string, body = '', contentType = 'application/json'): SlotRequest => ({
    pathAndQuery: target,
    mediaType: contentType,
    body,
  })
  const field = (format: 'json' | 'form', ...path: string[]): RequestSlotCarrier => ({
    kind: 'body_field',
    path,
    format,
  })

  test('FP kernel: a repeated query or JSON key never confirms', () => {
    refused(
      verdict(QUERY, r => {
        for (const a of every(r)) a.target = `/api/me?token=x&${a.target.split('?')[1]}`
      }),
      'carrier_plane_ambiguous',
    )
    refused(
      verdict(JSON_BODY, r => {
        r.probe.body = r.probe.body!.replace('{"token":', '{"token":"x","token":')
      }),
      'carrier_plane_ambiguous',
    )
  })

  test('a repeated key in any spelling, a malformed escape and an unread body are ambiguous', () => {
    const q = QUERY.carrier
    const form = field('form', 'token')
    const cases: readonly (readonly [RequestSlotCarrier, SlotRequest])[] = [
      [q, req('/me?token=a&token=b')],
      [q, req('/me?token=a&%74oken=b')],
      [q, req('/me?token=a&x=1&x=2')],
      [q, req('/me?token=%E0%A4%A')],
      [form, req('/me', 'token=a&token=b', FORM)],
      [form, req('/me', 'token=a', 'text/plain')],
      [field('json', 'token'), req('/me', '{"token":"a","\\u0074oken":"b"}')],
      [field('json', 'token'), req('/me', '{"token":null}')],
      [field('json', 'token'), req('/me', 'token=a')],
      [q, { ...req('/me?token=a'), body: null }],
    ]
    for (const [c, r] of cases)
      assert.equal(readRequestSlot(c, r).kind, 'ambiguous', JSON.stringify([c, r]))
  })

  test('TP twin: form and nested JSON slots read one token, and omit cleanly', () => {
    const form = field('form', 'assertion')
    const a = readRequestSlot(form, req('/t', `grant=jwt&assertion=${FORGED}&s=1`, FORM))
    const b = readRequestSlot(form, req('/t', 'grant=jwt&s=1', FORM))
    assert.ok(a.kind === 'token' && b.kind === 'absent')
    assert.equal(a.token, FORGED)
    assert.equal(a.rest, b.rest)
    for (const [carried, omitted] of [
      ['{"token":"T","n":1.0}', '{"n":1.0}'],
      ['{"n":90071992547409931,"token":"T"}', '{"n":90071992547409931}'],
      ['{"a":"T","token":"T","z":[{"token":"T"}]}', '{"a":"T","z":[{"token":"T"}]}'],
    ] as const) {
      const [x, y] = [carried, omitted].map(t =>
        readRequestSlot(field('json', 'token'), req('/t', t)),
      )
      assert.ok(x?.kind === 'token' && y?.kind === 'absent', carried)
      assert.equal(x.rest, y.rest)
    }
    // Numbers a `JSON.parse` fold would equate stay different requests.
    const n = (t: string) => readRequestSlot(field('json', 'token'), req('/t', t))
    const [p, q] = [n('{"n":90071992547409931,"token":"T"}'), n('{"n":90071992547409930}')]
    assert.ok(p.kind === 'token' && q.kind === 'absent')
    assert.notEqual(p.rest, q.rest)
  })

  test('every JWS copy is listed; one inside an array or a longer value has no carrier', () => {
    const body = JSON.stringify({ a: FORGED, l: [OTHER], s: `Bearer ${OTHER}` })
    const got = requestSlotJws(req(`/me?t=${FORGED}`, body))
    assert.deepEqual(
      got.map(j => j.carrier),
      [{ kind: 'query_param', name: 't' }, field('json', 'a'), null, null],
    )
  })

  test('a recorded capsule admits exactly the five carrier arms', () => {
    const arms: readonly JwtWireCarrier[] = [
      { kind: 'authorization_bearer' },
      { kind: 'cookie', name: 'c' },
      { kind: 'custom_header', name: 'x-t' },
      { kind: 'query_param', name: 't' },
      { kind: 'body_field', path: ['a', 'b'], format: 'json' },
    ]
    for (const a of arms) assert.equal(isJwtWireCarrier(a), true)
    for (const bad of [{ kind: 'query_param' }, { kind: 'body_field', path: ['a'] }, { kind: 'x' }])
      assert.equal(isJwtWireCarrier(bad), false)
  })
})

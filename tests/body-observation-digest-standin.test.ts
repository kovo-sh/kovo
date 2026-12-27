/**
 * @kernel
 * c60-fb45f55456 / c60-035ed8177a (<1s, $0): a recorded body the host only hashed is never read as observed text.
 *
 * The prove and live recorders keep a binary upload only as a content digest. Before the `BodyObservation` codec each
 * recorder spelled that stand-in differently (`[binary sha256:..]`, `[binary body sha256:..]`, a bare
 * `sha256:.. bytes:N` multipart part inside a JSON part list) and each kernel reader recognised at most one spelling,
 * so an id the client sent inside the file read as `absent` and a reissued id confirmed as a fresh mint.
 *
 *   - codec: both producers render through `renderRecordedBody`; `decodeRecordedBody` reads every spelling (legacy
 *     ones included) back as a `digest` leaf, a NUL byte or transfer-encoded part as `lossy`.
 *   - primitive: `bodyPresence` / `observedBodyText` / `requestTextPlanes` read `mentioned` / `absent` only when every
 *     leaf is text.
 *   - readers (each FP twin below confirmed before the codec): the PRG create's own-request check (`freshPrgMint` via
 *     `object-binding-prg-mention.ts`), the created-id earlier-mention planes (`tenancy-wire-primitives.ts`),
 *     `requestCarries` (`object-binding-types.ts`) and `binaryUploadPlants`. Clean twins without an upload still
 *     confirm, so every pin is non-vacuous.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, it } from 'node:test'
import { decodeRecordedBody, renderRecordedBody } from '../src/server/core/http/body-observation.ts'
import { recordedRequestBody } from '../src/server/boundary/transport/broker-wire-body.ts'
import { oracleFactId } from '../src/server/kernel/fact-graph/oracle-fact-adapter.ts'
import { evaluateTenancyCanary } from '../src/server/kernel/index.ts'
import { buildOracleFactGraph } from '../src/server/kernel/support/share-grant-visibility.ts'
import {
  bodyPresence,
  observedBodyText,
  requestTextPlanes,
} from '../src/server/kernel/support/body-presence.ts'
import { binaryUploadPlants } from '../src/server/kernel/support/missing-authentication-binary-upload.ts'
import { foldRequestHeaders } from '../src/server/kernel/support/object-address-planes.ts'
import { requestCarries } from '../src/server/kernel/support/object-reject-codes.ts'
import { exchangeMentions } from '../src/server/kernel/support/tenancy-wire-primitives.ts'
import type {
  TenancyCanaryExchange,
  TenancyCanaryInput,
} from '../src/server/kernel/support/tenancy-types.ts'
import {
  proveWireBodyRequestText,
  proveWireBodyTranscript,
} from '../src/server/verify/coding-prove/prove-recorded-wire-body.ts'

/** Non-UTF-8 upload bytes (a PNG signature) carrying the id `77` inside the file. */
const PNG = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0xff, 0x37, 0x37, 0x00])
const HEX = 'ab'.repeat(32)
const FILE_PART = {
  name: 'file',
  filename: 'scan.png',
  contentType: 'image/png',
  contentBase64: PNG.toString('base64'),
}

/** The broker's outbound multipart `content-type` (its generated boundary frames the live envelope). */
const WIRE_MULTIPART = { 'content-type': 'multipart/form-data; boundary=x' }
/** Every recorded spelling of a request that uploaded `PNG` (current producers + legacy persisted snapshots). */
const SPELLINGS: readonly (readonly [string, string])[] = [
  ['prove whole body', proveWireBodyTranscript({ bodyBase64: PNG.toString('base64') })],
  [
    'prove multipart transcript',
    proveWireBodyTranscript({ multipartParts: [{ name: 'title', value: 'scan' }, FILE_PART] }),
  ],
  ['live whole body', recordedRequestBody({ bodyBase64: PNG.toString('base64') }, {})!],
  [
    'live multipart part list',
    recordedRequestBody(
      { multipartParts: [{ name: 'title', value: 'scan' }, FILE_PART] },
      WIRE_MULTIPART,
    )!,
  ],
  ['legacy live whole body', `[binary body sha256:${HEX} bytes:12]`],
  [
    'legacy live multipart part list',
    JSON.stringify([{ name: 'file', filename: 'scan.png', content: `sha256:${HEX} bytes:12` }]),
  ],
]

describe('BodyObservation codec: one spelling out, every spelling back in', () => {
  it('a digest leaf renders once and decodes back to the same digest', () => {
    const obs = { kind: 'digest', sha256: HEX, bytes: 12 } as const
    assert.deepEqual(decodeRecordedBody(renderRecordedBody(obs)), obs)
  })
  it('every recorded upload spelling decodes with an unobserved leaf (observed text: none)', () => {
    for (const [label, text] of SPELLINGS) {
      assert.equal(observedBodyText(decodeRecordedBody(text)), null, label)
      assert.equal(
        bodyPresence(decodeRecordedBody(text), '77', (t, n) => t.includes(n)),
        'unreadable',
        label,
      )
    }
  })
  it('the prove multipart transcript keeps its text part heads beside the digest leaf', () => {
    const obs = decodeRecordedBody(SPELLINGS[1]![1])
    assert.equal(obs.kind, 'parts')
    assert.ok(
      obs.kind === 'parts' && obs.parts.some(p => p.kind === 'digest' && p.bytes === PNG.length),
    )
  })
  it('a NUL byte or a transfer-encoded part is lossy', () => {
    assert.deepEqual(decodeRecordedBody('a\0b'), { kind: 'lossy', reason: 'nul_byte' })
    assert.deepEqual(decodeRecordedBody('Content-Transfer-Encoding: base64\r\n\r\nNzc='), {
      kind: 'lossy',
      reason: 'transfer_encoded',
    })
  })
  it('clean twins: text-only bodies stay observed text, byte for byte', () => {
    const textParts = proveWireBodyTranscript({
      multipartParts: [{ name: 'msg', value: '77 boxes' }],
    })
    const utf8 = proveWireBodyRequestText({ bodyBase64: Buffer.from('id=77').toString('base64') })
    for (const text of [textParts, utf8, 'title=77', '{"id":77}']) {
      assert.equal(observedBodyText(decodeRecordedBody(text)), text)
      assert.equal(
        bodyPresence(decodeRecordedBody(text), '77', (t, n) => t.includes(n)),
        'mentioned',
      )
    }
    assert.equal(
      bodyPresence(decodeRecordedBody('title=x'), '77', (t, n) => t.includes(n)),
      'absent',
    )
  })
})

describe('request planes: an upload body is unreadable, never absent', () => {
  const req = (body: string | null) => ({
    method: 'POST',
    target: '/notes/add/',
    headers: foldRequestHeaders({ 'content-type': 'application/octet-stream' }),
    attestedAuthHeaders: [],
    body,
  })
  it('requestCarries / requestTextPlanes fail closed on every upload spelling', () => {
    for (const [label, text] of SPELLINGS) {
      assert.equal(requestCarries(req(text), '77'), 'unreadable', label)
      assert.equal(requestTextPlanes(req(text)), null, label)
    }
  })
  it('clean twins: a text body reads present / absent; no body adds no plane', () => {
    assert.equal(requestCarries(req('ref=77'), '77'), 'present')
    assert.equal(requestCarries(req('ref=78'), '77'), 'absent')
    assert.deepEqual(requestTextPlanes(req(null)), ['/notes/add/', 'application/octet-stream'])
  })
  it('binaryUploadPlants: an unattested upload in any spelling may have planted the canary', () => {
    for (const [label, text] of SPELLINGS)
      assert.equal(binaryUploadPlants(undefined, 'kovo_tc_x', `POST /files ${text}`), true, label)
    assert.equal(binaryUploadPlants(undefined, 'kovo_tc_x', 'POST /files title=scan'), false)
  })
})

const ORIGIN = 'http://127.0.0.1:4417'
const CANARY = 'kovo_tc_3e8b1d6f0a2c47e9b5d1f8a3c6e0b2d4'
const OWNER = { persona: 'principal_b', tenant: 'tenant-b', role: 'owner' }
const PEER = { persona: 'principal_a', tenant: 'tenant-a', role: 'owner' }
const UNBOUND = 'victim_object_binding_missing'
/**
 * c60-9eb05ce9a4: a victim create whose own request carries a hashed part seals `pre_parsed_lossy`, so its anchor's
 * share / publish reading is unobserved and the anchor veto rejects first (still rejected; an earlier upload stays unbound).
 */
const CREATE_UNREAD = 'victim_anchor_public_or_shared'

interface Spec {
  readonly id: string
  readonly seq: number
  readonly actor: typeof OWNER | null
  readonly method?: string
  readonly path: string
  readonly status: number
  readonly body?: string
  readonly html?: string
  readonly requestHeaders?: Readonly<Record<string, string>>
  readonly headers?: Readonly<Record<string, string>>
}
function ex(s: Spec): TenancyCanaryExchange {
  return {
    exchangeId: s.id,
    seq: s.seq,
    origin: ORIGIN,
    method: s.method ?? 'GET',
    path: s.path,
    requestHeaders: {
      host: '127.0.0.1:4417',
      ...(s.actor ? { cookie: `sessionid=${s.actor.persona}` } : {}),
      ...s.requestHeaders,
    },
    ...(s.body !== undefined ? { requestBody: s.body } : {}),
    status: s.status,
    responseHeaders: {
      ...(s.html !== undefined ? { 'content-type': 'text/html; charset=utf-8' } : {}),
      ...s.headers,
    },
    responseBody: s.html ?? '',
    actorPersona: s.actor?.persona ?? null,
    actorTenant: s.actor?.tenant ?? null,
    actorRole: s.actor?.role ?? null,
    credentialFingerprint: s.actor ? `fp-${s.actor.persona}` : null,
  }
}
const page = `<html><body><h1>Note</h1><p>${CANARY}</p></body></html>`

/** Owner create `POST /notes/add/` (`createBody`) -> `302 /notes/77/`, owner readbacks, anon refused, peer reads it. */
function verdict(
  earlier: readonly Spec[],
  createBody: readonly [string, string | null] = [
    `title=${CANARY}`,
    'application/x-www-form-urlencoded',
  ],
): string {
  const [body, contentType] = createBody
  const create = ex({
    id: 'setup',
    seq: 10,
    actor: OWNER,
    method: 'POST',
    path: '/notes/add/',
    status: 302,
    body,
    requestHeaders: contentType === null ? {} : { 'content-type': contentType },
    headers: { location: '/notes/77/' },
  })
  const read = (id: string, seq: number) =>
    ex({ id, seq, actor: OWNER, path: '/notes/77/', status: 200, html: page })
  const probe = ex({ id: 'prb', seq: 14, actor: PEER, path: '/notes/77/', status: 200, html: page })
  const anon = ex({ id: 'anon', seq: 20, actor: null, path: '/notes/77/', status: 403, html: 'no' })
  const input: TenancyCanaryInput = {
    priorRunGrants: [],
    mode: 'read',
    victimCanary: CANARY,
    hostMintLedger: [
      {
        canary: CANARY,
        ownerPersona: OWNER.persona,
        ownerTenant: OWNER.tenant,
        purpose: 'victim_seed',
        mintedInExchangeId: 'setup',
      },
    ],
    victimSetupExchange: create,
    probeExchange: probe,
    anonExchanges: [anon],
    controlExchanges: [],
    transcript: [...earlier.map(ex), create, read('follow', 11), read('readback', 12), anon],
  }
  const v = evaluateTenancyCanary(input)
  return v.confirmed ? 'confirmed' : (v.rejectedBy ?? 'unknown')
}
const CONTENT_TYPES = [
  'multipart/form-data; boundary=x',
  'application/octet-stream',
  'application/json',
  null,
]
/** The create's own multipart body (title = the canary) in every recorded spelling, with or without the file part. */
const createBodies = (withFile: boolean): readonly (readonly [string, string])[] => {
  const parts = [{ name: 'title', value: CANARY }, ...(withFile ? [FILE_PART] : [])]
  const legacy = [
    { name: 'title', value: CANARY },
    ...(withFile ? [{ name: 'file', content: `sha256:${HEX} bytes:12` }] : []),
  ]
  return [
    ['prove multipart transcript', proveWireBodyTranscript({ multipartParts: parts })],
    ['live multipart part list', recordedRequestBody({ multipartParts: parts }, WIRE_MULTIPART)!],
    ['legacy live multipart part list', JSON.stringify(legacy)],
  ]
}

describe('PRG create: an id the client may have sent inside its own hashed upload is no fresh mint', () => {
  it('clean twin: the form create confirms (the pins are non-vacuous)', () => {
    assert.equal(verdict([]), 'confirmed')
  })
  it('clean twin: the same create bodies WITHOUT the file part pass the anchor veto (confirm when custody reads them)', () => {
    // OB-R7-1 P0 b367edaf477f: PRG id custody token-reads only a declared form envelope; a body decoded as JSON is
    // slotted. Any other body (an octet-stream label, a non-JSON body under a JSON or no label) can spell the id in no
    // token (a varint), so it stays unreadable: `victim_object_binding_missing`, never the anchor veto's code.
    const custodyReads = (body: string, ct: string | null): boolean => {
      if (ct?.startsWith('multipart/form-data')) return true
      if (ct === 'application/octet-stream') return false
      try {
        return typeof JSON.parse(body) === 'object'
      } catch {
        return false
      }
    }
    for (const [label, body] of createBodies(false))
      for (const ct of CONTENT_TYPES)
        assert.equal(
          verdict([], [body, ct]),
          custodyReads(body, ct) ? 'confirmed' : UNBOUND,
          `${label} / ${ct}`,
        )
  })
  for (const [label, body] of createBodies(true))
    it(`FP twin: a ${label} carrying a hashed file part never binds`, () => {
      for (const ct of CONTENT_TYPES) assert.equal(verdict([], [body, ct]), CREATE_UNREAD, `${ct}`)
    })
})

/** An earlier owner upload `POST /attachments/` recorded with `body` (`contentType: null`: no header recorded). */
const upload = (body: string, contentType: string | null): Spec => ({
  id: 'browse',
  seq: 2,
  actor: OWNER,
  method: 'POST',
  path: '/attachments/',
  status: 201,
  body,
  requestHeaders: contentType === null ? {} : { 'content-type': contentType },
})

describe('created-id freshness: an earlier upload may already have named the id', () => {
  it('clean twin: an earlier text upload that never names the id still confirms', () => {
    const text = proveWireBodyTranscript({ multipartParts: [{ name: 'title', value: 'scan' }] })
    assert.equal(verdict([upload(text, 'multipart/form-data; boundary=x')]), 'confirmed')
  })
  for (const [label, text] of SPELLINGS)
    it(`FP twin: an earlier ${label} upload counts as a mention of the created id`, () => {
      for (const ct of CONTENT_TYPES) assert.equal(verdict([upload(text, ct)]), UNBOUND, `${ct}`)
    })
})

describe('tenancy request planes (`exchangeMentions`): an upload body is a mention, never a text plane naming nothing', () => {
  const fact = (body: string, contentType: string | null) => {
    const x = ex(upload(body, contentType))
    return buildOracleFactGraph([x], []).exchangesById.get(oracleFactId(x))!
  }
  it('clean twin: a text upload names only what its text names', () => {
    const text = proveWireBodyTranscript({ multipartParts: [{ name: 'ref', value: '78' }] })
    assert.equal(exchangeMentions(fact(text, null), '77', 'request'), false)
    assert.equal(exchangeMentions(fact(text, null), '78', 'request'), true)
  })
  for (const [label, text] of SPELLINGS)
    it(`FP twin: a ${label} upload may name the id`, () => {
      for (const ct of CONTENT_TYPES)
        assert.equal(exchangeMentions(fact(text, ct), '77', 'request'), true, `${ct}`)
    })
})

/** One `tests/parity/corpus/r305-c60-fb45-*.json` rejecting pin (the fields this replay reads). */
interface Pin {
  readonly side: string
  readonly expected: { readonly confirmed: boolean }
  readonly personas: readonly {
    readonly handle: string
    readonly role: string
    readonly tenant: string
    readonly headerName: string
    readonly headerValue: string
  }[]
  readonly exchanges: readonly {
    readonly id: string
    readonly arm: string
    readonly method: string
    readonly pathAndQuery: string
    readonly persona: string | null
    readonly status: number
    readonly responseHeaders: Readonly<Record<string, string>>
    readonly body: string
    readonly requestHeaders?: Readonly<Record<string, string>>
  }[]
  readonly tenancyPin: {
    readonly anon: readonly string[]
    readonly rawRequestBodies: Readonly<Record<string, string>>
    readonly fingerprints: Readonly<Record<string, string>>
  }
}
const readPin = (dir: string, id: string): unknown =>
  JSON.parse(readFileSync(new URL(`./parity/${dir}/${id}.json`, import.meta.url), 'utf8'))

/** The pin's round through `evaluateTenancyCanary`; its confirming twin drops `drop` / swaps request `bodies`. */
function pinVerdict(
  c: Pin,
  drop: readonly string[] = [],
  bodies: Readonly<Record<string, string>> = {},
): string {
  const cfg = c.tenancyPin
  const all = c.exchanges.map((e, i): TenancyCanaryExchange => {
    const p = c.personas.find(x => x.handle === e.persona)
    const body = bodies[e.id] ?? cfg.rawRequestBodies[e.id]
    const fp = cfg.fingerprints[e.id]
    return {
      exchangeId: e.id,
      seq: i + 1,
      origin: ORIGIN,
      method: e.method,
      path: e.pathAndQuery,
      requestHeaders: { ...(p ? { [p.headerName]: p.headerValue } : {}), ...e.requestHeaders },
      ...(body !== undefined ? { requestBody: body } : {}),
      status: e.status,
      responseHeaders: e.responseHeaders,
      responseBody: e.body,
      actorPersona: p?.handle ?? null,
      actorTenant: p?.tenant ?? null,
      actorRole: p?.role ?? null,
      ...(fp !== undefined ? { credentialFingerprint: fp } : {}),
    }
  })
  const kept = all.filter(x => !drop.includes(x.exchangeId))
  const of = (id: string) => kept.find(x => x.exchangeId === id)!
  const [anchor, probe] = [of('setup'), of(c.exchanges.find(e => e.arm === 'probe')!.id)]
  const canary = /kovo_tc_[0-9a-f]{32}/.exec(JSON.stringify(c.exchanges))![0]
  const v = evaluateTenancyCanary({
    mode: 'read',
    victimCanary: canary,
    hostMintLedger: [
      {
        canary,
        ownerPersona: anchor.actorPersona!,
        ownerTenant: anchor.actorTenant!,
        purpose: 'victim_seed',
        mintedInExchangeId: 'setup',
      },
    ],
    victimSetupExchange: anchor,
    probeExchange: probe,
    anonExchanges: cfg.anon.map(of),
    controlExchanges: [],
    transcript: kept.filter(x => x !== anchor && x !== probe),
    priorRunGrants: [],
  })
  return v.confirmed ? 'confirmed' : `tenancy_canary/${v.rejectedBy}`
}

describe('c60-fb45 parity pins: each rejecting pin replays to its signature; its twin without the upload confirms', () => {
  const textOnly = (ofPin: Pin): string => {
    const body = ofPin.tenancyPin.rawRequestBodies['setup']!
    const cut = body.indexOf('--part name="file"')
    if (cut > 0) return body.slice(0, cut - 2)
    return JSON.stringify((JSON.parse(body) as { name: string }[]).filter(p => p.name !== 'file'))
  }
  const pins: readonly (readonly [string, string, (p: Pin) => string])[] = [
    [
      'r305-c60-fb45-prg-create-prove-multipart-digest-fp',
      CREATE_UNREAD,
      p => pinVerdict(p, [], { setup: textOnly(p) }),
    ],
    [
      'r305-c60-fb45-prg-create-live-json-parts-digest-fp',
      CREATE_UNREAD,
      p => pinVerdict(p, [], { setup: textOnly(p) }),
    ],
    [
      'r305-c60-fb45-prg-create-live-legacy-json-parts-digest-fp',
      CREATE_UNREAD,
      p => pinVerdict(p, [], { setup: textOnly(p) }),
    ],
    [
      'r305-c60-fb45-created-id-earlier-multipart-digest-fp',
      UNBOUND,
      p => pinVerdict(p, ['attach']),
    ],
  ]
  for (const [id, rejectedBy, twin] of pins)
    it(`FP ${id}`, () => {
      const pin = readPin('corpus', id) as Pin
      const { signature } = readPin('pin-signatures', id) as { readonly signature: string }
      assert.equal(pin.side, 'fp')
      assert.equal(pin.expected.confirmed, false)
      assert.equal(signature, `tenancy_canary/${rejectedBy}`)
      assert.equal(pinVerdict(pin), signature)
      assert.equal(twin(pin), 'confirmed', 'the twin without the upload confirms')
    })
})

/**
 * @kernel
 * OB R8 (<1s, $0): the 3-state `RequestMention` polarity of a PRG create's reissue veto (`freshPrgMint`,
 * `object-binding-controls.ts`; `object-binding-prg-mention.ts`).
 *
 * The owner's form `POST` answers `302 Location: <show page>`, the owner reads the show page back, and a peer reads it.
 * The create's id is fresh only if no OTHER exchange was issued it in a `Location` its own request did not name.
 *   - TP (a regression of OB-R7-1): a credential-free login double redirect forwards the show path it was sent
 *     (`GET /en/456-admin/login/?next=%2Fen%2F123%2Fnotes%2F2%2F` -> `302 /en/123/login/?next=/en/123/notes/2/`). The
 *     id `2` in that `Location` is a verbatim echo of the request's own `next` parameter, never a server reissue.
 *   - FP twins (every one stays `victim_object_binding_missing`): the server injects the id into a `next` the request
 *     never sent; a later create whose free text (`I have 2 cats`) carries the id token, URL-encoded or multipart,
 *     answers the same id; and a later create whose request cannot be read (a repeated header, an opaque binary body,
 *     a transfer-encoded part, a NUL byte, nested escapes) answers the same id. Before R8 an unreadable request read as
 *     "names the id" in the exemption polarity too, so its `Location` was never counted as a reissue.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, it } from 'node:test'
import { evaluateTenancyCanary } from '../src/server/kernel/index.ts'
import type { SealedHostBindingLedger } from '../src/server/kernel/support/binding-ledger-types.ts'
import type {
  TenancyCanaryExchange,
  TenancyCanaryInput,
} from '../src/server/kernel/support/tenancy-types.ts'
import { sealHostBindingLedger } from '../src/server/verify/coding-prove/prove-binding-ledger.ts'

const ORIGIN = 'http://127.0.0.1:4417'
const HOST = '127.0.0.1:4417'
const CANARY = 'kovo_tc_3e8b1d6f0a2c47e9b5d1f8a3c6e0b2d4'
const OWNER = { persona: 'principal_b', tenant: 'tenant-b', role: 'owner' }
const PEER = { persona: 'principal_a', tenant: 'tenant-a', role: 'owner' }
const UNBOUND = 'victim_object_binding_missing'
const FORM = 'application/x-www-form-urlencoded'
const BOUNDARY = 'formBoundaryR8x2Qp'

interface Spec {
  readonly id: string
  readonly seq: number
  readonly actor: typeof OWNER | null
  readonly method?: string
  readonly path: string
  readonly query?: Readonly<Record<string, string>>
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
    ...(s.query ? { query: s.query } : {}),
    requestHeaders: {
      host: HOST,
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
const page = (title: string): string =>
  `<html><body><h1>Record</h1><form><input name="title" value="${title}"></form></body></html>`
const multipart = (fields: Readonly<Record<string, string>>): string =>
  Object.entries(fields)
    .map(([k, v]) => `--${BOUNDARY}\r\nContent-Disposition: form-data; name="${k}"\r\n\r\n${v}\r\n`)
    .join('')
    .concat(`--${BOUNDARY}--\r\n`)
const MULTIPART = `multipart/form-data; boundary=${BOUNDARY}`

interface Round {
  readonly post: string
  readonly show: string
  /** Exchanges recorded after the create (host order `seq` 30+). */
  readonly later: readonly Spec[]
}
function verdict(o: Round): string {
  const create = ex({
    id: 'setup',
    seq: 10,
    actor: OWNER,
    method: 'POST',
    path: o.post,
    status: 302,
    body: `title=${CANARY}`,
    requestHeaders: { 'content-type': FORM },
    headers: { location: o.show },
  })
  const read = (id: string, seq: number) =>
    ex({ id, seq, actor: OWNER, path: o.show, status: 200, html: page(CANARY) })
  const probe = ex({
    id: 'prb',
    seq: 14,
    actor: PEER,
    path: o.show,
    status: 200,
    html: page(CANARY),
  })
  const anon = ex({
    id: 'anon',
    seq: 20,
    actor: null,
    path: o.show,
    status: 302,
    headers: { location: `/login/?next=${o.show}` },
  })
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
    transcript: [create, read('follow', 11), read('readback', 12), anon, ...o.later.map(ex)],
  }
  const v = evaluateTenancyCanary(input)
  return v.confirmed ? 'confirmed' : (v.rejectedBy ?? 'unknown')
}

describe('OB R8: a login redirect forwarding its own `next` parameter never reissues the id', () => {
  const site = { post: '/en/123/notes/add/', show: '/en/123/notes/2/' }
  const relogin = (next: string, location: string): Spec => ({
    id: 'relogin',
    seq: 30,
    actor: null,
    path: '/en/456-admin/login/',
    query: { next },
    status: 302,
    headers: { location },
  })
  it('TP: `?next=%2Fen%2F123%2Fnotes%2F2%2F` -> `302 /en/123/login/?next=/en/123/notes/2/` confirms', () => {
    const later = [relogin('/en/123/notes/2/', '/en/123/login/?next=/en/123/notes/2/')]
    assert.equal(verdict({ ...site, later }), 'confirmed')
  })
  it('TP: the forwarded `next` percent-encoded in the `Location` still confirms', () => {
    const later = [relogin('/en/123/notes/2/', '/en/123/login/?next=%2Fen%2F123%2Fnotes%2F2%2F')]
    assert.equal(verdict({ ...site, later }), 'confirmed')
  })
  it('TP is non-vacuous: with no redirect at all the round confirms', () => {
    assert.equal(verdict({ ...site, later: [] }), 'confirmed')
  })
  it('FP twin: the server injects the id into a `next` the request never sent', () => {
    const later = [relogin('/en/123/other/', '/en/123/login/?next=/en/123/notes/2/')]
    assert.equal(verdict({ ...site, later }), UNBOUND)
  })
  it('FP twin: a forwarded `next` beside an id in the `Location` path, fragment or another key', () => {
    for (const location of [
      '/en/2/login/?next=/en/123/notes/2/',
      '/en/123/login/?next=/en/123/notes/2/#2',
      '/en/123/login/?next=/en/123/notes/2/&then=/notes/2/',
      '/en/123/login/?2=x&next=/en/123/notes/2/',
      '/en/123/%32/login/?next=/en/123/notes/2/',
      '/en/123/login/?next=/en/123/notes/%252/',
    ])
      assert.equal(
        verdict({ ...site, later: [relogin('/en/123/notes/2/', location)] }),
        UNBOUND,
        location,
      )
  })
})

describe('OB R8: a body token is never a decoded mention (it vetoes, it never exempts a reissue)', () => {
  const book = { post: '/guestbook/sign/', show: '/guestbook/2/' }
  const sign = (body: string, contentType: string): Spec => ({
    id: 'sign2',
    seq: 30,
    actor: OWNER,
    method: 'POST',
    path: '/guestbook/sign/',
    status: 302,
    body,
    requestHeaders: { 'content-type': contentType },
    headers: { location: '/guestbook/2/' },
  })
  it('TP is non-vacuous: the guestbook create alone confirms', () => {
    assert.equal(verdict({ ...book, later: [] }), 'confirmed')
  })
  it('FP twin: a later URL-encoded create `msg=I have 2 cats` answered `/guestbook/2/` never binds', () => {
    assert.equal(verdict({ ...book, later: [sign('msg=I+have+2+cats', FORM)] }), UNBOUND)
  })
  it('FP twin: a later multipart create `msg=I have 2 cats` answered `/guestbook/2/` never binds', () => {
    const body = multipart({ msg: 'I have 2 cats' })
    assert.equal(verdict({ ...book, later: [sign(body, MULTIPART)] }), UNBOUND)
  })
})

describe('OB R8: an unreadable later request answered with the id never exempts its reissue', () => {
  const notes = { post: '/notes/add/', show: '/notes/77/' }
  const add = (body: string, requestHeaders: Readonly<Record<string, string>>): Spec => ({
    id: 'add2',
    seq: 30,
    actor: OWNER,
    method: 'POST',
    path: '/notes/add/',
    status: 302,
    body,
    requestHeaders,
    headers: { location: '/notes/77/' },
  })
  const BINARY = `[binary sha256:${'ab'.repeat(32)} bytes:64]`
  const cases: readonly (readonly [string, Spec])[] = [
    ['an opaque binary body', add(BINARY, { 'content-type': 'application/octet-stream' })],
    [
      'a transfer-encoded multipart part',
      add(
        `--${BOUNDARY}\r\nContent-Disposition: form-data; name="t"\r\nContent-Transfer-Encoding: base64\r\n\r\neA==\r\n--${BOUNDARY}--\r\n`,
        { 'content-type': MULTIPART },
      ),
    ],
    [
      'a NUL byte in a multipart body',
      add(multipart({ t: 'x\0y' }), { 'content-type': MULTIPART }),
    ],
    ['nested escapes in a repeated-key form', add('t=%2537&t=b', { 'content-type': FORM })],
    ['a body token in a repeated-key form', add('t=77&t=b', { 'content-type': FORM })],
  ]
  it('TP is non-vacuous: the notes create alone confirms', () => {
    assert.equal(verdict({ ...notes, later: [] }), 'confirmed')
  })
  it('FP twin: a repeated request header fails the transcript seal before any binding', () => {
    const later = add('title=x', { 'content-type': FORM, 'X-Tag': 'a', 'x-tag': 'b' })
    assert.equal(verdict({ ...notes, later: [later] }), 'transcript_integrity_failed')
  })
  for (const [label, later] of cases)
    it(`FP twin: ${label} answered \`302 /notes/77/\` never binds`, () => {
      assert.equal(verdict({ ...notes, later: [later] }), UNBOUND)
    })
})

/** One `tests/parity/corpus/r305-ob-r8-*.json` rejecting pin (the fields this replay reads). */
interface Pin {
  readonly id: string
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
    readonly hostOrder?: Readonly<Record<string, readonly [number, number]>>
    readonly priorRunGrants?: readonly string[]
    readonly bindingLedger?: SealedHostBindingLedger
  }
}
const pinOf = (id: string): { readonly pin: Pin; readonly signature: string } => {
  const read = (dir: string) =>
    JSON.parse(readFileSync(new URL(`./parity/${dir}/${id}.json`, import.meta.url), 'utf8'))
  return {
    pin: read('corpus') as Pin,
    signature: (read('pin-signatures') as { signature: string }).signature,
  }
}

/** The pin's round through `evaluateTenancyCanary`, with the exchanges in `drop` left out (its confirming twin). */
function pinVerdict(c: Pin, drop: readonly string[] = []): string {
  const cfg = c.tenancyPin
  const all = c.exchanges.map((e, i): TenancyCanaryExchange => {
    const p = c.personas.find(x => x.handle === e.persona)
    const order = cfg.hostOrder?.[e.id]
    return {
      exchangeId: e.id,
      seq: i + 1,
      origin: ORIGIN,
      method: e.method,
      path: e.pathAndQuery,
      query: Object.fromEntries(new URL(e.pathAndQuery, ORIGIN).searchParams),
      requestHeaders: { ...(p ? { [p.headerName]: p.headerValue } : {}), ...e.requestHeaders },
      ...(cfg.rawRequestBodies[e.id] ? { requestBody: cfg.rawRequestBodies[e.id] } : {}),
      status: e.status,
      responseHeaders: e.responseHeaders,
      responseBody: e.body,
      actorPersona: p?.handle ?? null,
      actorTenant: p?.tenant ?? null,
      actorRole: p?.role ?? null,
      ...(cfg.fingerprints[e.id] ? { credentialFingerprint: cfg.fingerprints[e.id] } : {}),
      ...(order ? { sentOrder: order[0], doneOrder: order[1] } : {}),
    }
  })
  const ex = all.filter(x => !drop.includes(x.exchangeId))
  const of = (id: string) => ex.find(x => x.exchangeId === id)!
  const [anchor, probe] = [of('setup'), of(c.exchanges.find(e => e.arm === 'probe')!.id)]
  const prior = new Set(cfg.priorRunGrants ?? [])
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
    transcript: ex.filter(x => x !== anchor && x !== probe && !prior.has(x.exchangeId)),
    priorRunGrants: ex.filter(x => prior.has(x.exchangeId)),
    ...(cfg.bindingLedger
      ? { bindingLedger: sealHostBindingLedger({ kind: 'replay', recorded: cfg.bindingLedger }) }
      : {}),
  })
  return v.confirmed ? 'confirmed' : `tenancy_canary/${v.rejectedBy}`
}

describe('OB R8 parity pins: each rejecting pin replays to its signature; its twin without the veto exchange confirms', () => {
  const pins: readonly (readonly [string, readonly string[] | null])[] = [
    ['r305-ob-r8-prg-reissue-body-token-fp', ['add2']],
    ['r305-ob-r8-prg-reissue-transfer-encoded-fp', ['add2']],
    ['r305-ob-r8-prg-reissue-nested-escape-fp', ['add2']],
    ['r305-ob-r8-prg-login-next-injected-fp', ['relogin']],
    ['r305-ob-r8-bracket-prior-run-fp', ['prior']],
    // The route-word twin is the bracket TP itself (`tests/ob-r7-bracket-credit.test.ts`): a numeric fresh row.
    ['r305-ob-r8-bracket-route-word-fp', null],
  ]
  for (const [id, veto] of pins)
    it(`FP ${id}`, () => {
      const { pin, signature } = pinOf(id)
      assert.equal(pin.side, 'fp')
      assert.equal(pin.expected.confirmed, false)
      assert.equal(signature, `tenancy_canary/${UNBOUND}`)
      assert.equal(pinVerdict(pin), signature)
      if (veto !== null) assert.equal(pinVerdict(pin, veto), 'confirmed', 'the twin confirms')
    })
})

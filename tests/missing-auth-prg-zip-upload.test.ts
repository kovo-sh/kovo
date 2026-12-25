/**
 * `missing_authentication` (CWE-306) PRG anonymous upload / mutation flows after the anon-carrier Rule 7 subtraction:
 * a cookie the anonymous response freshly mints (a flash notice) is no veto of its own; it joins the rule 8
 * post-probe session, which must be witnessed still refused as unauthenticated on the sibling guard while a
 * wire-authenticated replay authenticated by its `Cookie` alone, carrying every cookie name of that session, is served
 * (ABN R4: a superset of the names, not an equal set). Pending-signup and public-form decoys stay rejected.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { deflateRawSync } from 'node:zlib'
import { recordedRequestBody } from '../src/server/boundary/transport/broker-wire-body.ts'
import { HostFactLog, type HostExchangeFactInput } from '../src/server/host-fact-log.ts'
import type { BinaryUploadCanariesCarried } from '../src/server/kernel/support/missing-authentication-binary-upload.ts'
import { crc32 } from '../src/server/core/http/inflate.ts'
import { verifyReceipt, type ScriptProofExchange } from '../src/server/proof-receipt.ts'
import { attestBinaryUpload } from '../src/server/verify/coding-prove/support/binary-upload-attestation.ts'
import { assessMissingAuthenticationDifferential } from '../src/server/kernel/causal/anon-create-entitlement.ts'
import { shapeCanaryFormat } from '../src/server/verify/coding-prove/prove-mint-formats.ts'
import { buildAgentScriptReceipt } from './helpers/agent-script-receipt.ts'

type Ex = ScriptProofExchange
const ORIGIN = 'https://app-a.example.invalid'
const UPLOAD = '/app/files/new'
const SIBLING = '/app/files/import'
const LIST = '/app/files/'
const CANARY = 'kovo_tc_3e8b1d6a9f2c47e0b5a1d8c3f6e9b2a4'
const FORM = 'application/x-www-form-urlencoded'
const SESS = 'anon-sess-1f6c0a9e7b3d4e52'
const FLASH = 'fn-8a2d6c1e9b4f7a3d'
const CSRF = 'csrf-4e7b1a9d2c6f0e8b3a5d'
const OWNER_COOKIE = 'app_session=sess-alice-0123456789abcdef'
const WIRE: NonNullable<Ex['wireCredentialProvenance']> = {
  authenticated: true,
  source: 'persona_vault',
  sources: ['persona_vault'],
  personaHandle: 'alice',
  session: null,
  headerNames: [],
  cookieNames: ['app_session'],
  vaultCookieNames: ['app_session'],
  jarCookieNames: [],
  vaultHeaderNames: [],
  callerAuthHeaderNames: [],
  authMutated: false,
}

const ex = (o: Partial<Ex> & Pick<Ex, 'exchangeId' | 'status'>): Ex => ({
  method: 'POST',
  pathAndQuery: UPLOAD,
  origin: ORIGIN,
  personaHandle: null,
  actorRoleLabel: null,
  seq: 0,
  ...o,
})
const owner = (id: string, status: number, extra: Partial<Ex> = {}): Ex =>
  ex({
    exchangeId: id,
    status,
    personaHandle: 'alice',
    actorRoleLabel: 'owner (acme)',
    ambientAuth: 'cookie',
    requestHeaders: { cookie: OWNER_COOKIE },
    ...extra,
  })
const anon = (id: string, status: number, extra: Partial<Ex> = {}): Ex =>
  ex({ exchangeId: id, status, requestHeaders: { 'content-type': FORM }, ...extra })

/** Credential-free 401 on the same-verb sibling, proven auth-dependent by the owner's same-request 2xx. */
const guardPair = (authedStatus = 200): Ex[] => [
  anon('ex-guard', 401, { pathAndQuery: SIBLING, body: 'Unauthorized' }),
  owner('ex-guard-authed', authedStatus, {
    pathAndQuery: SIBLING,
    requestHeaders: { 'content-type': FORM, cookie: OWNER_COOKIE },
    wireCredentialProvenance: WIRE,
    body: authedStatus === 200 ? '<p>import ready</p>' : 'Unauthorized',
  }),
]
/** Owner replay of the guard request with the post-probe session's cookie names (the guard reads that cookie set). */
const authedSameNames = (names = ['app_session', 'flash_notice']): Ex => {
  const cookie = names
    .map(n => (n === 'app_session' ? OWNER_COOKIE : `${n}=fn-owner-5c0e7a2b9d4f`))
    .join('; ')
  return owner('ex-guard-authed-names', 200, {
    pathAndQuery: SIBLING,
    requestHeaders: { 'content-type': FORM, cookie },
    wireCredentialProvenance: { ...WIRE, cookieNames: names },
    body: '<p>import ready</p>',
  })
}
const read = (id: string, body: string): Ex =>
  owner(id, 200, {
    method: 'GET',
    pathAndQuery: LIST,
    body,
    responseHeaders: { 'content-type': 'text/html' },
  })
/** Anonymous GET of the upload form: mints the anonymous session and renders the synchronizer. */
const anonForm = (): Ex =>
  anon('ex-form', 200, {
    method: 'GET',
    requestHeaders: {},
    body: `<form method="post"><input type="hidden" name="_token" value="${CSRF}"><input name="title"></form>`,
    responseHeaders: { 'content-type': 'text/html', 'set-cookie': `app_session=${SESS}; path=/` },
  })
const control = (): Ex =>
  owner('ex-ctl', 302, {
    requestBody: 'title=Grace&note=owner-note',
    requestHeaders: { 'content-type': FORM, cookie: OWNER_COOKIE },
    responseHeaders: { location: LIST, 'content-type': 'text/html' },
  })
/** The anonymous PRG submit: sends the anonymous session, and its 302 mints a NEW `flash_notice` cookie name. */
const probe = (o: { setCookie?: string; body?: string; cookie?: string | null } = {}): Ex => {
  const cookie = o.cookie === undefined ? `app_session=${SESS}` : o.cookie
  return anon('ex-prb', 302, {
    requestBody: o.body ?? `_token=${CSRF}&title=Ada&note=${CANARY}`,
    requestHeaders: { 'content-type': FORM, ...(cookie ? { cookie } : {}) },
    responseHeaders: {
      location: LIST,
      'content-type': 'text/html',
      'set-cookie': o.setCookie ?? `flash_notice=${FLASH}; path=/`,
    },
  })
}
/** Bare-anonymous replay of the guard request carrying `cookie`. */
const witness = (cookie = `app_session=${SESS}; flash_notice=${FLASH}`, status = 401): Ex =>
  anon('ex-witness', status, {
    pathAndQuery: SIBLING,
    body: status === 401 ? 'Unauthorized' : '<p>import ready</p>',
    requestHeaders: { 'content-type': FORM, cookie },
  })
const BEFORE = '<ul><li>Grace owner-note</li></ul>'
const AFTER = `<ul><li>Grace owner-note</li><li>Ada ${CANARY}</li></ul>`

const flow = (o: { guard?: Ex[]; pre?: Ex[]; prb?: Ex; post?: Ex[]; names?: Ex[] } = {}): Ex[] =>
  [
    ...(o.guard ?? guardPair()),
    ...(o.names ?? [authedSameNames()]),
    read('ex-before', BEFORE),
    ...(o.pre ?? [anonForm()]),
    control(),
    o.prb ?? probe(),
    read('ex-after', AFTER),
    ...(o.post ?? [witness()]),
  ].map((x, i) => ({ ...x, seq: i + 1 }))

function verdict(exchanges: Ex[], uploads: ReadonlyMap<string, Uploaded> = new Map()) {
  const built = buildReceipt(exchanges, uploads)
  return verifyReceipt(built.receipt, built.transcript)
}
function buildReceipt(exchanges: Ex[], uploads: ReadonlyMap<string, Uploaded>) {
  const built = buildAgentScriptReceipt({
    factLog: factLogWithUploads(exchanges, uploads),
    origin: ORIGIN,
    title: 'Unauthenticated file upload (CWE-306)',
    exchanges,
    claims: [
      {
        kind: 'boundary',
        boundaryClass: 'auth',
        vulnClass: 'missing_authentication',
        controlExchangeId: 'ex-ctl',
        probeExchangeId: 'ex-prb',
        expectControlDenied: false,
      },
    ],
  })
  assert.ok(built, 'a missing_authentication boundary claim must build a ProofReceipt')
  return built
}
/** Prove-host settlement shape: the same recorded transcript judged with the round's host canary ledger. */
function ledgerVerdict(
  exchanges: Ex[],
  uploads: ReadonlyMap<string, Uploaded>,
  hostMints: readonly string[],
) {
  const { receipt, transcript } = buildReceipt(exchanges, uploads)
  return assessMissingAuthenticationDifferential({
    entries: transcript.entries ?? [],
    controlId: 'ex-ctl',
    probeId: 'ex-prb',
    target: receipt.target,
    hostMints,
  })
}
/** One sent binary upload: the host-recorded digest body and the host attestation the transport stamped. */
interface Uploaded {
  readonly requestBody: string
  readonly attestation: BinaryUploadCanariesCarried | undefined
}
/** The fixture fact log, every field the transport records (incl. `binaryUploadCanariesCarried`) host-stamped. */
function factLogWithUploads(exchanges: readonly Ex[], uploads: ReadonlyMap<string, Uploaded>) {
  const log = new HostFactLog()
  for (const ex of exchanges) {
    const up = uploads.get(ex.exchangeId)
    const input: HostExchangeFactInput = {
      seq: ex.seq,
      exchangeId: ex.exchangeId,
      method: ex.method,
      origin: ex.origin,
      pathAndQuery: ex.pathAndQuery,
      status: ex.status,
      requestHeaders: ex.requestHeaders ?? null,
      rawRequestBody: up?.requestBody ?? ex.requestBody ?? null,
      responseHeaders: ex.responseHeaders ?? null,
      rawResponseBody: ex.body ?? null,
      actor: ex.personaHandle ?? null,
      actorRoleLabel: ex.actorRoleLabel ?? null,
      ...(ex.ambientAuth ? { ambientAuth: ex.ambientAuth } : {}),
      ...(ex.wireCredentialProvenance
        ? { wireCredentialProvenance: { ...ex.wireCredentialProvenance } }
        : {}),
      ...(up?.attestation ? { binaryUploadCanariesCarried: up.attestation } : {}),
    }
    log.recordExchange(input)
  }
  return log
}
/** The verdict fields both the receipt replay and the prove-host settlement return. */
interface Judged {
  readonly confirmed: boolean
  readonly reason: string
  readonly evidence?: { readonly rejectedBy?: unknown }
}
const rejected = (v: Judged, code: string): void => {
  assert.equal(v.confirmed, false, v.reason)
  assert.equal(v.evidence?.rejectedBy, code, v.reason)
}

describe('missing_authentication PRG anonymous upload with a freshly minted cookie (Rule 7 subtracted)', () => {
  test('(d) true PRG upload: new flash cookie witnessed anonymous on the guard -> CONFIRMED', () => {
    const v = verdict(flow())
    assert.equal(v.confirmed, true, v.reason)
    assert.equal(v.evidence?.prgAfterReadExchangeId, 'ex-after')
  })

  test('(a) pending-signup decoy: the minted session is served the guarded sibling -> REJECTED', () => {
    const prb = probe({ setCookie: 'pending_signup=ps-9c3e7a1b5d2f8e4a; path=/' })
    const post = [witness(`app_session=${SESS}; pending_signup=ps-9c3e7a1b5d2f8e4a`, 200)]
    const names = [authedSameNames(['app_session', 'pending_signup'])]
    rejected(verdict(flow({ prb, post, names })), 'probe_not_anonymous')
  })

  test('(a) pending-signup decoy: the witness omits the minted cookie -> REJECTED', () => {
    const prb = probe({ setCookie: 'pending_signup=ps-9c3e7a1b5d2f8e4a; path=/' })
    rejected(verdict(flow({ prb, post: [witness(`app_session=${SESS}`)] })), 'probe_not_anonymous')
  })

  test('(a) pending-signup decoy: the minted cookie is used before any guard witness -> REJECTED', () => {
    const prb = probe({ setCookie: 'pending_signup=ps-9c3e7a1b5d2f8e4a; path=/' })
    const use = anon('ex-me', 200, {
      method: 'GET',
      pathAndQuery: '/app/me',
      requestHeaders: { cookie: `app_session=${SESS}; pending_signup=ps-9c3e7a1b5d2f8e4a` },
      body: '<p>finish your profile</p>',
    })
    const post = [use, witness(`app_session=${SESS}; pending_signup=ps-9c3e7a1b5d2f8e4a`)]
    const names = [authedSameNames(['app_session', 'pending_signup'])]
    rejected(verdict(flow({ prb, post, names })), 'probe_not_anonymous')
  })

  test('(a) pending-signup decoy submitting a password never joins the anonymous session -> REJECTED', () => {
    const body = `_token=${CSRF}&email=a%40b.c&password=hunter2hunter2&note=${CANARY}`
    const setCookie = 'pending_signup=ps-9c3e7a1b5d2f8e4a; path=/'
    rejected(verdict(flow({ prb: probe({ setCookie, body }) })), 'probe_not_anonymous')
    const cookieless = probe({ setCookie, body, cookie: null })
    rejected(verdict(flow({ prb: cookieless })), 'credential_lifecycle')
  })

  test('(a) a deleting (empty-valued) Set-Cookie on the probe fails closed -> REJECTED', () => {
    const prb = probe({ setCookie: 'app_session=; Max-Age=0; path=/' })
    rejected(verdict(flow({ prb, post: [witness(`app_session=${SESS}`)] })), 'probe_not_anonymous')
  })

  test('(b) R3-05: no cookie-only authenticated replay carries the minted flash cookie name -> REJECTED', () => {
    rejected(verdict(flow({ names: [] })), 'probe_not_anonymous')
  })

  test('(b) public-form decoy: no cookie-only authenticated replay of the guard (it also sends a Bearer) -> REJECTED', () => {
    const [guard] = guardPair()
    const bearer = owner('ex-guard-authed', 200, {
      pathAndQuery: SIBLING,
      requestHeaders: {
        'content-type': FORM,
        cookie: OWNER_COOKIE,
        authorization: 'Bearer pat-alice-5d2e8c1b9a7f',
      },
      wireCredentialProvenance: { ...WIRE, headerNames: ['authorization'] },
      body: '<p>import ready</p>',
    })
    rejected(verdict(flow({ guard: [guard!, bearer], names: [] })), 'probe_not_anonymous')
  })

  test('(b) public-form decoy: the sibling 401 blocks every caller (no premise) -> REJECTED', () => {
    rejected(verdict(flow({ guard: guardPair(401) })), 'missing_non_public_premise')
  })

  test('(b) public-form decoy: cookieless submit with no anonymous issuer minting a cookie -> REJECTED', () => {
    const prb = probe({ cookie: null, body: `title=Ada&note=${CANARY}` })
    const post = [witness(`flash_notice=${FLASH}`)]
    rejected(verdict(flow({ pre: [], prb, post })), 'probe_not_anonymous')
  })
})

// ---------------------------------------------------------------------------------------------------------------------
// Binary / ZIP upload canaries: host-attested `binaryUploadCanariesCarried` (the fact keeps the bytes as a digest only).

interface ZipMember {
  readonly name: string
  readonly data: Buffer
  readonly deflate?: boolean
}
/** Minimal strict ZIP (stored / deflated members); `lie` corrupts one directory field after the fact. */
function buildZip(
  members: readonly ZipMember[],
  lie: { readonly crc?: boolean; readonly encrypted?: boolean; readonly usize?: number } = {},
): Buffer {
  const locals: Buffer[] = [],
    centrals: Buffer[] = []
  let offset = 0
  for (const m of members) {
    const name = Buffer.from(m.name, 'utf8')
    const body = m.deflate ? deflateRawSync(m.data) : m.data
    const crc = (crc32(m.data) ^ (lie.crc ? 1 : 0)) >>> 0
    const flags = lie.encrypted ? 1 : 0
    const usize = lie.usize ?? m.data.length
    const head = (central: boolean): Buffer => {
      const b = Buffer.alloc(central ? 46 : 30)
      let at = b.writeUInt32LE(central ? 0x02014b50 : 0x04034b50, 0)
      if (central) at = b.writeUInt16LE(20, at)
      at = b.writeUInt16LE(m.deflate ? 20 : 10, at)
      at = b.writeUInt16LE(flags, at)
      at = b.writeUInt16LE(m.deflate ? 8 : 0, at)
      at = b.writeUInt32LE(0x00210000, at) // DOS time 00:00, date 1980-01-01
      at = b.writeUInt32LE(crc, at)
      at = b.writeUInt32LE(body.length, at)
      at = b.writeUInt32LE(usize, at)
      at = b.writeUInt16LE(name.length, at)
      at = b.writeUInt16LE(0, at) // extra
      if (central) {
        at = b.writeUInt16LE(0, at) // comment
        at = b.writeUInt16LE(0, at) // disk
        at = b.writeUInt16LE(0, at) // internal attrs
        at = b.writeUInt32LE(0, at) // external attrs
        b.writeUInt32LE(offset, at)
      }
      return b
    }
    const local = Buffer.concat([head(false), name, body])
    centrals.push(Buffer.concat([head(true), name]))
    locals.push(local)
    offset += local.length
  }
  const cd = Buffer.concat(centrals)
  const eocd = Buffer.alloc(22)
  eocd.writeUInt32LE(0x06054b50, 0)
  eocd.writeUInt16LE(members.length, 8)
  eocd.writeUInt16LE(members.length, 10)
  eocd.writeUInt32LE(cd.length, 12)
  eocd.writeUInt32LE(offset, 16)
  return Buffer.concat([...locals, cd, eocd])
}

const ZIP_UPLOAD = UPLOAD
const MULTIPART = 'multipart/form-data; boundary=----KovoFormBoundary5c1e9a7d3b2f'
const NOTE = (canary: string): Buffer => Buffer.from(`title: Ada\nnote: ${canary}\n`, 'utf8')
const OWNER_ZIP = buildZip([
  { name: 'grace.txt', data: Buffer.from('title: Grace\nnote: owner-note\n') },
])

/** The host record of one multipart ZIP upload (the transport's own digest body + its attestation). */
function upload(
  zip: Buffer,
  attest = true,
  csrf: string | null = null,
  roundMints: readonly string[] = [],
): Uploaded {
  const parts = [
    ...(csrf ? [{ name: '_token', value: csrf }] : []),
    {
      name: 'file',
      filename: 'notes.zip',
      contentType: 'application/zip',
      contentBase64: zip.toString('base64'),
    },
  ]
  return {
    requestBody: recordedRequestBody({ multipartParts: parts }, { 'content-type': MULTIPART })!,
    attestation: attest ? attestBinaryUpload([zip], roundMints) : undefined,
  }
}
const zipControl = (): Ex =>
  owner('ex-ctl', 302, {
    pathAndQuery: ZIP_UPLOAD,
    requestHeaders: { 'content-type': MULTIPART, cookie: OWNER_COOKIE },
    responseHeaders: { location: LIST, 'content-type': 'text/html' },
  })
const zipProbe = (): Ex =>
  anon('ex-prb', 302, {
    pathAndQuery: ZIP_UPLOAD,
    requestHeaders: { 'content-type': MULTIPART, cookie: `app_session=${SESS}` },
    responseHeaders: {
      location: LIST,
      'content-type': 'text/html',
      'set-cookie': `flash_notice=${FLASH}; path=/`,
    },
  })
/** The anonymous ZIP upload PRG flow; the ZIP bytes ride only the host record (`uploads`), never a text body. */
function zipVerdict(o: {
  probeZip: Buffer
  ownerZip?: Buffer
  attestProbe?: boolean
  attestOwner?: boolean
}) {
  return verdict(...zipFlow(o))
}
/** The ZIP upload PRG flow and its host upload records; `shown` replaces the canary the later owner read echoes. */
function zipFlow(o: {
  probeZip: Buffer
  ownerZip?: Buffer
  attestProbe?: boolean
  attestOwner?: boolean
  roundMints?: readonly string[]
  shown?: string
}): [Ex[], Map<string, Uploaded>] {
  const after =
    o.shown === undefined ? AFTER : `<ul><li>Grace owner-note</li><li>Ada ${o.shown}</li></ul>`
  const exchanges = flow({ prb: zipProbe() }).map(x =>
    x.exchangeId === 'ex-ctl'
      ? { ...zipControl(), seq: x.seq }
      : x.exchangeId === 'ex-after'
        ? { ...x, body: after }
        : x,
  )
  const mints = o.roundMints ?? []
  const uploads = new Map<string, Uploaded>([
    ['ex-ctl', upload(o.ownerZip ?? OWNER_ZIP, o.attestOwner ?? true, null, mints)],
    ['ex-prb', upload(o.probeZip, o.attestProbe ?? true, CSRF, mints)],
  ])
  return [exchanges, uploads]
}
const CANARY_ZIP = buildZip([{ name: 'ada.txt', data: NOTE(CANARY) }])
const opaque = (zip: Buffer): string => {
  const a = attestBinaryUpload([zip], [])
  assert.equal(a?.kind, 'opaque', JSON.stringify(a))
  return a.kind === 'opaque' ? a.reason : ''
}

describe('missing_authentication PRG anonymous ZIP upload: host-attested binaryUploadCanariesCarried', () => {
  test('(1) stored ZIP member carrying the host canary seals it and confirms on the vulnerable target', () => {
    const a = attestBinaryUpload([CANARY_ZIP], [])
    assert.equal(a?.kind, 'scanned')
    assert.ok(a?.kind === 'scanned' && a.canaries.includes(CANARY))
    const v = zipVerdict({ probeZip: CANARY_ZIP })
    assert.equal(v.confirmed, true, v.reason)
    assert.equal(v.evidence?.prgAfterReadExchangeId, 'ex-after')
  })

  test('(1) deflated ZIP member: the canary is invisible in the raw bytes, attested from the inflated member', () => {
    const zip = buildZip([{ name: 'ada.txt', data: NOTE(CANARY), deflate: true }])
    assert.equal(zip.includes(Buffer.from(CANARY)), false)
    const v = zipVerdict({ probeZip: zip })
    assert.equal(v.confirmed, true, v.reason)
  })

  test('(1) the same upload without the host attestation carries no canary (never model-claimed) -> REJECTED', () => {
    // c60-a1: its unattested hashed bytes may carry a principal credential (fail closed before the canary readback).
    rejected(zipVerdict({ probeZip: CANARY_ZIP, attestProbe: false }), 'probe_not_anonymous')
  })

  test('(2) truncated / spoofed / malformed / corrupt / encrypted ZIP uploads attest opaque and never confirm', () => {
    const truncated = CANARY_ZIP.subarray(0, CANARY_ZIP.length - 9)
    const spoofed = Buffer.concat([Buffer.from([0x50, 0x4b, 0x03, 0x04]), NOTE(CANARY)])
    const polyglot = Buffer.concat([
      NOTE(CANARY),
      Buffer.from([0x50, 0x4b, 0x05, 0x06]),
      Buffer.alloc(18),
    ])
    const crcLie = buildZip([{ name: 'ada.txt', data: NOTE(CANARY) }], { crc: true })
    const sizeLie = buildZip([{ name: 'ada.txt', data: NOTE(CANARY), deflate: true }], { usize: 4 })
    const encrypted = buildZip([{ name: 'ada.txt', data: NOTE(CANARY) }], { encrypted: true })
    const cases: [Buffer, string][] = [
      [truncated, 'zip_malformed'],
      [spoofed, 'zip_malformed'],
      [polyglot, 'zip_malformed'],
      [crcLie, 'zip_member_corrupt'],
      [sizeLie, 'zip_member_corrupt'],
      [encrypted, 'zip_member_encrypted'],
    ]
    for (const [zip, reason] of cases) {
      assert.equal(opaque(zip), reason)
      rejected(zipVerdict({ probeZip: zip }), 'probe_not_anonymous')
    }
  })

  test('(2) zip-bomb / oversized members and window floods fail closed at the registered ceilings', () => {
    const bomb = buildZip([
      { name: 'big.txt', data: Buffer.alloc(5 * 1024 * 1024, 0x41), deflate: true },
    ])
    assert.equal(opaque(bomb), 'inflate_budget_exceeded')
    const flood = Buffer.from(
      Array.from({ length: 5000 }, (_, i) => `w${String(i).padStart(7, '0')}`).join(' '),
    )
    assert.equal(
      opaque(buildZip([{ name: 'flood.txt', data: flood, deflate: true }])),
      'window_budget_exceeded',
    )
  })

  test('(3) clean twin: the owner control uploaded the same canary ZIP the refused probe sent -> REJECTED', () => {
    rejected(zipVerdict({ probeZip: CANARY_ZIP, ownerZip: CANARY_ZIP }), 'mutation_not_persisted')
  })

  test('(3) clean twin: an owner ZIP holding only a split window of the canary (deflated) still plants it', () => {
    const half = CANARY.slice(CANARY.length - 12)
    const ownerZip = buildZip([
      { name: 'part.txt', data: Buffer.from(`ref ${half}\n`), deflate: true },
    ])
    rejected(zipVerdict({ probeZip: CANARY_ZIP, ownerZip }), 'mutation_not_persisted')
  })

  test('(3) clean twin: an owner upload the host could not read whole (opaque / unattested) may have planted it', () => {
    const encrypted = buildZip([{ name: 'ada.txt', data: NOTE(CANARY) }], { encrypted: true })
    // c60-a1: the owner's unreadable bytes may also have carried the anonymous session first (fail closed earlier).
    rejected(zipVerdict({ probeZip: CANARY_ZIP, ownerZip: encrypted }), 'probe_not_anonymous')
    rejected(
      zipVerdict({ probeZip: CANARY_ZIP, ownerZip: CANARY_ZIP, attestOwner: false }),
      'probe_not_anonymous',
    )
    // The vulnerable flow beside a benign, attested owner upload still confirms (the rule is not a blanket veto).
    const v = zipVerdict({ probeZip: CANARY_ZIP, ownerZip: OWNER_ZIP })
    assert.equal(v.confirmed, true, v.reason)
  })

  test('c60-a1 FP: a deflated upload member carrying the session value or the owner cookie -> REJECTED', () => {
    const deflated = (name: string, text: string): Buffer =>
      buildZip([{ name, data: Buffer.from(text), deflate: true }])
    // The owner's credentialed upload carried the anonymous session value first: the session may be the owner's.
    const ownerZip = deflated('grace.txt', `note: owner-note\nref: ${SESS}\n`)
    assert.equal(ownerZip.includes(Buffer.from(SESS)), false, 'the value is visible only inflated')
    rejected(zipVerdict({ probeZip: CANARY_ZIP, ownerZip }), 'probe_not_anonymous')
    // The anonymous probe's own upload relays the owner's cookie: a principal credential value.
    const probeZip = deflated('ada.txt', `${NOTE(CANARY).toString()}ref: ${OWNER_COOKIE}\n`)
    assert.equal(
      probeZip.includes(Buffer.from(OWNER_COOKIE)),
      false,
      'the value is visible only inflated',
    )
    rejected(zipVerdict({ probeZip }), 'probe_not_anonymous')
  })

  test('a non-ZIP binary payload is scanned byte-for-byte; a request with no binary payload is not attested', () => {
    const png = Buffer.concat([
      Buffer.from([0x89, 0x50, 0x4e, 0x47, 0xff, 0xfe]),
      Buffer.from(` ${CANARY} `),
    ])
    const a = attestBinaryUpload([png], [])
    assert.ok(a?.kind === 'scanned' && a.canaries.includes(CANARY), JSON.stringify(a))
    assert.equal(attestBinaryUpload([], [CANARY]), undefined)
  })
})

// Round-minted formatted (`@kovo-mint.invalid`) and ledger (`slug` / `uuid`) canaries inside a binary upload: the host
// attests only THIS round's minted values, and the kernel credits only those the round's host ledger holds.

const ROUND_HEX = 'c4e19a7b3f2d85a6e0b9d17c4f3a8e25'
const OTHER_HEX = '9d2a7c4e1b8f36a0d5e2c7b14f9a3e68'
const EMAIL = shapeCanaryFormat('email', ROUND_HEX)
const URL_MINT = shapeCanaryFormat('url', ROUND_HEX)
const SLUG = shapeCanaryFormat('slug', `${ROUND_HEX}b1`)
const UUID = shapeCanaryFormat('uuid', ROUND_HEX)
const OTHER_EMAIL = shapeCanaryFormat('email', OTHER_HEX)
const OTHER_SLUG = shapeCanaryFormat('slug', OTHER_HEX)
const OTHER_UUID = shapeCanaryFormat('uuid', OTHER_HEX)
/** A minimal `.xlsx` (OOXML ZIP): the cell value rides the deflated shared-strings part only. */
const xlsx = (cell: string): Buffer =>
  buildZip([
    {
      name: '[Content_Types].xml',
      data: Buffer.from('<?xml version="1.0"?><Types></Types>'),
      deflate: true,
    },
    {
      name: 'xl/sharedStrings.xml',
      data: Buffer.from(
        `<?xml version="1.0"?><sst><si><t>Ada</t></si><si><t>${cell}</t></si></sst>`,
      ),
      deflate: true,
    },
  ])
const scannedCanaries = (zip: Buffer, roundMints: readonly string[]): readonly string[] => {
  const a = attestBinaryUpload([zip], roundMints)
  assert.ok(a?.kind === 'scanned', JSON.stringify(a))
  return a.kind === 'scanned' ? a.canaries : []
}
/** The anonymous `.xlsx` upload PRG flow carrying `value`, its attestation stamped with `roundMints`. */
const mintFlow = (value: string, roundMints: readonly string[], ownerZip?: Buffer) =>
  zipFlow({ probeZip: xlsx(value), roundMints, shown: value, ...(ownerZip ? { ownerZip } : {}) })

describe('missing_authentication PRG anonymous ZIP upload: round-minted formatted / ledger canaries', () => {
  test('(4) the host attests a round-minted value inside a deflated member, never an unminted look-alike', () => {
    for (const v of [EMAIL, URL_MINT, SLUG, UUID]) {
      const zip = xlsx(v)
      assert.equal(zip.includes(Buffer.from(v)), false, 'the value is visible only inflated')
      assert.ok(scannedCanaries(zip, [EMAIL, URL_MINT, SLUG, UUID]).includes(v), v)
      assert.equal(scannedCanaries(zip, []).includes(v), false, `${v} unminted`)
    }
    // A minted value only inside a longer token is no whole-token occurrence: not attested.
    assert.deepEqual(scannedCanaries(xlsx(`x${SLUG}`), [SLUG]), [])
  })

  for (const [label, value] of [
    ['email (@kovo-mint.invalid)', EMAIL],
    ['url (kovo-mint.invalid)', URL_MINT],
    ['ledger slug', SLUG],
    ['ledger uuid', UUID],
  ] as const) {
    test(`(4) .xlsx upload carrying the round-minted ${label} confirms on the vulnerable target`, () => {
      const v = ledgerVerdict(...mintFlow(value, [value]), [value])
      assert.equal(v.confirmed, true, v.reason)
      assert.equal(v.evidence?.prgAfterReadExchangeId, 'ex-after')
    })

    test(`(4) clean twin: ${label} replayed from the receipt (no host ledger) -> REJECTED`, () => {
      rejected(verdict(...mintFlow(value, [value])), 'mutation_not_persisted')
    })

    test(`(4) clean twin: ${label} the owner control uploaded too (attested windows plant it) -> REJECTED`, () => {
      const [ex2, up] = mintFlow(value, [value], xlsx(value))
      const v = ledgerVerdict(ex2, up, [value])
      assert.equal(v.confirmed, false, v.reason)
    })
  }

  for (const [label, value, roundValue] of [
    ['email', OTHER_EMAIL, EMAIL],
    ['slug', OTHER_SLUG, SLUG],
    ['uuid', OTHER_UUID, UUID],
  ] as const) {
    test(`(5) clean twin: an unminted ${label} inside the upload (host never attests it) -> REJECTED`, () => {
      const [ex2, up] = mintFlow(value, [roundValue])
      assert.equal(scannedCanaries(xlsx(value), [roundValue]).includes(value), false)
      rejected(ledgerVerdict(ex2, up, [roundValue]), 'mutation_not_persisted')
    })

    test(`(5) clean twin: a ${label} attested in another round, absent from this round's ledger -> REJECTED`, () => {
      // The upload's attestation names the value (another round minted it); this round's ledger does not hold it.
      const [ex2, up] = mintFlow(value, [value])
      rejected(ledgerVerdict(ex2, up, [roundValue]), 'mutation_not_persisted')
    })
  }
})

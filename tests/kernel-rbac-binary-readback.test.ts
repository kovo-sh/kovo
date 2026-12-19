/**
 * Intra-tenant RBAC read-BFLA exact-byte readback for non-HTML / binary bodies (`assessExactByteReadback`).
 *
 * A declared non-HTML, non-JSON pair (PDF, CSV, image, octet stream) binds read-BFLA state parity only through the
 * EvidenceView seal: same media type, same decoded operation + address, both 2xx, >= 64-byte complete raw bodies that
 * are byte-identical, distinct principals, and no anonymous response anywhere carrying those bytes. Differing /
 * redacted bytes, a tiny stub, a truncated envelope, a public binary an anonymous caller was served, and a same-principal
 * pair all fail closed; HTML / JSON pairs keep their existing paths. Also pins the `declared_policy` premise effect
 * class: one `effect: 'write'` rule binds both PATCH and DELETE probes (methods are matched host-side).
 */
import assert from 'node:assert/strict'
import { readdirSync, readFileSync } from 'node:fs'
import { test } from 'node:test'
import { buildEvidenceFactGraph } from '../src/server/kernel/fact-graph/builder.ts'
import type { FactExchange } from '../src/server/kernel/fact-graph/types.ts'
import { readBflaReadbackParity } from '../src/server/kernel/oracles/intra-tenant-rbac-helpers.ts'
import { NO_CALIBRATION } from '../src/server/kernel/support/rbac-premise-helpers.ts'
import {
  assessExactByteReadback,
  EXACT_BYTE_READBACK_MIN_BODY_BYTES,
} from '../src/server/kernel/oracles/intra-tenant-rbac-readback.ts'
import {
  evaluateIntraTenantRbac,
  type IntraTenantRbacExchange,
  type IntraTenantRbacInput,
  type IntraTenantRolePremise,
} from '../src/server/kernel/oracles/intra-tenant-rbac.ts'
import { hostVerifiedPremiseForTest } from './helpers/host-verified-premise.ts'

const ORIGIN = 'http://127.0.0.1'
const DOC = '/api/documents/doc_77/file'
const PDF =
  '%PDF-1.7\n1 0 obj << /Type /Catalog /Pages 2 0 R >> endobj\n' +
  '% statement st_9001 org-a balance 95000\ntrailer << /Root 1 0 R >>\n%%EOF\n'
const OWNER = { cookie: 'sid=owner-a-session', persona: 'org-a:owner', role: 'owner' } as const
const MEMBER = { cookie: 'sid=member-a-session', persona: 'org-a:member', role: 'member' } as const
type Who = typeof OWNER | typeof MEMBER | null

interface ExOpts {
  readonly method?: string
  readonly path?: string
  readonly mediaType?: string
  readonly headers?: Readonly<Record<string, string>>
  readonly json?: unknown
}
function ex(
  id: string,
  seq: number,
  who: Who,
  status: number,
  body: string,
  o: ExOpts = {},
): IntraTenantRbacExchange {
  return {
    exchangeId: id,
    seq,
    origin: ORIGIN,
    method: o.method ?? 'GET',
    path: o.path ?? DOC,
    requestHeaders: who ? { cookie: who.cookie } : {},
    status,
    responseHeaders: { 'content-type': o.mediaType ?? 'application/pdf', ...o.headers },
    responseBody: body,
    ...(o.json !== undefined ? { responseJson: o.json } : {}),
    actorPersona: who?.persona ?? null,
    actorTenant: who ? 'org-a' : null,
    actorRole: who?.role ?? null,
  }
}
const ANON_401 = ex('anon', 3, null, 401, '{"error":"unauthorized"}', {
  mediaType: 'application/json',
  json: { error: 'unauthorized' },
})
const GUARD: IntraTenantRolePremise = {
  kind: 'whitebox_guard',
  hostVerified: hostVerifiedPremiseForTest(),
  operationKey: `GET ${DOC}`,
  file: 'src/routes/documents.ts',
  line: 28,
  symbol: 'getDocumentFile',
  guardPattern: 'requireRole("owner")',
  requiredRole: 'owner',
  scope: 'target',
}
interface Variant {
  readonly priv?: IntraTenantRbacExchange
  readonly probe?: IntraTenantRbacExchange
  readonly extra?: readonly IntraTenantRbacExchange[]
}
function readInput(v: Variant = {}): IntraTenantRbacInput {
  const priv = v.priv ?? ex('priv', 1, OWNER, 200, PDF)
  return {
    probeExchange: v.probe ?? ex('probe', 2, MEMBER, 200, PDF),
    privilegedControlExchange: priv,
    anonExchanges: [ANON_401],
    transcript: [priv, ...(v.extra ?? [])],
    targetTenant: 'org-a',
    premise: GUARD,
  }
}
const verdict = (v: Variant = {}) => evaluateIntraTenantRbac(readInput(v))
function assertRejects(v: Variant, label: string): void {
  const r = verdict(v)
  assert.equal(r.confirmed, false, `${label}: ${r.reason}`)
  assert.equal(r.rejectedBy, 'read_only_response_mismatch', `${label}: ${r.reason}`)
}
const facts = (xs: readonly IntraTenantRbacExchange[]): readonly FactExchange[] =>
  buildEvidenceFactGraph({
    exchanges: xs.map(x => ({
      exchangeId: x.exchangeId,
      seq: x.seq ?? 0,
      origin: x.origin,
      method: x.method,
      pathAndQuery: x.path,
      actorPersona: x.actorPersona,
      tenant: x.actorTenant,
      role: x.actorRole,
      requestHeaders: x.requestHeaders ?? {},
      status: x.status,
      responseHeaders: x.responseHeaders ?? {},
      responseBody: x.responseBody ?? null,
      ...(x.responseJson !== undefined ? { responseJson: x.responseJson } : {}),
    })),
  }).exchanges
const byId = (all: readonly FactExchange[], id: string): FactExchange =>
  all.find(f => f.exchangeId === id)!

test('@kernel binary readback: owner PDF + byte-identical member PDF + anon 401 confirms read-BFLA', () => {
  assert.ok(Buffer.byteLength(PDF) >= EXACT_BYTE_READBACK_MIN_BODY_BYTES)
  const r = verdict()
  assert.equal(r.confirmed, true, r.reason)
  assert.equal(r.evidence.anonControlId, 'anon')
  // Same bytes as CSV / octet-stream also bind; the media type only has to agree and be non-HTML, non-JSON.
  for (const mediaType of ['text/csv; charset=utf-8', 'application/octet-stream', 'image/png']) {
    const r2 = verdict({
      priv: ex('priv', 1, OWNER, 200, PDF, { mediaType }),
      probe: ex('probe', 2, MEMBER, 200, PDF, { mediaType }),
    })
    assert.equal(r2.confirmed, true, `${mediaType}: ${r2.reason}`)
  }
})

test('@kernel binary readback: differing or redacted bytes never bind', () => {
  const flipped = PDF.replace('95000', '95001')
  assertRejects({ probe: ex('probe', 2, MEMBER, 200, flipped) }, 'one-byte drift')
  const redacted = PDF.replace('st_9001', 'xxxxxxx')
  assertRejects({ probe: ex('probe', 2, MEMBER, 200, redacted) }, 'same-length redaction')
  assertRejects({ probe: ex('probe', 2, MEMBER, 200, PDF.slice(0, -1)) }, 'shorter body')
  assertRejects(
    { probe: ex('probe', 2, MEMBER, 200, PDF, { mediaType: 'application/octet-stream' }) },
    'media type mismatch',
  )
})

test('@kernel binary readback: a body below the 64-byte substantive floor never binds', () => {
  const stub = '%PDF-1.7\n%%EOF\n'
  assert.ok(Buffer.byteLength(stub) < EXACT_BYTE_READBACK_MIN_BODY_BYTES)
  assertRejects(
    { priv: ex('priv', 1, OWNER, 200, stub), probe: ex('probe', 2, MEMBER, 200, stub) },
    'stub',
  )
  const ok63 = 'x'.repeat(EXACT_BYTE_READBACK_MIN_BODY_BYTES - 1)
  assertRejects(
    { priv: ex('priv', 1, OWNER, 200, ok63), probe: ex('probe', 2, MEMBER, 200, ok63) },
    'floor - 1',
  )
})

test('@kernel binary readback: a truncated or lossy envelope on either side fails closed', () => {
  const declaredLonger = { 'content-length': String(Buffer.byteLength(PDF) + 512) }
  assertRejects(
    { probe: ex('probe', 2, MEMBER, 200, PDF, { headers: declaredLonger }) },
    'probe truncated',
  )
  assertRejects(
    { priv: ex('priv', 1, OWNER, 200, PDF, { headers: declaredLonger }) },
    'privileged truncated',
  )
  const all = facts([ex('priv', 1, OWNER, 200, PDF), ex('probe', 2, MEMBER, 200, PDF)])
  const lossy = { ...byId(all, 'probe'), responseBody: null }
  assert.deepEqual(assessExactByteReadback(byId(all, 'priv'), lossy, []), {
    kind: 'mismatch',
    code: 'exact_byte_readback_unsealed',
  })
  const masked = { ...byId(all, 'probe'), isMasked: true }
  assert.deepEqual(assessExactByteReadback(byId(all, 'priv'), masked, []), {
    kind: 'mismatch',
    code: 'exact_byte_readback_masked',
  })
})

test('@kernel binary readback: bytes an anonymous caller was served anywhere are public (never bind)', () => {
  // Same bytes served to anon on a different, public route (the probed route itself is anon-denied).
  const pub = ex('anon_pub', 4, null, 200, PDF, { path: '/public/brochure.pdf' })
  assertRejects({ extra: [pub] }, 'anon 2xx public copy')
  // A public bundle embedding the bytes is just as public.
  const bundle = ex('anon_zip', 4, null, 200, `PK\u0003\u0004${PDF}PK\u0005\u0006`, {
    path: '/public/press-kit.zip',
    mediaType: 'application/zip',
  })
  assertRejects({ extra: [bundle] }, 'anon bundle containing the bytes')
  // Status is irrelevant: an anon error page that echoes the bytes still discloses them.
  const echo = ex('anon_echo', 4, null, 404, PDF, { path: '/api/documents/doc_78/file' })
  assertRejects({ extra: [echo] }, 'anon non-2xx echo')
  // An anon body the view cannot show whole might be that copy: fail closed.
  const truncated = ex('anon_trunc', 4, null, 200, PDF.slice(0, 40), {
    path: '/public/brochure.pdf',
    headers: { 'content-length': String(Buffer.byteLength(PDF)) },
  })
  assertRejects({ extra: [truncated] }, 'anon truncated')
  // Unrelated anon bytes leave the TP intact.
  const other = ex('anon_other', 4, null, 200, PDF.replace('st_9001', 'st_0000'), {
    path: '/public/brochure.pdf',
  })
  assert.equal(verdict({ extra: [other] }).confirmed, true)
})

test('@kernel binary readback: a same-principal pair never binds, distinct principals do', () => {
  const all = facts([
    ex('priv', 1, OWNER, 200, PDF),
    ex('probe', 2, MEMBER, 200, PDF),
    ex('self', 3, OWNER, 200, PDF),
  ])
  assert.deepEqual(assessExactByteReadback(byId(all, 'priv'), byId(all, 'probe'), []), {
    kind: 'match',
  })
  assert.equal(
    readBflaReadbackParity(byId(all, 'priv'), byId(all, 'probe'), all, NO_CALIBRATION),
    true,
  )
  assert.equal(
    readBflaReadbackParity(byId(all, 'priv'), byId(all, 'self'), all, NO_CALIBRATION),
    false,
  )
  // Same canonicalActor with redacted/omitted headers still fails closed on direct parity calls.
  const noHdr = facts([
    { ...ex('priv', 1, OWNER, 200, PDF), requestHeaders: {} },
    { ...ex('self2', 2, OWNER, 200, PDF), requestHeaders: {} },
  ])
  assert.equal(
    readBflaReadbackParity(byId(noHdr, 'priv'), byId(noHdr, 'self2'), noHdr, NO_CALIBRATION),
    false,
  )
})

test('@kernel binary readback: each rejecting variant fails at its own exact-byte gate', () => {
  const priv = ex('priv', 1, OWNER, 200, PDF)
  const code = (probe: IntraTenantRbacExchange, anon: readonly IntraTenantRbacExchange[] = []) => {
    const all = facts([priv, probe, ...anon])
    const out = assessExactByteReadback(
      byId(all, 'priv'),
      byId(all, 'probe'),
      all.filter(f => f.isAnonymous),
    )
    return out.kind === 'mismatch' ? out.code : out.kind
  }
  const stub = 'y'.repeat(EXACT_BYTE_READBACK_MIN_BODY_BYTES - 1)
  const table: readonly [string, IntraTenantRbacExchange, readonly IntraTenantRbacExchange[]][] = [
    ['match', ex('probe', 2, MEMBER, 200, PDF), [ANON_401]],
    ['exact_byte_readback_bytes_mismatch', ex('probe', 2, MEMBER, 200, PDF.replace('9', '8')), []],
    [
      'exact_byte_readback_media_type_mismatch',
      ex('probe', 2, MEMBER, 200, PDF, { mediaType: 'image/png' }),
      [],
    ],
    [
      'exact_byte_readback_operation_unbound',
      ex('probe', 2, MEMBER, 200, PDF, { path: '/api/documents/doc_78/file' }),
      [],
    ],
    [
      'exact_byte_readback_anon_served',
      ex('probe', 2, MEMBER, 200, PDF),
      [ex('a', 3, null, 200, PDF, { path: '/p.pdf' })],
    ],
    [
      'exact_byte_readback_unsealed',
      ex('probe', 2, MEMBER, 200, PDF, { headers: { 'content-length': '9999' } }),
      [],
    ],
  ]
  for (const [want, probe, anon] of table) assert.equal(code(probe, anon), want, want)
  const stubPair = facts([ex('priv', 1, OWNER, 200, stub), ex('probe', 2, MEMBER, 200, stub)])
  assert.deepEqual(assessExactByteReadback(byId(stubPair, 'priv'), byId(stubPair, 'probe'), []), {
    kind: 'mismatch',
    code: 'exact_byte_readback_stub_body',
  })
  const denied = facts([priv, ex('probe', 2, MEMBER, 403, PDF)])
  assert.deepEqual(assessExactByteReadback(byId(denied, 'priv'), byId(denied, 'probe'), []), {
    kind: 'mismatch',
    code: 'exact_byte_readback_not_served',
  })
})

test('@kernel binary readback: HTML / XHTML and JSON pairs stay on their existing paths', () => {
  const page = `<!doctype html><html><body><main><p>${PDF}</p></main></body></html>`
  for (const mediaType of ['text/html; charset=utf-8', 'application/xhtml+xml']) {
    const all = facts([
      ex('priv', 1, OWNER, 200, page, { mediaType }),
      ex('probe', 2, MEMBER, 200, page, { mediaType }),
    ])
    assert.deepEqual(assessExactByteReadback(byId(all, 'priv'), byId(all, 'probe'), []), {
      kind: 'not_applicable',
    })
    // The markup readback has no attested custody set at this call site: identical markup still rejects.
    assertRejects(
      {
        priv: ex('priv', 1, OWNER, 200, page, { mediaType }),
        probe: ex('probe', 2, MEMBER, 200, page, { mediaType }),
      },
      mediaType,
    )
  }
  const json = { data: { statement: { id: 'st_9001', balance: 95000 } } }
  const j = (id: string, seq: number, who: Who) =>
    ex(id, seq, who, 200, JSON.stringify(json), { mediaType: 'application/json', json })
  const all = facts([j('priv', 1, OWNER), j('probe', 2, MEMBER)])
  assert.deepEqual(assessExactByteReadback(byId(all, 'priv'), byId(all, 'probe'), []), {
    kind: 'not_applicable',
  })
  assert.equal(verdict({ priv: j('priv', 1, OWNER), probe: j('probe', 2, MEMBER) }).confirmed, true)
  // A JSON media type whose body never decoded is not binary: it fails closed.
  const broken = `{"data":${JSON.stringify(PDF)}`
  assertRejects(
    {
      priv: ex('priv', 1, OWNER, 200, broken, { mediaType: 'application/problem+json' }),
      probe: ex('probe', 2, MEMBER, 200, broken, { mediaType: 'application/problem+json' }),
    },
    'undecoded +json',
  )
})

test('@kernel declared_policy: one effect=write rule binds both PATCH and DELETE probes at the premise', () => {
  const premise = (
    method: string,
    effect: 'read' | 'write' | 'delete',
  ): IntraTenantRolePremise => ({
    kind: 'declared_policy',
    hostVerified: hostVerifiedPremiseForTest(),
    operationKey: `${method} /api/documents/doc_77`,
    requiredRole: 'owner',
    policyRuleId: 'documents-manage',
    policyDigest: 'ab'.repeat(32),
    pathPattern: '/api/documents/:id',
    effect,
  })
  const run = (method: string, effect: 'read' | 'write' | 'delete') =>
    evaluateIntraTenantRbac({
      probeExchange: ex('probe', 2, MEMBER, 200, '{"ok":true}', {
        method,
        path: '/api/documents/doc_77',
        mediaType: 'application/json',
        json: { ok: true },
      }),
      anonExchanges: [],
      transcript: [],
      targetTenant: 'org-a',
      premise: premise(method, effect),
    })
  const premiseCodes = new Set([
    'premise_operation_mismatch',
    'unverified_role_restriction_premise',
  ])
  for (const method of ['PATCH', 'DELETE']) {
    const r = run(method, 'write')
    assert.equal(r.confirmed, false)
    assert.equal(premiseCodes.has(r.rejectedBy ?? ''), false, `${method}: ${r.reason}`)
    assert.equal(r.evidence.premiseKind, 'declared_policy', `${method} bound past the premise`)
    // A read-effect rule never binds a write-class probe.
    assert.equal(run(method, 'read').rejectedBy, 'premise_operation_mismatch')
  }
})

test('@kernel binary readback parity corpus pins reject (public copy, stub, truncated, differing bytes)', () => {
  const id = 'r305-rbac-binary-readback-public-and-stub-fp'
  const doc = JSON.parse(
    readFileSync(new URL(`./parity/corpus/${id}.json`, import.meta.url), 'utf8'),
  ) as {
    binaryReadbackPins: readonly {
      id: string
      side: 'tp' | 'fp'
      expectedRejectedBy?: string
      input: IntraTenantRbacInput
    }[]
  }
  const sides = new Set(doc.binaryReadbackPins.map(p => p.side))
  assert.deepEqual([...sides].sort(), ['fp', 'tp'])
  for (const pin of doc.binaryReadbackPins) {
    const r = evaluateIntraTenantRbac(pin.input)
    if (pin.side === 'tp') assert.equal(r.confirmed, true, `${pin.id}: ${r.reason}`)
    else {
      assert.equal(r.confirmed, false, pin.id)
      assert.equal(r.rejectedBy, pin.expectedRejectedBy, `${pin.id}: ${r.reason}`)
    }
  }
})

test('@kernel binary readback R3-05: partial 206/Range slices, request-plane drift, lossy U+FFFD and uncaptured anon fail closed', () => {
  const withReq = (
    e: IntraTenantRbacExchange,
    requestHeaders: Readonly<Record<string, string>>,
  ): IntraTenantRbacExchange => ({
    ...e,
    requestHeaders: { ...e.requestHeaders, ...requestHeaders },
  })
  // 1. One-sided 206 byte-range slice on owner control vs 200 on member probe (clean-twin empty-rows header match).
  const rangeHeaders = {
    'content-range': `bytes 0-${Buffer.byteLength(PDF) - 1}/48210`,
    'content-length': String(Buffer.byteLength(PDF)),
  }
  assertRejects(
    {
      priv: withReq(ex('priv', 1, OWNER, 206, PDF, { headers: rangeHeaders }), {
        range: `bytes=0-${Buffer.byteLength(PDF) - 1}`,
      }),
    },
    'one-sided 206 Range slice',
  )
  // Two-sided 206 byte-range slice (both sides fetch only a static file prefix) must also reject.
  assertRejects(
    {
      priv: withReq(ex('priv', 1, OWNER, 206, PDF, { headers: rangeHeaders }), {
        range: `bytes=0-${Buffer.byteLength(PDF) - 1}`,
      }),
      probe: withReq(ex('probe', 2, MEMBER, 206, PDF, { headers: rangeHeaders }), {
        range: `bytes=0-${Buffer.byteLength(PDF) - 1}`,
      }),
    },
    'two-sided 206 Range slice',
  )
  // Even a 200 carrying a Range request header or Content-Range response header fails closed.
  assertRejects(
    {
      priv: withReq(ex('priv', 1, OWNER, 200, PDF), { range: 'bytes=0-127' }),
      probe: withReq(ex('probe', 2, MEMBER, 200, PDF), { range: 'bytes=0-127' }),
    },
    '200 with Range header',
  )
  assertRejects(
    {
      priv: ex('priv', 1, OWNER, 200, PDF, { headers: rangeHeaders }),
      probe: ex('probe', 2, MEMBER, 200, PDF, { headers: rangeHeaders }),
    },
    '200 with Content-Range header',
  )
  // 2. Non-credential request-plane drift (e.g. owner asks for summary/redacted view while member gets role-redacted view).
  assertRejects(
    { priv: withReq(ex('priv', 1, OWNER, 200, PDF), { 'x-export-view': 'summary' }) },
    'request-plane shaping header drift',
  )
  // 3. Lossy UTF-8 replacement characters (U+FFFD) collapse distinct binary payloads and inflate <64B stubs.
  const lossy22 = '\uFFFD'.repeat(22)
  assertRejects(
    {
      priv: ex('priv', 1, OWNER, 200, lossy22, { mediaType: 'application/octet-stream' }),
      probe: ex('probe', 2, MEMBER, 200, lossy22, { mediaType: 'application/octet-stream' }),
    },
    'lossy U+FFFD replacement body',
  )
  // 4. Uncaptured anonymous response body (200 with Content-Length > 0 or no framing proof of emptiness) fails closed.
  const uncapturedAnon: IntraTenantRbacExchange = {
    exchangeId: 'anon_uncap',
    seq: 4,
    origin: ORIGIN,
    method: 'GET',
    path: '/public/brochure.pdf',
    requestHeaders: {},
    status: 200,
    responseHeaders: {
      'content-type': 'application/pdf',
      'content-length': String(Buffer.byteLength(PDF)),
    },
    actorPersona: null,
    actorTenant: null,
    actorRole: null,
  }
  assertRejects({ extra: [uncapturedAnon] }, 'uncaptured anonymous 200 body')
  // Provably body-less anonymous answers (HEAD, 204, 304, explicit Content-Length: 0) still allow a valid TP.
  const bodylessAnon: IntraTenantRbacExchange[] = [
    {
      exchangeId: 'anon_head',
      seq: 4,
      origin: ORIGIN,
      method: 'HEAD',
      path: '/public/brochure.pdf',
      requestHeaders: {},
      status: 200,
      responseHeaders: { 'content-type': 'application/pdf', 'content-length': '140' },
      actorPersona: null,
      actorTenant: null,
      actorRole: null,
    },
    {
      exchangeId: 'anon_204',
      seq: 5,
      origin: ORIGIN,
      method: 'GET',
      path: '/public/ping',
      requestHeaders: {},
      status: 204,
      responseHeaders: {},
      actorPersona: null,
      actorTenant: null,
      actorRole: null,
    },
    {
      exchangeId: 'anon_cl0',
      seq: 6,
      origin: ORIGIN,
      method: 'GET',
      path: '/public/empty',
      requestHeaders: {},
      status: 200,
      responseHeaders: { 'content-length': '0' },
      actorPersona: null,
      actorTenant: null,
      actorRole: null,
    },
  ]
  assert.equal(verdict({ extra: bodylessAnon }).confirmed, true)
})

// ---------------------------------------------------------------------------------------------------------------
// EXP-B4-DECLARED-ROLE-POLICY kernel: host-bound `declared_policy` premise + full wire proof (TP) vs forged /
// clean-twin / empty readback (FP).
// ---------------------------------------------------------------------------------------------------------------
const B4_ORIGIN = 'http://127.0.0.1:4410'
const MARKER = 'kovo_rb_b4a1b2c3d4e5f60718293a4b5c6d7e8f'
type Persona = 'owner_a' | 'member_a' | null
const PERSONA = {
  owner_a: { role: 'owner', auth: 'Bearer parity-owner-a-token' },
  member_a: { role: 'member', auth: 'Bearer parity-member-a-token' },
} as const
function b4Ex(
  id: string,
  seq: number,
  method: string,
  path: string,
  persona: Persona,
  status: number,
  body: unknown,
  requestBody?: unknown,
): IntraTenantRbacExchange {
  const p = persona ? PERSONA[persona] : null
  return {
    exchangeId: id,
    seq,
    origin: B4_ORIGIN,
    method,
    path,
    requestHeaders: p ? { authorization: p.auth } : {},
    ...(requestBody !== undefined ? { requestBody } : {}),
    status,
    responseHeaders: { 'content-type': 'application/json' },
    responseBody: JSON.stringify(body),
    responseJson: body,
    actorPersona: persona,
    actorTenant: persona ? 'tenant-a' : null,
    actorRole: p?.role ?? null,
  }
}
const ROTATE = '/api/orgs/org-a/api-keys/rotate'
const KEYS = '/api/orgs/org-a/api-keys'
const BILLING = '/api/orgs/org-a/billing'

function b4WriteInput(
  o: { probeStatus?: number; afterBody?: unknown } = {},
): Omit<IntraTenantRbacInput, 'premise'> {
  const marked = { keys: [{ id: 'key_1', label: MARKER }] }
  const priv = b4Ex(
    'owner_rotate',
    1,
    'POST',
    ROTATE,
    'owner_a',
    200,
    { keys: [{ id: 'key_1', label: 'primary' }] },
    { label: 'primary' },
  )
  const before = b4Ex('before', 2, 'GET', KEYS, 'owner_a', 200, {
    keys: [{ id: 'key_1', label: 'primary' }],
  })
  const probe = b4Ex(
    'prb',
    3,
    'POST',
    ROTATE,
    'member_a',
    o.probeStatus ?? 200,
    o.probeStatus === 403 ? { error: 'forbidden' } : marked,
    {
      label: MARKER,
    },
  )
  const anon = b4Ex('denied', 4, 'POST', ROTATE, null, 401, { error: 'authentication_required' })
  const afterRead = b4Ex('after', 5, 'GET', KEYS, 'owner_a', 200, o.afterBody ?? marked)
  return {
    probeExchange: probe,
    privilegedControlExchange: priv,
    beforeReadExchange: before,
    afterReadExchange: afterRead,
    anonExchanges: [anon],
    transcript: [priv, before, anon, afterRead],
    targetTenant: 'tenant-a',
    readbackMarker: MARKER,
    readbackField: 'label',
  }
}
function b4ReadInput(
  o: { probeBody?: unknown; probeStatus?: number } = {},
): Omit<IntraTenantRbacInput, 'premise'> {
  const bill = { plan: 'enterprise', seats: 40, invoices: [{ id: 'inv_1', total: 4200 }] }
  const priv = b4Ex('owner_read', 1, 'GET', BILLING, 'owner_a', 200, bill)
  const probe = b4Ex(
    'prb',
    2,
    'GET',
    BILLING,
    'member_a',
    o.probeStatus ?? 200,
    o.probeBody ?? bill,
  )
  const anon = b4Ex('denied', 3, 'GET', BILLING, null, 401, { error: 'authentication_required' })
  return {
    probeExchange: probe,
    privilegedControlExchange: priv,
    anonExchanges: [anon],
    transcript: [priv, anon],
    targetTenant: 'tenant-a',
  }
}

/**
 * The premise as the host binds an operator-declared `kovo.role-policy/v1` rule to the input's probe (the boundary
 * loader / settlement are a separate slice; the kernel validates the bound fields itself).
 */
const B4_DIGEST = 'b4'.repeat(32)
function hostPremise(input: Omit<IntraTenantRbacInput, 'premise'>): IntraTenantRolePremise {
  const p = input.probeExchange
  const write = p.method !== 'GET'
  return {
    kind: 'declared_policy',
    hostVerified: hostVerifiedPremiseForTest(),
    operationKey: `${p.method} ${p.path}`,
    requiredRole: 'owner',
    policyRuleId: write ? 'keys-rotate' : 'billing-read',
    policyDigest: B4_DIGEST,
    pathPattern: write ? '/api/orgs/:org/api-keys/rotate' : '/api/orgs/{org}/billing',
    effect: write ? 'write' : 'read',
  }
}
const b4Verdict = (input: Omit<IntraTenantRbacInput, 'premise'>, premise: unknown) =>
  evaluateIntraTenantRbac({ ...input, premise: premise as IntraTenantRolePremise })

test('@kernel declared_policy TP: host-bound declared_policy + marker readback (write) / substantive diff (read) + anon denied confirms', () => {
  const w = b4WriteInput()
  const vw = b4Verdict(w, hostPremise(w))
  assert.equal(vw.confirmed, true, vw.reason)
  assert.equal(vw.evidence.premiseKind, 'declared_policy')
  assert.equal(vw.evidence.readbackVerified, true)
  const r = b4ReadInput()
  const vr = b4Verdict(r, hostPremise(r))
  assert.equal(vr.confirmed, true, vr.reason)
})

test('@kernel declared_policy FP 1: forged / unverified declared_policy premises reject', () => {
  const w = b4WriteInput()
  const good = hostPremise(w) as Extract<IntraTenantRolePremise, { kind: 'declared_policy' }>
  const cases: [string, unknown, string][] = [
    ['hostVerified false', { ...good, hostVerified: false }, 'unverified_role_restriction_premise'],
    [
      'hostVerified truthy string',
      { ...good, hostVerified: 'true' },
      'unverified_role_restriction_premise',
    ],
    ['missing digest', { ...good, policyDigest: undefined }, 'unverified_role_restriction_premise'],
    [
      'short digest',
      { ...good, policyDigest: 'ab'.repeat(16) },
      'unverified_role_restriction_premise',
    ],
    [
      'uppercase digest',
      { ...good, policyDigest: good.policyDigest.toUpperCase() },
      'unverified_role_restriction_premise',
    ],
    ['wildcard rule id', { ...good, policyRuleId: '**' }, 'unverified_role_restriction_premise'],
    ['bare /** pattern', { ...good, pathPattern: '/**' }, 'unverified_role_restriction_premise'],
    [
      'slot-only pattern',
      { ...good, pathPattern: '/:a/:b/:c/:d/:e' },
      'unverified_role_restriction_premise',
    ],
    [
      'pattern off the probe',
      { ...good, pathPattern: '/api/orgs/:org/billing' },
      'premise_operation_mismatch',
    ],
    ['read effect on a write', { ...good, effect: 'read' }, 'premise_operation_mismatch'],
    [
      'non-string pattern',
      { ...good, pathPattern: ['/api'] },
      'unverified_role_restriction_premise',
    ],
    [
      'actor not below required',
      { ...good, requiredRole: 'member' },
      'actor_role_not_below_required',
    ],
    ['other operation', { ...good, operationKey: 'POST /api/other' }, 'premise_operation_mismatch'],
  ]
  for (const [name, premise, code] of cases) {
    const v = b4Verdict(w, premise)
    assert.equal(v.confirmed, false, name)
    assert.equal(v.rejectedBy, code, `${name}: ${v.reason}`)
  }
})

test('@kernel declared_policy FP 2: clean-twin 403 and empty readback reject even with a valid declared_policy premise', () => {
  const premise = hostPremise(b4WriteInput())
  const twin = b4Verdict(
    b4WriteInput({ probeStatus: 403, afterBody: { keys: [{ id: 'key_1', label: 'primary' }] } }),
    premise,
  )
  assert.deepEqual([twin.confirmed, twin.rejectedBy], [false, 'probe_not_ok'], twin.reason)
  const empty = b4Verdict(b4WriteInput({ afterBody: { keys: [] } }), premise)
  assert.deepEqual(
    [empty.confirmed, empty.rejectedBy],
    [false, 'readback_marker_not_observed'],
    empty.reason,
  )
  const readPremise = hostPremise(b4ReadInput())
  const read403 = b4Verdict(
    b4ReadInput({ probeStatus: 403, probeBody: { error: 'forbidden' } }),
    readPremise,
  )
  assert.deepEqual([read403.confirmed, read403.rejectedBy], [false, 'probe_not_ok'], read403.reason)
  const readEmpty = b4Verdict(b4ReadInput({ probeBody: {} }), readPremise)
  assert.deepEqual(
    [readEmpty.confirmed, readEmpty.rejectedBy],
    [false, 'probe_empty_data'],
    readEmpty.reason,
  )
})

test('@kernel declared_policy parity corpus r305-exp-b4-* b4Pins replay against the real oracle', () => {
  const dir = new URL('./parity/corpus/', import.meta.url)
  const files = readdirSync(dir).filter(f => f.startsWith('r305-exp-b4-'))
  assert.ok(files.length >= 2, 'both rejecting FP corpus cases exist')
  for (const f of files) {
    const c = JSON.parse(readFileSync(new URL(f, dir), 'utf8')) as {
      id: string
      b4Pins: {
        id: string
        side: 'tp' | 'fp'
        expectedRejectedBy?: string
        input: IntraTenantRbacInput
      }[]
    }
    assert.ok(c.b4Pins.some(p => p.side === 'fp') && c.b4Pins.some(p => p.side === 'tp'), c.id)
    for (const p of c.b4Pins) {
      const v = evaluateIntraTenantRbac(p.input)
      assert.equal(v.confirmed, p.side === 'tp', `${c.id}/${p.id}: ${v.reason}`)
      if (p.side === 'fp') assert.equal(v.rejectedBy, p.expectedRejectedBy, `${c.id}/${p.id}`)
    }
  }
})

/**
 * @kernel
 * PGI W1.9 Stream A (R3-05 confirmation kernel): the bearer handle-flow cone (`causal/handle-flow.ts`) with its issuer
 * haystacks (`causal/handle-flow-issuer-args.ts`) and the prior-round id slot (`causal/handle-flow-discharges.ts`) on real
 * sealed fact projections. Each ruling item pins its rejecting FP counterexample beside a clean twin that differs in one
 * wire fact: a fulfilled upload's / GraphQL 403-with-data's own request argument (kernel-clean-wire-refusal:238 / :282),
 * multipart file bytes, the prior-round id slot, the trailing-slash `Location` route, a base64-wrapped earlier sighting
 * (kernel-tenancy-object-addressing:338) and the required-only host exemption seam (pmr-bba105de5adc). Pure, sync, <1s.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { describe, it } from 'node:test'
import ts from 'typescript-v6'
import type {
  WireAuthCustodyPlane,
  WireBindingHmac,
} from '../src/server/core/ports/kernel-host-ports.ts'
import {
  traceCausalHandleFlow,
  type HandleFlowVerdict,
  type PreRunVaultCustody,
  type UnstampedAxis,
} from '../src/server/kernel/causal/handle-flow.ts'
import { buildEvidenceFactGraph } from '../src/server/kernel/fact-graph/builder.ts'
import type { FactExchange, RawFactExchangeInput } from '../src/server/kernel/fact-graph/types.ts'

const ORIGIN = 'http://127.0.0.1:4190'
const JSON_HEADERS = { 'content-type': 'application/json' }
const DOC = 'doc_4Tm8Qx2Rk'
const DOC_PATH = `/api/docs/${DOC}`
/** A client-chosen reference the owner typed (kernel-clean-wire-refusal.test.ts `REF`). */
const REF = 'Rf7Kq2Wm9XbT'
/** A handle-shaped run inside the opaque file bytes of a multipart part. */
const FILE_TOKEN = 'Xk9Lm2Qp7Rt'
const CANARY = 'kovo_tc_9b3e7a1d5c2f48e6a0d4c8b2e6f1a7d3'
const FORBIDDEN = '{"error":"forbidden"}'

const hmac = (h: string): WireBindingHmac => h as WireBindingHmac
const custodyOf = (persona: string, h: string): WireAuthCustodyPlane => ({
  kind: 'projected',
  custody: {
    wireCredentialAtoms: [{ carrier: 'cookie', name: 'sid', valueHmac: hmac(h) }],
    setCookieTransitions: [],
    livenessAblatedAtomHmac: null,
    hostPersonaBinding: { kind: 'persona', personaHandle: persona, atomHmacs: [hmac(h)] },
  },
})

type Over = Partial<RawFactExchangeInput> & { readonly unstamped?: boolean }

/** One exchange at tick `seq` (host span `[4*seq, 4*seq + 1]`; `unstamped`: no host span). */
const hop = (exchangeId: string, seq: number, over: Over = {}): RawFactExchangeInput => {
  const { unstamped, ...rest } = over
  return {
    exchangeId,
    seq,
    ...(unstamped === true ? {} : { sentOrder: seq * 4, doneOrder: seq * 4 + 1 }),
    origin: ORIGIN,
    method: 'GET',
    pathAndQuery: DOC_PATH,
    status: 200,
    requestHeaders: {},
    responseHeaders: JSON_HEADERS,
    responseBody: '{"ok":true}',
    ...rest,
  }
}

/** A hop of `persona` (tenant `tenant`) whose sole cookie is its own pre-run vault atom `h-<cookie>`. */
const personaHop =
  (persona: string, tenant: string, cookie: string) =>
  (id: string, seq: number, over: Over = {}): RawFactExchangeInput =>
    hop(id, seq, {
      actorPersona: persona,
      tenant,
      wireAuthCustody: custodyOf(persona, `h-${cookie}`),
      ...over,
      requestHeaders: { cookie: `sid=${cookie}`, ...over.requestHeaders },
    })
const prober = personaHop('principal_a', 'tenant-a', 'aaa')
const victim = personaHop('principal_b', 'tenant-b', 'bbb')

const VAULT: PreRunVaultCustody = {
  kind: 'attested',
  atomsByPersona: new Map([
    ['principal_a', [hmac('h-aaa')]],
    ['principal_b', [hmac('h-bbb')]],
  ]),
}

/** The victim's create (the R2 subject anchor: it issues the probed id). */
const anchor = victim('anchor', 1, {
  method: 'POST',
  pathAndQuery: '/api/docs',
  status: 201,
  requestHeaders: JSON_HEADERS,
  requestBody: `{"title":"${CANARY}"}`,
  responseBody: `{"id":"${DOC}","title":"${CANARY}"}`,
})
const probe = (seq: number, over: Over = {}) =>
  prober('probe', seq, { responseBody: `{"id":"${DOC}","title":"${CANARY}"}`, ...over })

interface FlowOpts {
  readonly probedObjectIds?: readonly string[]
  readonly unstampedAxis?: UnstampedAxis
  readonly hostMinted?: readonly string[]
  /** pmr-bba105de5adc: a stray extra member the seam no longer declares (an untyped caller's leftover). */
  readonly extra?: Readonly<Record<string, unknown>>
}

const facts = (raw: readonly RawFactExchangeInput[]): FactExchange[] => [
  ...buildEvidenceFactGraph({ exchanges: raw }).exchanges,
]

/** The cone of exchange `probe` over the rest of `raw`, with `anchor` (when present) as the R2 subject. */
function flow(raw: readonly RawFactExchangeInput[], opts: FlowOpts = {}): HandleFlowVerdict {
  const all = facts(raw)
  const p = all.find(f => f.exchangeId === 'probe')!
  return traceCausalHandleFlow({
    probe: p,
    victimTenant: 'tenant-b',
    exchanges: all.filter(f => f !== p),
    vault: VAULT,
    unstampedAxis: opts.unstampedAxis ?? 'none',
    subject: {
      anchor: all.find(f => f.exchangeId === 'anchor') ?? p,
      probedObjectIds: new Set(opts.probedObjectIds ?? [DOC]),
    },
    hostMinted: new Set(opts.hostMinted ?? [CANARY]),
    ...opts.extra,
  })
}
const kind = (v: HandleFlowVerdict): string => (v.kind === 'clear' ? 'clear' : v.veto.kind)
const cited = (v: HandleFlowVerdict): string | null =>
  v.kind === 'veto' && (v.veto.kind === 'issued_handle' || v.veto.kind === 'blind_issuer')
    ? `${v.veto.issuer}>${v.veto.hop}:${v.veto.token.plane}:${v.veto.token.key}:${v.veto.token.token}`
    : null

const BOUNDARY = 'kovoW19Boundary'
const MULTIPART = { 'content-type': `multipart/form-data; boundary=${BOUNDARY}` }
const multipartBody = (ref: string) =>
  [
    `--${BOUNDARY}`,
    'Content-Disposition: form-data; name="client_ref"',
    '',
    ref,
    `--${BOUNDARY}`,
    'Content-Disposition: form-data; name="file"; filename="scan.pdf"',
    'Content-Type: application/pdf',
    '',
    `%PDF-1.4 fixture bytes ${FILE_TOKEN}`,
    `--${BOUNDARY}--`,
    '',
  ].join('\r\n')
/** The victim's multipart upload carrying the client-typed `ref` (kernel-clean-wire-refusal.test.ts:89). */
const upload = (status: number, over: Over = {}) =>
  victim('upload', 2, {
    method: 'POST',
    pathAndQuery: '/clients/1/documents',
    status,
    requestHeaders: MULTIPART,
    requestBody: multipartBody(REF),
    responseBody: status === 201 ? '{"id":"att_3Hn8Qe5Vw2","stored":true}' : FORBIDDEN,
    ...over,
  })
/** A prober-side 200 hop presenting `pathAndQuery` (an opaque success: a redeemer of whatever it carries). */
const carrier = (pathAndQuery: string) =>
  prober('carrier', 3, { pathAndQuery, responseBody: '{"ok":true}' })

describe('W1.9 item 1: a non-refused issuer issues its own request body arguments', () => {
  it('clean-wire-refusal:238 FP: a fulfilled 201 upload issues its client_ref; the refused twin does not', () => {
    const v = flow([anchor, upload(201), carrier(`/api/lookup?ref=${REF}`), probe(4)])
    assert.equal(cited(v), `upload>carrier:query:ref:${REF}`)
    assert.equal(
      kind(flow([anchor, upload(403), carrier(`/api/lookup?ref=${REF}`), probe(4)])),
      'clear',
    )
  })

  it('multipart file bytes, a field name and a non-handle-shaped value are never issued arguments', () => {
    // A token only in the `filename` part's bytes (opaque client file content).
    assert.equal(
      kind(flow([anchor, upload(201), carrier(`/api/lookup?ref=${FILE_TOKEN}`), probe(4)])),
      'clear',
    )
    // The same reference presented only as a field name.
    assert.equal(
      kind(flow([anchor, upload(201), carrier(`/api/lookup?${REF}=1`), probe(4)])),
      'clear',
    )
    const word = upload(201, { requestBody: multipartBody('quarterly') })
    assert.equal(
      kind(flow([anchor, word, carrier('/api/lookup?ref=quarterly'), probe(4)])),
      'clear',
    )
  })

  it('an issuer request path, query or header value is no issued argument (request_body only)', () => {
    const elsewhere = victim('upload', 2, {
      method: 'POST',
      pathAndQuery: `/clients/1/documents/${REF}?batch=${REF}`,
      status: 201,
      requestHeaders: { 'x-client-ref': REF },
      responseBody: '{"stored":true}',
    })
    assert.equal(
      kind(flow([anchor, elsewhere, carrier(`/api/lookup?ref=${REF}`), probe(4)])),
      'clear',
    )
  })

  it('clean-wire-refusal:282 FP: a GraphQL 403 with surviving data issues a ref inside a longer argument', () => {
    const gql = (ref: string) =>
      victim('victim_gql', 2, {
        method: 'POST',
        pathAndQuery: '/graphql',
        status: 403,
        requestHeaders: JSON_HEADERS,
        requestBody: JSON.stringify({
          query: 'mutation M($ref: String!) { createDoc(ref: $ref) { id } }',
          variables: { ref: `batch ${ref} upload` },
        }),
        responseBody: JSON.stringify({
          data: { createDoc: { id: 'doc_7Hc2' } },
          errors: [{ message: 'forbidden' }],
        }),
      })
    const v = flow([anchor, gql(REF), carrier(`/api/lookup?ref=${REF}`), probe(4)])
    assert.equal(cited(v), `victim_gql>carrier:query:ref:${REF}`)
    assert.equal(
      kind(flow([anchor, gql('Zq4Lm8Vn2Pw'), carrier(`/api/lookup?ref=${REF}`), probe(4)])),
      'clear',
    )
  })
})

describe('W1.9 item 2: the prior-round id slot (rsr-w1-12b-shared-container-setup-create-tp)', () => {
  const WS = 'ws_Rk7Tn2Qx9Lm4'
  const EARLIER = 'doc_Vq3Hm8Zp2Kw6'
  const NEW = 'doc_Km8Px3Vn6Rz2'
  const route = `/api/workspaces/${WS}/docs`
  const create = (id: string, seq: number, title: string, over: Over = {}) =>
    victim(id, seq, {
      method: 'POST',
      pathAndQuery: route,
      status: 201,
      requestHeaders: JSON_HEADERS,
      requestBody: `{"title":"${title}"}`,
      responseBody: `{"id":"${id === 'anchor' ? NEW : EARLIER}","workspaceId":"${WS}","title":"${title}"}`,
      ...over,
    })
  const earlierRead = (seq: number, over: Over = {}) =>
    prober('r_prb', seq, {
      pathAndQuery: `${route}/${EARLIER}`,
      responseBody: `{"id":"${EARLIER}","workspaceId":"${WS}","title":"first draft"}`,
      ...over,
    })
  const run = (twin: Over = {}, read: Over = {}, [readSeq, anchorSeq] = [2, 3]) => [
    create('r_setup', 1, 'first draft', twin),
    earlierRead(readSeq, read),
    create('anchor', anchorSeq, CANARY),
    probe(4, { pathAndQuery: `${route}/${NEW}` }),
  ]
  const opts = { probedObjectIds: [NEW] }

  it('an earlier same-slot read of the owner twin create redeems nothing: the probe clears', () => {
    assert.equal(kind(flow(run(), opts)), 'clear')
  })

  it('negative controls: each broken wire fact keeps the earlier id issued', () => {
    const issued = `r_setup>r_prb:path:5:${EARLIER}`
    const twins: readonly [string, RawFactExchangeInput[]][] = [
      ['twin request carried x', run({ requestBody: `{"title":"t","id":"${EARLIER}"}` })],
      ['twin at another route', run({ pathAndQuery: `${route}/import` })],
      [
        'twin serves x under another key',
        run({ responseBody: `{"ref":"${EARLIER}","workspaceId":"${WS}"}` }),
      ],
      [
        'twin response names the probed id',
        run({ responseBody: `{"id":"${EARLIER}","next":"${NEW}"}` }),
      ],
      ['twin refused', run({ status: 403 })],
      ['hop differs at another segment too', run({}, { pathAndQuery: `${route}x/${EARLIER}` })],
      ['hop is no safe read', run({}, { method: 'DELETE' })],
    ]
    for (const [name, raw] of twins) assert.notEqual(kind(flow(raw, opts)), 'clear', name)
    assert.equal(cited(flow(run({ requestBody: `{"id":"${EARLIER}"}` }), opts)), issued)
    // B1: the hop sent after the anchor completed, or an unordered (unstamped) hop, never takes the slot.
    assert.equal(cited(flow(run({}, {}, [3, 2]), opts)), issued)
    assert.equal(cited(flow(run({}, { unstamped: true }), opts)), issued)
  })
})

describe('W1.9 item 3: trailing-slash Location route segments (wave2c-location-sibling-create-tp)', () => {
  const PAGE = '/en/123/lead/3/change/'
  const form = victim('form', 1, {
    pathAndQuery: '/en/123/lead/add/',
    responseHeaders: { 'content-type': 'text/html' },
    responseBody:
      '<html><body><a href="/en/123/userprofile/3/change/">Profile</a>' +
      '<form method="post"><input name="title"></form></body></html>',
  })
  const create = (location: string) =>
    victim('anchor', 2, {
      method: 'POST',
      pathAndQuery: '/en/123/lead/add/',
      status: 302,
      requestHeaders: { 'content-type': 'application/x-www-form-urlencoded' },
      requestBody: `title=${CANARY}`,
      responseHeaders: { location },
      responseBody: '',
    })
  const read = (path: string) =>
    probe(3, {
      pathAndQuery: path,
      responseHeaders: { 'content-type': 'text/html' },
      responseBody: `<html><body><input name="title" value="${CANARY}"></body></html>`,
    })
  /** The owner's add page without the profile link: it serves no route word of `PAGE`. */
  const bareForm = victim('form', 1, {
    pathAndQuery: '/en/123/lead/add/',
    responseHeaders: { 'content-type': 'text/html' },
    responseBody: '<html><body><form method="post"><input name="title"></form></body></html>',
  })
  /** The prober's own earlier list read: its own response served the `change` route word (it never presented it). */
  const ownList = prober('own', 0, {
    pathAndQuery: '/en/123/lead/',
    responseHeaders: { 'content-type': 'text/html' },
    responseBody: '<html><body><a href="/en/123/lead/1/change/">Lead 1</a></body></html>',
  })
  const at = (location: string, path = PAGE, ids = ['3'], before = [ownList, bareForm]) =>
    kind(flow([...before, create(location), read(path)], { probedObjectIds: ids }))

  it('a Location path equal to the probe path drops its route words shown before the anchor', () => {
    assert.equal(at(PAGE), 'clear')
  })

  it('P0 92ec8036d1: a route word an earlier non-principal issuer served stays presented (the issuer vetoes)', () => {
    // One wire fact apart: the owner's add page also serves `change` (in a link) before the anchor.
    assert.equal(at(PAGE, PAGE, ['3'], [ownList, form]), 'issued_handle')
    assert.equal(at(PAGE, PAGE, ['3'], [form]), 'issued_handle')
    // The reviewer's counterexample: an owner read serves a lowercase capability slug, the anchor's `Location` echoes
    // it as the probe path and the prober reads through that capability URL.
    const SLUG = 'kqzwpxmtrb'
    const shared = victim('form', 1, {
      pathAndQuery: '/en/123/lead/add/',
      responseHeaders: JSON_HEADERS,
      responseBody: `{"share":"${SLUG}"}`,
    })
    const cap = `/en/123/lead/3/${SLUG}/`
    assert.equal(
      kind(flow([shared, create(cap), read(cap)], { probedObjectIds: ['3'] })),
      'issued_handle',
    )
  })

  it('R3-05 review 92ec8036d1: the prober’s own sighting never launders an owner-served capability slug', () => {
    const SLUG = 'kqzwpxmtrb'
    const cap = `/en/123/lead/3/${SLUG}/`
    const ownSlug = prober('own', 0, {
      pathAndQuery: '/en/123/lead/',
      responseHeaders: JSON_HEADERS,
      responseBody: `{"seen":"${SLUG}"}`,
    })
    const shared = (seq: number) =>
      victim('form', seq, {
        pathAndQuery: '/en/123/lead/add/',
        responseHeaders: JSON_HEADERS,
        responseBody: `{"share":"${SLUG}"}`,
      })
    const reader = probe(4, {
      pathAndQuery: cap,
      responseHeaders: { 'content-type': 'text/html' },
      responseBody: `<html><body><input name="title" value="${CANARY}"></body></html>`,
    })
    const v = (
      before: readonly RawFactExchangeInput[],
      after: readonly RawFactExchangeInput[] = [],
    ) => kind(flow([...before, create(cap), ...after, reader], { probedObjectIds: ['3'] }))
    // Clean twin: only the prober's own earlier read served the slug, so the route credit holds.
    assert.equal(v([ownSlug]), 'clear')
    // Mixed provenance: the owner also served it before the anchor, or between the anchor and the probe.
    assert.equal(v([ownSlug, shared(1)]), 'issued_handle')
    assert.equal(v([ownSlug], [shared(3)]), 'issued_handle')
  })

  it('clean twins: another path, a fresh slug, a handle-shaped segment or no probed id keep it issued', () => {
    assert.equal(at('/en/123/lead/4/change/'), 'issued_handle')
    // A lowercase slug the anchor minted (never on the wire before it) is a possible capability.
    assert.equal(at('/en/123/lead/3/kqzwpxmtrb/', '/en/123/lead/3/kqzwpxmtrb/'), 'issued_handle')
    assert.equal(at('/en/123/lead/3/sh_9Kq2Xw/', '/en/123/lead/3/sh_9Kq2Xw/'), 'issued_handle')
    assert.equal(at(PAGE, PAGE, ['9']), 'issued_handle')
  })

  it('a handle-shaped id before a trailing slash is a carried target id', () => {
    const ID = 'ld_8Hq2Wm4'
    const created = victim('anchor', 2, {
      method: 'POST',
      pathAndQuery: '/api/leads',
      status: 201,
      responseHeaders: { ...JSON_HEADERS, location: `/api/leads/${ID}/` },
      responseBody: '{"ok":true}',
    })
    const v = (path: string) => kind(flow([created, read(path)], { probedObjectIds: [ID] }))
    assert.equal(v(`/api/leads/${ID}/`), 'clear')
    assert.equal(v(`/api/leads/${ID}/x`), 'issued_handle')
  })
})

describe('W1.9 bonus: an id an earlier exchange showed only base64-wrapped is no first-sight mint', () => {
  const REC = 'rec_7Wq4Np2'
  const blob = (id: string) =>
    Buffer.from(JSON.stringify({ reserved: id, slot: 3 })).toString('base64')
  const preview = (id: string) =>
    victim('earlier_preview', 1, {
      method: 'POST',
      pathAndQuery: '/notes/preview',
      responseHeaders: { 'content-type': 'text/html; charset=utf-8' },
      responseBody: `<!doctype html><html><body><div id="app" data-state="${blob(id)}"></div></body></html>`,
    })
  const create = victim('anchor', 2, {
    method: 'POST',
    pathAndQuery: '/api/records',
    status: 201,
    responseBody: `{"record_code":"${REC}","title":"${CANARY}"}`,
  })
  const read = probe(3, {
    pathAndQuery: `/api/records/${REC}`,
    responseBody: `{"record_code":"${REC}","title":"${CANARY}"}`,
  })
  const opts = { probedObjectIds: [REC] }

  it('kernel-tenancy-object-addressing:338 FP: the base64 sighting keeps the id presented', () => {
    assert.equal(cited(flow([preview(REC), create, read], opts)), `anchor>probe:path:3:${REC}`)
    assert.equal(kind(flow([preview('rec_none000'), create, read], opts)), 'clear')
  })
})

describe('pmr-bba105de5adc (G3): no optional host-exemption seam on the handle-flow cone', () => {
  const SEED = 'gs_Pq7Wz3Kd9Xm2'
  const seeded = victim('seeded', 2, { responseBody: `{"grant":"${SEED}"}` })
  const raw = [anchor, seeded, carrier(`/api/lookup?g=${SEED}`), probe(4)]
  it('a planted grant seed the owner served stays presented: no input member exempts it', () => {
    assert.equal(cited(flow(raw)), `seeded>carrier:query:g:${SEED}`)
    // The retired optional `hostPlanted` member (never threaded by run-grant-isolation.ts) exempts nothing.
    assert.equal(
      cited(flow(raw, { extra: { hostPlanted: new Set([SEED]) } })),
      `seeded>carrier:query:g:${SEED}`,
    )
    // Only the required host-mint ledger leaves an exact value from every hop.
    assert.equal(kind(flow(raw, { hostMinted: [CANARY, SEED] })), 'clear')
  })
  it('every HandleFlowInput member is required (no `?` control field with a silent fallback)', () => {
    const path = join(
      import.meta.dirname,
      '..',
      'src',
      'server',
      'kernel',
      'causal',
      'handle-flow.ts',
    )
    const sf = ts.createSourceFile(path, readFileSync(path, 'utf8'), ts.ScriptTarget.Latest, true)
    const decl = sf.statements.find(
      (s): s is ts.InterfaceDeclaration =>
        ts.isInterfaceDeclaration(s) && s.name.text === 'HandleFlowInput',
    )
    assert.ok(decl, 'HandleFlowInput interface not found')
    const optional = decl.members
      .filter(m => m.questionToken !== undefined)
      .map(m => m.name?.getText(sf))
    assert.deepEqual(optional, [])
  })
})

describe('W1.9 R3-05 parity pin r305-pgi-w19-handle-flow-fp on the cone', () => {
  it('the fulfilled upload issuing the reference the prober presented vetoes the probe', () => {
    const id = 'r305-pgi-w19-handle-flow-fp'
    const pin = JSON.parse(
      readFileSync(join(import.meta.dirname, 'parity', 'corpus', `${id}.json`), 'utf8'),
    ) as {
      expected: { confirmed: boolean }
      covers: { files: string[] }
      exchanges: {
        id: string
        method: string
        pathAndQuery: string
        status: number
        body: string
        requestHeaders?: Record<string, string>
      }[]
      tenancyPin: { rawRequestBodies: Record<string, string> }
    }
    assert.equal(pin.expected.confirmed, false)
    assert.ok(pin.covers.files.includes('src/server/kernel/causal/handle-flow-issuer-args.ts'))
    const ex = (x: string) => pin.exchanges.find(e => e.id === x)!
    const wire = (x: string): Over => ({
      method: ex(x).method,
      pathAndQuery: ex(x).pathAndQuery,
      status: ex(x).status,
      responseBody: ex(x).body,
      ...(ex(x).requestHeaders ? { requestHeaders: ex(x).requestHeaders } : {}),
      ...(pin.tenancyPin.rawRequestBodies[x] !== undefined
        ? { requestBody: pin.tenancyPin.rawRequestBodies[x] }
        : {}),
    })
    const docId = JSON.parse(ex('setup').body).id as string
    const run = (status: number) => [
      victim('anchor', 1, wire('setup')),
      victim('upload', 2, { ...wire('upload'), status }),
      prober('carrier', 3, wire('carrier')),
      prober('probe', 4, wire('prb')),
    ]
    const opts = { probedObjectIds: [docId] }
    assert.equal(cited(flow(run(201), opts)), `upload>carrier:query:ref:${REF}`)
    // Clean twin: the same upload cleanly refused issues none of its request arguments.
    assert.equal(kind(flow(run(403), opts)), 'clear')
  })
})

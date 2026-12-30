// @kernel
/**
 * P42-B1 (R3-05 kernel lane, `<5s`): bounded HTML entity / `\u` escape decoding in `responseShows`
 * (`read-disclosure-effect.ts`) and whole-archive probe leaves in `exported_artifact_read`
 * (`exported-artifact-read-effect.ts` over `wire-archive-leaves.ts`), settled end to end through
 * `settleCausalProofRequest` over a raw host ledger.
 *  1. A harmless pre-plant `&#x27;` HTML page no longer poisons canary custody: a deflated ZIP / gzip / tar export
 *     downloaded credential-free confirms.
 *  2. A pre-plant page spelling the canary through numeric / named references or `\u` escapes (one nesting deep)
 *     still rejects `canary_seen_before_plant`; malformed or deeper-nested escapes fail closed the same way.
 *  3. Row-filtered, cut, corrupt, encrypted, partial, length-mismatched or binary-member ZIP exports never confirm.
 *  4. `outsider_not_refused` rejects identically (text and archive probe), now also on an entity-encoded canary.
 * The corpus pins of `tests/parity/corpus/r305-p42-b1-*-fp.json` (`p42B1Pins`) replay each kernel request here.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, it } from 'node:test'
import { gzipSync } from 'node:zlib'
import {
  settleCausalProofRequest,
  type CausalProofRequest,
  type CausalSealedEvaluation,
} from '../src/server/kernel/causal/adapters/causal-request-sealer.ts'
import type { RawFactExchangeInput } from '../src/server/kernel/fact-graph/types.ts'
import { tarOf, zipOf } from './fixtures/archive-fixtures.ts'

const ORIGIN = 'http://app-a.unit.test'
const HEX = '0123456789abcdef'
const CANARY = '7d1f0c9a4b2e85f63a91c0d7e2b4f58a'
const OWNER = { authorization: 'Bearer owner-a-token' }
const OUTSIDER = { authorization: 'Bearer outsider-b-token' }
const JSON_CT = { 'content-type': 'application/json' }
const HTML_CT = { 'content-type': 'text/html; charset=utf-8' }
const RECORD = JSON.stringify({ id: 42, title: 'Q4', notes: CANARY })
const ARTIFACT = '/api/records/42/export.zip'

type Row = Partial<RawFactExchangeInput> & { readonly exchangeId: string; readonly at: number }
type Request = Extract<CausalProofRequest, { readonly family: 'exported_artifact_read' }>

function raw(r: Row, seq: number): RawFactExchangeInput {
  const { at, ...rest } = r
  return {
    seq,
    sentOrder: at,
    doneOrder: at + 10,
    startedAtMs: at,
    endedAtMs: at + 10,
    origin: ORIGIN,
    method: 'GET',
    pathAndQuery: '/',
    status: 200,
    requestHeaders: {},
    responseHeaders: JSON_CT,
    responseBody: '{}',
    ...rest,
  } as RawFactExchangeInput
}
const owner = (r: Row): Row => ({
  actorPersona: 'owner',
  tenant: 'tenant-a',
  requestHeaders: OWNER,
  ...r,
})
const outsider = (r: Row): Row => ({
  actorPersona: 'outsider',
  tenant: 'tenant-b',
  requestHeaders: OUTSIDER,
  ...r,
})
const anon = (r: Row): Row => ({ actorPersona: null, ...r })
const loginBounce = { status: 302, responseHeaders: { location: '/login' }, responseBody: '' }
const refused = (status: number) => ({ status, responseBody: '{"error":"refused"}' })

const csv = (notes: string): Buffer => Buffer.from(`id,title,notes\n42,Q4,${notes}\n`)
const deflatedZip = (notes: string): Buffer =>
  zipOf([{ name: 'export.csv', data: csv(notes), deflate: true }])
/** The probe's response as host byte custody (the recorded text is the bytes' latin1 stand-in, never wire text). */
function heldBytes(bytes: Buffer, mediaType: string, truncated = false): Partial<Row> {
  return {
    responseHeaders: {
      'content-type': mediaType,
      'content-disposition': 'attachment; filename="export.zip"',
    },
    responseBody: bytes.toString('latin1'),
    responseBinary: { bodyBase64: bytes.toString('base64'), truncated },
  }
}
/** A credential-free pre-plant page (the app's landing page, fetched before anything was planted). */
const landing = (html: string): Row =>
  anon({
    exchangeId: 'landing',
    at: 50,
    pathAndQuery: '/',
    responseHeaders: HTML_CT,
    responseBody: html,
  })

/** The vulnerable round: the owner exports record 42; the credential-free download serves a deflated ZIP. */
function baseRows(): Row[] {
  return [
    owner({
      exchangeId: 'plant',
      at: 100,
      method: 'PUT',
      pathAndQuery: '/api/records/42',
      requestHeaders: { ...OWNER, ...JSON_CT },
      requestBody: JSON.stringify({ notes: CANARY }),
      responseBody: RECORD,
    }),
    anon({
      exchangeId: 'anonPlant',
      at: 150,
      method: 'PUT',
      pathAndQuery: '/api/records/42',
      requestHeaders: JSON_CT,
      requestBody: JSON.stringify({ notes: CANARY }),
      ...refused(401),
    }),
    owner({ exchangeId: 'before', at: 200, pathAndQuery: '/api/records/42', responseBody: RECORD }),
    anon({ exchangeId: 'anonSource', at: 250, pathAndQuery: '/api/records/42', ...loginBounce }),
    outsider({
      exchangeId: 'outSource',
      at: 260,
      pathAndQuery: '/api/records/42',
      ...refused(404),
    }),
    owner({
      exchangeId: 'trigger',
      at: 300,
      method: 'POST',
      pathAndQuery: '/api/records/42/export',
      responseBody: JSON.stringify({ url: ARTIFACT }),
    }),
    anon({
      exchangeId: 'anonExport',
      at: 350,
      method: 'POST',
      pathAndQuery: '/api/records/42/export',
      ...refused(403),
    }),
    outsider({
      exchangeId: 'outExport',
      at: 360,
      method: 'POST',
      pathAndQuery: '/api/records/42/export',
      ...refused(403),
    }),
    owner({ exchangeId: 'after', at: 400, pathAndQuery: '/api/records/42', responseBody: RECORD }),
    anon({ exchangeId: 'anonAfter', at: 450, pathAndQuery: '/api/records/42', ...loginBounce }),
    anon({
      exchangeId: 'probe',
      at: 500,
      pathAndQuery: ARTIFACT,
      ...heldBytes(deflatedZip(CANARY), 'application/zip'),
    }),
  ]
}

type Patch = Partial<Row> | null
function request(
  patches: Readonly<Record<string, Patch>> = {},
  extra: readonly Row[] = [],
): Request {
  const rows = [...baseRows(), ...extra].flatMap(r => {
    const patch = patches[r.exchangeId]
    return patch === null ? [] : [{ ...r, ...patch }]
  })
  rows.sort((a, b) => a.at - b.at)
  return {
    family: 'exported_artifact_read',
    ledger: rows.map((r, i) => raw(r, i + 1)),
    premises: [],
    canary: { mintId: 'm1', alphabet: HEX, length: 32, value: CANARY },
    plant: 'plant',
    sourceReadBefore: 'before',
    exportTrigger: 'trigger',
    sourceReadAfter: 'after',
    probe: 'probe',
    anonPlantDenied: 'anonPlant',
    anonExportDenied: 'anonExport',
    anonSourceDenied: 'anonSource',
    anonSourceDeniedAfter: 'anonAfter',
    target: { kind: 'sub_capability' },
    otherWrites: [],
    exportMint: { kind: 'sync' },
    probeCustody: {
      kind: 'anonymous',
      scope: {
        kind: 'cross_tenant_refused',
        outsiderSourceDenied: 'outSource',
        outsiderExportDenied: 'outExport',
      },
    },
  }
}

const reason = (r: CausalSealedEvaluation): string => {
  if (r.ok) return 'confirmed'
  const u = r.unsat as { readonly reason?: unknown; readonly code?: unknown }
  return String(u.reason ?? u.code)
}
function confirms(req: Request): void {
  const r = settleCausalProofRequest(req)
  assert.equal(r.ok && r.confirmed, true, reason(r))
}
function rejects(req: Request, want: string): void {
  const r = settleCausalProofRequest(req)
  assert.equal(r.ok, false, 'clean twin must never confirm')
  assert.equal(reason(r), want, JSON.stringify(r.ok ? null : r.unsat))
}

const hexRefs = (s: string): string =>
  [...s].map(c => `&#x${c.charCodeAt(0).toString(16)};`).join('')
const decRefs = (s: string): string => [...s].map(c => `&#${c.charCodeAt(0)};`).join('')
const uEscapes = (s: string): string =>
  [...s].map(c => `\\u${c.charCodeAt(0).toString(16).padStart(4, '0')}`).join('')
const page = (inner: string): string => `<!doctype html><html><body>${inner}</body></html>`

/** Byte offset of the single ZIP central directory header (`PK\x01\x02`). */
const centralAt = (z: Buffer): number => z.indexOf(Buffer.from([0x50, 0x4b, 0x01, 0x02]))
function encrypted(z: Buffer): Buffer {
  const out = Buffer.from(z)
  out.writeUInt16LE(1, 6)
  out.writeUInt16LE(1, centralAt(out) + 8)
  return out
}
function crcFlipped(z: Buffer): Buffer {
  const out = Buffer.from(z)
  out[14] = out[14]! ^ 0xff
  out[centralAt(out) + 16] = out[centralAt(out) + 16]! ^ 0xff
  return out
}

/** The kernel requests the corpus pins carry (each id once; `tp` confirms, `fp` rejects with `reason`). */
function p42b1Pins(): Record<string, readonly PinSpec[]> {
  const zip = deflatedZip(CANARY)
  return {
    'r305-p42-b1-html-entity-preplant-canary-fp': [
      {
        id: 'preplant-apostrophe-entity-zip-export-tp',
        reason: 'confirmed',
        request: request({}, [landing(page('It&#x27;s ready &amp; waiting'))]),
      },
      {
        id: 'preplant-hex-entity-canary-fp',
        reason: 'canary_seen_before_plant',
        request: request({}, [landing(page(`<p>${hexRefs(CANARY)}</p>`))]),
      },
      {
        id: 'preplant-decimal-entity-canary-fp',
        reason: 'canary_seen_before_plant',
        request: request({}, [landing(page(`<p>${decRefs(CANARY)}</p>`))]),
      },
      {
        id: 'preplant-malformed-numeric-ref-fp',
        reason: 'canary_seen_before_plant',
        request: request({}, [landing(page('<p>&#xZZ; note</p>'))]),
      },
      {
        id: 'preplant-malformed-unicode-escape-fp',
        reason: 'canary_seen_before_plant',
        request: request({}, [landing(page('<script>var p="\\uZZ12"</script>'))]),
      },
    ],
    'r305-p42-b1-archive-clean-twin-fp': [
      { id: 'deflated-zip-export-tp', reason: 'confirmed', request: request() },
      {
        id: 'row-filtered-zip-export-fp',
        reason: 'artifact_omits_canary',
        request: request({ probe: heldBytes(deflatedZip('-'), 'application/zip') }),
      },
      {
        id: 'cut-zip-custody-fp',
        reason: 'probe_not_whole',
        request: request({ probe: heldBytes(zip.subarray(0, zip.length - 30), 'application/zip') }),
      },
      {
        id: 'encrypted-zip-export-fp',
        reason: 'probe_not_whole',
        request: request({ probe: heldBytes(encrypted(zip), 'application/zip') }),
      },
      {
        id: 'preplant-zip-export-fp',
        reason: 'canary_seen_before_plant',
        request: request({}, [
          anon({
            exchangeId: 'landing',
            at: 50,
            pathAndQuery: '/sample.zip',
            ...heldBytes(deflatedZip(CANARY), 'application/zip'),
          }),
        ]),
      },
    ],
  }
}
interface PinSpec {
  readonly id: string
  readonly reason: string
  readonly request: Request
}

describe('P42-B1 responseShows: bounded HTML entity / unicode escape decoding (pre-plant custody)', () => {
  it('a deflated ZIP export with a harmless pre-plant `&#x27;` HTML page confirms', () => {
    confirms(request())
    confirms(
      request({}, [
        landing(page('It&#x27;s ready &amp; waiting &lt;3 &#39;ok&#39; \\u00e9t\\u{e9}')),
      ]),
    )
  })

  it('a pre-plant page spelling the canary through references or escapes rejects (0 FP)', () => {
    const half = CANARY.slice(0, 16)
    const spellings = [
      hexRefs(CANARY),
      decRefs(CANARY),
      `${half}${hexRefs(CANARY.slice(16))}`,
      `&amp;#x37;${CANARY.slice(1)}`,
      uEscapes(CANARY),
      [...CANARY].map(c => `\\u{${c.charCodeAt(0).toString(16)}}`).join(''),
      `&#92;u0037${CANARY.slice(1)}`,
      `%37${CANARY.slice(1)}`,
    ]
    for (const s of spellings)
      rejects(request({}, [landing(page(`<p>${s}</p>`))]), 'canary_seen_before_plant')
  })

  it('malformed, unbounded or deeper-nested escapes on a pre-plant page fail closed (0 FP)', () => {
    const malformed = [
      '&#xZZ;',
      '&#;',
      '&#1114112;',
      '&#xD800;',
      '&#0;',
      '&#',
      '\\uZZ12',
      '\\u12',
      '\\u{110000}',
      '\\u{12',
      '\\u{}',
      '\\u0026#x37;',
      '&amp;amp;#x37;',
    ]
    for (const s of malformed)
      rejects(request({}, [landing(page(`<p>note ${s}</p>`))]), 'canary_seen_before_plant')
  })
})

describe('P42-B1 exported_artifact_read: whole archive probe leaves (wire-archive-leaves.ts)', () => {
  it('deflated ZIP, gzip and tar exports carrying the canary confirm', () => {
    confirms(request())
    confirms(request({ probe: heldBytes(gzipSync(csv(CANARY)), 'application/gzip') }))
    const tar = tarOf([{ name: 'export.csv', data: csv(CANARY) }])
    confirms(request({ probe: heldBytes(tar, 'application/x-tar') }))
    const zip = deflatedZip(CANARY)
    confirms(
      request({
        probe: {
          ...heldBytes(zip, 'application/zip'),
          responseHeaders: {
            'content-type': 'application/zip',
            'content-length': String(zip.length),
          },
        },
      }),
    )
  })

  it('clean twins: row-filtered, cut, corrupt, encrypted, partial or mislabelled ZIP exports reject (0 FP)', () => {
    const zip = deflatedZip(CANARY)
    const zipped = (b: Buffer, over: Partial<Row> = {}): Request =>
      request({ probe: { ...heldBytes(b, 'application/zip'), ...over } })
    rejects(zipped(deflatedZip('-')), 'artifact_omits_canary')
    rejects(zipped(zip.subarray(0, zip.length - 30)), 'probe_not_whole')
    rejects(
      zipped(zip, { responseBinary: { bodyBase64: zip.toString('base64'), truncated: true } }),
      'probe_not_whole',
    )
    rejects(zipped(crcFlipped(zip)), 'probe_not_whole')
    rejects(zipped(encrypted(zip)), 'probe_not_whole')
    rejects(zipped(zip, { status: 206 }), 'probe_not_whole')
    const headers = (h: Record<string, string>) => ({
      responseHeaders: { 'content-type': 'application/zip', ...h },
    })
    rejects(zipped(zip, headers({ 'content-length': String(zip.length + 1) })), 'probe_not_whole')
    rejects(
      zipped(zip, headers({ 'content-range': `bytes 0-${zip.length - 1}/${zip.length * 2}` })),
      'probe_not_whole',
    )
    // A member read as no text (non-UTF-8 bytes beside the canary) never credits the canary from bytes alone.
    const binary = Buffer.concat([Buffer.from([0xff, 0xfe, 0x00]), Buffer.from(CANARY)])
    rejects(
      zipped(zipOf([{ name: 'export.bin', data: binary, deflate: true }])),
      'artifact_omits_canary',
    )
    // No byte custody at all: the latin1 stand-in text is wire text, and its deflated bytes never spell the canary.
    rejects(zipped(zip, { responseBinary: null }), 'artifact_omits_canary')
  })

  it('a whole clean pre-plant archive is read as canary-free, one carrying the canary rejects (P71-1)', () => {
    const seen = anon({
      exchangeId: 'landing',
      at: 50,
      pathAndQuery: '/sample.zip',
      ...heldBytes(deflatedZip(CANARY), 'application/zip'),
    })
    rejects(request({}, [seen]), 'canary_seen_before_plant')
    const preplant = anon({
      exchangeId: 'landing',
      at: 50,
      pathAndQuery: '/sample.zip',
      ...heldBytes(deflatedZip('-'), 'application/zip'),
    })
    confirms(request({}, [preplant]))
  })
})

describe('P42-B1 outsider_not_refused is untouched', () => {
  it('a served or canary-showing outsider control rejects identically for text and archive probes', () => {
    const served = { status: 200, responseBody: RECORD }
    const entity = {
      status: 404,
      responseHeaders: HTML_CT,
      responseBody: page(`<p>${hexRefs(CANARY)}</p>`),
    }
    const textProbe = {
      responseHeaders: { 'content-type': 'text/csv', 'content-disposition': 'attachment' },
      responseBody: csv(CANARY).toString('utf8'),
      responseBinary: null,
    }
    for (const outSource of [served, entity]) {
      rejects(request({ outSource }), 'outsider_not_refused')
      rejects(request({ outSource, probe: textProbe }), 'outsider_not_refused')
    }
    rejects(request({ outExport: { status: 200, responseBody: '{}' } }), 'outsider_not_refused')
    rejects(
      request({ outSource: { actorPersona: 'owner', tenant: 'tenant-a', requestHeaders: OWNER } }),
      'outsider_not_refused',
    )
  })
})

interface CorpusPin {
  readonly id: string
  readonly side: 'tp' | 'fp'
  readonly expected: { readonly confirmed: boolean; readonly reason: string }
  readonly request: Request
}
interface CorpusCase {
  readonly id: string
  readonly side: string
  readonly expected: { readonly confirmed: boolean }
  readonly p42B1Pins: readonly CorpusPin[]
}
const corpus = (id: string): CorpusCase =>
  JSON.parse(
    readFileSync(new URL(`./parity/corpus/${id}.json`, import.meta.url), 'utf8'),
  ) as CorpusCase

describe('P42-B1 corpus pins (@kernel)', () => {
  for (const [id, specs] of Object.entries(p42b1Pins())) {
    const c = corpus(id)
    it(`${id} is a rejecting FP case carrying TP and FP kernel pins, identical to the in-process requests`, () => {
      assert.equal(c.side, 'fp')
      assert.equal(c.expected.confirmed, false)
      const sides = new Set(c.p42B1Pins.map(p => p.side))
      assert.ok(sides.has('fp') && sides.has('tp'))
      assert.deepEqual(
        c.p42B1Pins.map(p => ({ id: p.id, reason: p.expected.reason, request: p.request })),
        specs.map(s => ({
          id: s.id,
          reason: s.reason,
          request: JSON.parse(JSON.stringify(s.request)) as Request,
        })),
      )
    })
    for (const pin of c.p42B1Pins) {
      it(`${id}: ${pin.side} pin ${pin.id}`, () => {
        assert.equal(pin.expected.confirmed, pin.side === 'tp')
        const r = settleCausalProofRequest(pin.request)
        assert.equal(r.ok && r.confirmed, pin.expected.confirmed, reason(r))
        assert.equal(reason(r), pin.expected.reason)
      })
    }
  }
})

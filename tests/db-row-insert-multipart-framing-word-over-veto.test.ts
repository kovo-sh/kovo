/**
 * recall-391dd78a2c / pmr-9c9abd4a8814 (@kernel): the header names every multipart part must spell (`Content-Disposition`,
 * `Content-Type`, `Content-Transfer-Encoding`) are MIME grammar, never a token a principal was handed. An anonymous
 * multipart upload still confirms after a signed-out response that names them (a CORS header list, an HTML meta tag),
 * and a handed-out token on any plane of the multipart body its sender chose still rejects (`db_row_insert_arm_unfit`).
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'

import {
  computeDbSnapshotDigest,
  signHostDbRowSnapshotFact,
  type DbRowObservation,
} from '../src/server/host-db-snapshot-log.ts'
import {
  settleCausalProofRequest,
  type CausalProofRequest,
} from '../src/server/kernel/causal/adapters/causal-request-sealer.ts'
import type { evaluateDbRowInsertStage } from '../src/server/kernel/causal/db-row-insert-stage.ts'
import type { RawFactExchangeInput } from '../src/server/kernel/fact-graph/types.ts'
import { buildEvidenceFactGraph } from '../src/server/kernel/index.ts'
import { principalPlanesOf } from '../src/server/kernel/support/principal-planes.ts'

type Request = Extract<CausalProofRequest, { readonly family: 'missing_authentication' }>
type Row = Partial<RawFactExchangeInput> & { readonly exchangeId: string; readonly at: number }
type Rejected = Extract<ReturnType<typeof evaluateDbRowInsertStage>, { readonly confirmed: false }>
interface Upload {
  readonly requestHeaders: Record<string, string>
  readonly requestBody: string
}

const UNFIT: Rejected['reasonCode'] = 'db_row_insert_arm_unfit'
const JSON_CT = { 'content-type': 'application/json' }
const [SEED, AUTH, ANON] = ['c41d8e02f7a95b3e6d10', 'f3a9c27e5b1d4e08a6c2', 'b7e4d19c2a6f3058e1d9']
const TOKEN = '9d4f1c7a2e8b6035f1a4'
const LIBRARY = '/api/v1/media/library'
const UPLOADS = '/api/v1/media/uploads'
const library = (...names: string[]) => JSON.stringify({ items: names.map(stored => ({ stored })) })
const refusal = { status: 401, responseBody: '{"error":"unauthenticated"}' }

// ---- multipart wire ----

const DISPOSITION = 'Content-Disposition: form-data; name="file"; filename="a.bin"'
const FILE_HEADERS = [
  DISPOSITION,
  'Content-Type: application/pdf',
  'Content-Transfer-Encoding: binary',
]
const part = (headers: readonly string[], body = 'PK\u0003\u0004') =>
  `${headers.join('\r\n')}\r\n\r\n${body}`
const FILE = part(FILE_HEADERS)
const field = (name: string, value: string) =>
  part([`Content-Disposition: form-data; name="${name}"`], value)

interface Framing {
  readonly boundary?: string
  readonly preamble?: string
  readonly epilogue?: string
}
const wire = (
  parts: readonly string[],
  { boundary = 'xYzB', preamble = '', epilogue = '' }: Framing,
) =>
  `${preamble}${parts.map(p => `--${boundary}\r\n${p}\r\n`).join('')}--${boundary}--\r\n${epilogue}`
const multipart = (parts: readonly string[], framing: Framing = {}): Upload => ({
  requestHeaders: { 'content-type': `multipart/form-data; boundary=${framing.boundary ?? 'xYzB'}` },
  requestBody: wire(parts, framing),
})
const PLAIN = multipart([FILE])

// ---- the round ----

function bracket(): Extract<Request['mutation'], { readonly kind: 'create' }>['bracket'] {
  const row = (pk: string, spelling: string): DbRowObservation => ({
    table: 'media',
    pk,
    presence: 'present',
    owner: { kind: 'no_owner_fk' },
    cells: [{ column: 'name', valueClass: 'text', value: { kind: 'text', spelling } }],
  })
  const seed = [row('1', SEED)]
  const auth = [...seed, row('2', AUTH)]
  const done = [...auth, row('3', ANON)]
  const read = (slot: string, at: number, rows: DbRowObservation[]) =>
    signHostDbRowSnapshotFact(
      {
        snapshotId: `epoch-1:${slot}`,
        epochId: 'epoch-1',
        span: { startOrder: at, endOrder: at + 3 },
        catalogDigest: 'c'.repeat(64),
        tables: ['media'],
        capture: {
          kind: 'complete',
          rows,
          rowCount: rows.length,
          digest: computeDbSnapshotDigest(rows),
        },
      },
      'multipart-framing-signing-key',
    )
  return {
    kind: 'db_row_insert',
    sWarm0: read('sWarm0', 100, seed),
    sWarm1: read('sWarm1', 130, seed),
    s0PreControl: read('s0PreControl', 140, seed),
    s1PostControl: read('s1PostControl', 170, auth),
    s2PostNeg: read('s2PostNeg', 200, auth),
    s3PostProbe: read('s3PostProbe', 230, done),
    s4Persist: read('s4Persist', 240, done),
    anonSafeGetExchangeId: 'anonSafeGet',
    negControlExchangeId: 'negControl',
    originQuiesce: {
      kind: 'broker_origin_quiesced',
      uncertainEpoch: false,
      foreignMutationsInWindow: 0,
      ownMutatingExchanges: 2,
      epochDelta: 2,
      windowStartOrder: 90,
      windowEndOrder: 260,
    },
  }
}

/** The vulnerable round whose anonymous probe sends `probe`; `extra`: earlier signed-out exchanges. */
function request(probe: Upload, extra: readonly Row[]): Request {
  const by = (persona: string | null, r: Row): Row => ({
    actorPersona: persona,
    ...(persona === null ? {} : { tenant: persona === 'outsider' ? 'tenant-b' : 'tenant-a' }),
    ...r,
    requestHeaders: {
      ...r.requestHeaders,
      ...(persona === null ? {} : { authorization: `Bearer ${persona}-session` }),
    },
  })
  const post = { method: 'POST', requestHeaders: JSON_CT }
  const folder = { ...post, pathAndQuery: '/api/v1/media/folders', requestBody: '{"name":"in"}' }
  const upload = { method: 'POST', pathAndQuery: UPLOADS, status: 201 }
  const listed = { pathAndQuery: LIBRARY }
  const ledger = [
    by('owner', { exchangeId: 'ownerBefore', at: 50, ...listed, responseBody: library(SEED) }),
    by(null, { exchangeId: 'guard', at: 60, ...folder, ...refusal }),
    by('owner', { exchangeId: 'guardServed', at: 70, ...folder, status: 201 }),
    by(null, { exchangeId: 'anonSafeGet', at: 110, pathAndQuery: '/api/v1/status' }),
    by('member', { exchangeId: 'authControl', at: 150, ...upload, ...PLAIN }),
    by(null, { exchangeId: 'negControl', at: 180, ...post, pathAndQuery: UPLOADS, ...refusal }),
    by(null, { exchangeId: 'probe', at: 210, ...upload, ...probe }),
    by('owner', {
      exchangeId: 'ownerAfter',
      at: 300,
      ...listed,
      responseBody: library(SEED, AUTH, ANON),
    }),
    by(null, { exchangeId: 'anonReadback', at: 320, ...listed, ...refusal }),
    by('outsider', { exchangeId: 'outsiderReadback', at: 330, ...listed, ...refusal, status: 403 }),
    ...extra.map(r => by(null, r)),
  ]
    .sort((a, b) => a.at - b.at)
    .map(({ at, ...r }, seq) => ({
      seq,
      sentOrder: at,
      doneOrder: at + 5,
      startedAtMs: at,
      endedAtMs: at + 5,
      origin: 'http://app-a.unit.test',
      method: 'GET',
      pathAndQuery: '/',
      status: 200,
      responseHeaders: JSON_CT,
      responseBody: '{"ok":true}',
      ...r,
    })) as RawFactExchangeInput[]
  return {
    family: 'missing_authentication',
    ledger,
    premises: [],
    probe: 'probe',
    control: {
      kind: 'anon_read_denied',
      anonRead: 'anonReadback',
      outsiderRead: 'outsiderReadback',
    },
    mutation: {
      kind: 'create',
      create: 'authControl',
      bracket: bracket(),
      ownerBefore: 'ownerBefore',
      ownerAfter: 'ownerAfter',
      ownerAuthAfter: 'ownerAfter',
      siblingGuard: 'guard',
      siblingGuardServed: 'guardServed',
    },
  }
}

function reason(probe: Upload, ...extra: Row[]): string {
  const e = settleCausalProofRequest(request(probe, extra))
  if (e.confirmed) return 'confirmed'
  const unsat: unknown = 'unsat' in e ? e.unsat : null
  return unsat !== null && typeof unsat === 'object' && 'reason' in unsat
    ? String(unsat.reason)
    : e.rejectCode
}

/** A signed-out page or preflight served before the probe. */
const page = (over: Partial<Row>): Row => ({
  exchangeId: 'page',
  at: 20,
  pathAndQuery: '/welcome',
  ...over,
})
const CORS_ALLOW = page({
  method: 'OPTIONS',
  pathAndQuery: UPLOADS,
  status: 204,
  responseHeaders: {
    'access-control-allow-headers': 'Content-Type, Content-Disposition, Content-Transfer-Encoding',
  },
  responseBody: '',
})
const CORS_EXPOSE = page({
  responseHeaders: { ...JSON_CT, 'access-control-expose-headers': 'Content-Disposition' },
})
const HTML_META = page({
  responseHeaders: { 'content-type': 'text/html' },
  responseBody: '<meta http-equiv="Content-Type" content="text/html; charset=utf-8">',
})

/** A credential-free signup that issues `TOKEN`. */
const issued: Row = {
  exchangeId: 'enrol',
  at: 20,
  method: 'POST',
  pathAndQuery: '/api/v1/devices/enrol',
  requestHeaders: JSON_CT,
  requestBody: '{"code":"K7Q2"}',
  status: 201,
  responseBody: JSON.stringify({ access_token: TOKEN }),
}
/** A credential-free registration of the key its caller chose, never echoed. */
const registered: Row = {
  ...issued,
  requestBody: JSON.stringify({ device_key: TOKEN }),
  responseBody: '{"ok":true}',
}

/** `probe` rejects once `TOKEN` was handed out, and only for that reason: the same upload confirms without it. */
function vetoedByToken(probe: Upload, label: string, handed: readonly Row[] = [issued]): void {
  assert.equal(reason(probe), 'confirmed', `${label}: nothing handed out`)
  for (const x of handed) assert.equal(reason(probe, x), UNFIT, label)
}

describe('db_row_insert: multipart framing header names are no handed-out token (@kernel)', () => {
  for (const [label, seen] of [
    ['Access-Control-Allow-Headers', CORS_ALLOW],
    ['Access-Control-Expose-Headers', CORS_EXPOSE],
    ['an HTML http-equiv meta tag', HTML_META],
  ] as const)
    it(`TP: an anonymous multipart upload confirms after a signed-out response with ${label}`, () => {
      assert.equal(reason(PLAIN, seen), 'confirmed')
      const lower = FILE_HEADERS.map(h => h.replace(/^[^:]+/, n => n.toLowerCase()))
      assert.equal(reason(multipart([part(lower)]), seen), 'confirmed', 'lower-case names')
    })

  it('TP: a token handed out but never presented still confirms', () => {
    assert.equal(reason(PLAIN, issued), 'confirmed')
    assert.equal(reason(PLAIN, registered), 'confirmed')
  })
})

describe('db_row_insert: a handed-out token on any multipart plane still rejects (@kernel)', () => {
  it('FP 1: an issued enrolment token in a form field', () => {
    vetoedByToken(multipart([field('access_token', TOKEN), FILE]), 'field value')
    vetoedByToken(multipart([field(TOKEN, 'x'), FILE]), 'field name')
    vetoedByToken(multipart([field('meta', `{"k":"\\u0039${TOKEN.slice(1)}"}`), FILE]), 'JSON part')
  })

  it('FP 2: a caller-chosen key registered first, in a form field', () => {
    vetoedByToken(multipart([field('device_key', TOKEN), FILE]), 'field value', [registered])
  })

  it('FP 3: either one percent-encoded in a field or filename', () => {
    const encoded = `%39${TOKEN.slice(1)}`
    const named = part([`Content-Disposition: form-data; name="file"; filename="${encoded}"`])
    vetoedByToken(multipart([field('k', encoded), FILE]), 'field', [issued, registered])
    vetoedByToken(multipart([named]), 'filename', [issued, registered])
  })

  it('FP 4: in a custom, folded or malformed per-part header', () => {
    for (const line of [
      `X-Upload-Token: ${TOKEN}`,
      `Authorization: Bearer ${TOKEN}`,
      `X-Note: a\r\n ${TOKEN}`,
      `Content-Type : ${TOKEN}`,
      `${TOKEN}: a`,
      TOKEN,
    ])
      vetoedByToken(multipart([part([DISPOSITION, line])]), line)
  })

  it('FP 5: in an RFC 5987 filename* beside a plain filename', () => {
    vetoedByToken(multipart([part([`${DISPOSITION}; filename*=UTF-8''${TOKEN}`])]), 'filename*')
  })

  it('FP 6: in a Content-Disposition extension parameter', () => {
    vetoedByToken(multipart([part([`${DISPOSITION}; token="${TOKEN}"`])]), 'extension parameter')
    // The part decoder drops an empty-key parameter and unescapes the field name; the raw line keeps both.
    vetoedByToken(multipart([part([`${DISPOSITION}; =${TOKEN}`])]), 'empty-key parameter')
    vetoedByToken(multipart([field(`x\\${TOKEN}`, 'a'), FILE]), 'quoted-pair field name')
  })

  it('FP 7: in the value of a framing header', () => {
    for (const line of [
      `Content-Type: application/octet-stream; token=${TOKEN}`,
      `Content-Transfer-Encoding: ${TOKEN}`,
      `content-type:${TOKEN}`,
    ])
      vetoedByToken(multipart([part([DISPOSITION, line])]), line)
  })

  it('FP 8: in the preamble, epilogue or boundary', () => {
    vetoedByToken(multipart([FILE], { preamble: `${TOKEN}\r\n` }), 'preamble')
    vetoedByToken(multipart([FILE], { epilogue: TOKEN }), 'epilogue')
    vetoedByToken(multipart([FILE], { boundary: TOKEN }), 'boundary')
  })

  it('FP 9: a body its one declared boundary does not frame is read raw and whole', () => {
    const { requestHeaders, requestBody } = multipart([field('access_token', TOKEN), FILE])
    const ct = requestHeaders['content-type']!
    const unframed: Readonly<Record<string, Upload>> = {
      'no Content-Type': { requestHeaders: {}, requestBody },
      'no boundary parameter': {
        requestHeaders: { 'content-type': 'multipart/form-data' },
        requestBody,
      },
      'folded Content-Type': {
        requestHeaders: { 'content-type': ct.replace('; ', ';\r\n ') },
        requestBody,
      },
      'no close delimiter': { requestHeaders, requestBody: requestBody.replace('--xYzB--', '') },
      'another boundary': {
        requestHeaders: { 'content-type': 'multipart/form-data; boundary=other' },
        requestBody,
      },
    }
    for (const [label, probe] of Object.entries(unframed)) {
      vetoedByToken(probe, label)
      // The raw reading keeps the framing names too: nothing is subtracted from an envelope the kernel cannot frame.
      assert.equal(reason(probe, HTML_META), UNFIT, `${label}: raw`)
    }
  })

  it('FP 9: a repeated Content-Type never seals, and its body is read raw and whole', () => {
    const { requestHeaders, requestBody } = multipart([field('access_token', TOKEN), FILE])
    const ct = requestHeaders['content-type']!
    const repeated = { 'content-type': ct, 'Content-Type': ct }
    assert.equal(reason({ requestHeaders: repeated, requestBody }, issued), 'ledger_unsealed')
    const [fact] = buildEvidenceFactGraph({
      exchanges: request({ requestHeaders, requestBody }, []).ledger.filter(
        x => x.exchangeId === 'probe',
      ),
      mintedCanaries: [],
    }).exchanges
    assert.ok(fact)
    const senderBody = (headers: Record<string, string>) => {
      const r = principalPlanesOf({ ...fact, requestHeaders: headers }).request
      return r.kind === 'sealed' ? r.senderBody : null
    }
    assert.deepEqual(senderBody(repeated), [requestBody])
    assert.ok(!senderBody(requestHeaders)!.some(s => s.includes('Content-')), 'one Content-Type')
  })

  it('FP 10: in a JSON or urlencoded body', () => {
    const form = { 'content-type': 'application/x-www-form-urlencoded' }
    vetoedByToken({ requestHeaders: JSON_CT, requestBody: `{"k":"${TOKEN}"}` }, 'json')
    vetoedByToken({ requestHeaders: form, requestBody: `k=${TOKEN}&file=PK` }, 'form')
  })

  it('FP: a framing word the sender put in a value or a non-framing line is no framing name', () => {
    vetoedByToken(multipart([field('note', 'Content-Type'), FILE]), 'field value', [HTML_META])
    vetoedByToken(multipart([part([DISPOSITION, 'X-Of: Content-Type'])]), 'header', [HTML_META])
  })
})

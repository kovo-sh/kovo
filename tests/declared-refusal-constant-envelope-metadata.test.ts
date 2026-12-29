// @kernel @fixes recall-fa4600a30f
/**
 * Many apps wrap every reply, served or refused, in one envelope with constant metadata (an API version, the request
 * path, a locale). An anonymous 200 that declares its own failure and repeats only the path its caller requested serves no
 * record. Any other repeated constant may be the record, and the veto stands even when a 401 for another page repeats it.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { buildEvidenceFactGraph } from '../src/server/kernel/fact-graph/builder.ts'
import { hasPublicAccessVeto } from '../src/server/kernel/fact-graph/predicates.ts'
import type { RawFactExchangeInput } from '../src/server/kernel/fact-graph/types.ts'

const RECORD = { plan: 'enterprise', seats: 40, contact: 'finance desk' }
const REFUSED = { success: false, error: 'UNAUTHORIZED' }
const PATH = '/api/admin/billing'

function read(seq: number, who: string | null, path: string, body: object): RawFactExchangeInput {
  return {
    exchangeId: `x${seq}`,
    seq,
    origin: 'http://127.0.0.1:4412',
    method: 'GET',
    pathAndQuery: path,
    actorPersona: who,
    tenant: who === null ? null : 'org-a',
    status: 200,
    requestHeaders: who === null ? {} : { cookie: `sid=${who}` },
    attestedAuthHeaders: who === null ? [] : ['cookie'],
    responseHeaders: { 'content-type': 'application/json' },
    responseBody: JSON.stringify(body),
    responseJson: body,
  }
}
/** A 401 for another page, in the envelope of the app. */
const refusal = (envelope: object): RawFactExchangeInput => ({
  ...read(3, null, '/api/admin/users', { ...REFUSED, ...envelope }),
  status: 401,
})
/** The veto on alice's read of the record after one anonymous reply `body` at `path`. */
function vetoOf(
  body: object,
  path = `${PATH}?soft=1`,
  record: object = RECORD,
  others: readonly RawFactExchangeInput[] = [],
): string | null {
  const exchanges = [read(1, null, path, body), read(2, 'alice', PATH, record), ...others]
  const v = hasPublicAccessVeto(buildEvidenceFactGraph({ exchanges }), {
    probeExchangeId: 'x2',
  })
  return v.ok ? null : v.rejectedBy
}

/** The envelope of one app: the same `meta` around the record it serves and around its refusal. */
const envelopeVeto = (meta: object, others = [refusal(meta)]) =>
  vetoOf(
    { ...REFUSED, data: null, ...meta },
    undefined,
    { success: true, data: RECORD, ...meta },
    others,
  )

test('TP twin: a refusal that repeats only the request path of the envelope is no public sighting', () => {
  assert.equal(envelopeVeto({ meta: { path: PATH } }), null)
})

for (const [name, meta] of Object.entries({
  'an API version': { meta: { apiVersion: 'v1' } },
  'a locale': { meta: { locale: 'en' } },
  'a version at the root': { version: 'v1' },
}))
  test(`accepted limit: a refusal that repeats ${name} keeps the veto, whatever a 401 repeats`, () => {
    assert.equal(envelopeVeto(meta), 'public_access_veto')
  })

test('accepted limit: with no 401 or 403 in the round, repeated metadata may be the record', () => {
  assert.equal(envelopeVeto({ meta: { apiVersion: 'v1' } }, []), 'public_access_veto')
})

test('clean twin: a refusal that repeats the envelope and the record keeps the veto', () => {
  const meta = { meta: { apiVersion: 'v1', path: PATH } }
  const served = { success: true, data: RECORD, ...meta }
  for (const data of [RECORD, { plan: RECORD.plan }])
    assert.equal(
      vetoOf({ ...REFUSED, data, ...meta }, undefined, served, [refusal(meta)]),
      'public_access_veto',
    )
})

test('clean twin: what the 401 for the very same page shows too is public, not envelope', () => {
  for (const shown of [{ billing: RECORD }, { preview: { plan: RECORD.plan } }, RECORD]) {
    const body = { ...REFUSED, ...shown }
    const own = { ...read(3, null, PATH, body), status: 401 }
    assert.equal(
      vetoOf(body, undefined, RECORD, [own]),
      'public_access_veto',
      JSON.stringify(shown),
    )
  }
})

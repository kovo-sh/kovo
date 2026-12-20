// @kernel @fixes c60-dcd72edc4a
/**
 * QA P0 c60-dcd72edc4a: `hydrateCryptoScope` credited a thin (bare-ack) replay with `persistedImpact` from a bare
 * bracketing baseline delta on the readback route. That delta is no proof the replay persisted anything when another
 * actor wrote the same object inside the baseline..readback window, or when the replay carries no host timestamp
 * (no host order between the replay and the readback). The crypto-scope readback must use the sole readback
 * persistence predicate `isBoundReadbackDelta`, like the sibling parser-cache and ledger call sites.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { signHostRecord, type HostTranscriptEntry } from '../src/server/composite-receipt.ts'
import { hydrateV8OracleInput } from '../src/server/v8-oracle-hydrate.ts'

const ORIGIN = 'https://app.example.test'
const SIGNING_KEY = 'c60-dcd72edc4a-crypto-scope-foreign-writer-key-0123'

interface Persona {
  handle: string
  tenant: string
}
const MEMBER_A: Persona = { handle: 'member_a', tenant: 'org-a' }
const MEMBER_B: Persona = { handle: 'member_b', tenant: 'org-b' }

function entry(
  exchangeId: string,
  method: string,
  pathAndQuery: string,
  status: number,
  arm: 'control' | 'probe',
  json: unknown,
  timestampMs: number | null,
  who: Persona = MEMBER_A,
): HostTranscriptEntry {
  const base: HostTranscriptEntry = {
    exchangeId,
    origin: ORIGIN,
    ...(timestampMs === null ? {} : { timestampMs }),
    actorPersona: who.handle,
    actorTenant: who.tenant,
    step: {
      id: exchangeId,
      arm,
      method,
      route: pathAndQuery.split('?')[0]!,
      pathAndQuery,
      status,
      actor: {
        handle: who.handle,
        role: 'member',
        tenant: who.tenant,
        auth: 'bearer',
        sameSite: null,
      },
      json,
      body: JSON.stringify(json),
    },
  }
  return { ...base, hostSignature: signHostRecord(base, SIGNING_KEY) }
}

const CONTENT = '/api/v1/files/f-b9/content'
const baseline = entry(
  'rb-pre',
  'GET',
  CONTENT,
  200,
  'probe',
  { fileId: 'f-b9', body: 'Before' },
  1_050,
)
const issued = entry(
  'iss',
  'POST',
  '/api/v1/files/f-a1/share-link',
  200,
  'probe',
  {
    fileId: 'f-a1',
    tenantId: 'org-a',
    signedUrl: '/api/v1/files/f-a1/content?sig=validsig01',
  },
  1_100,
)
const tampered = entry(
  'ctl',
  'POST',
  `${CONTENT}?sig=badsig01`,
  403,
  'control',
  { error: 'invalid_signature' },
  1_200,
)
const replayAt = (ts: number | null) =>
  entry('rep', 'POST', `${CONTENT}?sig=validsig01`, 200, 'probe', { message: 'Accepted' }, ts)
const readback = entry(
  'rb-post',
  'GET',
  CONTENT,
  200,
  'probe',
  { fileId: 'f-b9', body: 'After' },
  1_400,
)

function hydrate(entries: readonly HostTranscriptEntry[]) {
  return hydrateV8OracleInput(
    'cryptographic_scope_replay',
    { tamperedSignatureControl: 'ctl', sourceValidIssuance: 'iss', replayedAcceptance: 'rep' },
    { entriesById: new Map(entries.map(e => [e.exchangeId, e])) },
    'test-fallback-sig',
    {
      preChainControlExchangeIds: ['ctl'],
      termHopExchangeIds: ['rep'],
      postChainReadbackExchangeIds: ['rb-post'],
      verifiedPostMutationReadbackId: 'rb-post',
    },
  )
}

describe('c60-dcd72edc4a: crypto-scope thin-replay readback must be a sole-writer bound delta', () => {
  test('clean twin: sole-writer, host-ordered replay with a bracketing baseline delta keeps persistedImpact', () => {
    const out = hydrate([baseline, issued, tampered, replayAt(1_300), readback])
    assert.equal(out.persistedImpact, true)
  })

  test('FP: another actor writes the same object inside the baseline..readback window -> no persistedImpact', () => {
    const foreign = entry(
      'foreign',
      'PUT',
      CONTENT,
      200,
      'probe',
      { fileId: 'f-b9', body: 'After' },
      1_350,
      MEMBER_B,
    )
    const out = hydrate([baseline, issued, tampered, replayAt(1_300), foreign, readback])
    assert.equal(out.persistedImpact, undefined, 'the foreign write owns the readback delta')
  })

  test('FP: a foreign write answered 5xx in the window may still persist -> no persistedImpact', () => {
    const foreign = entry(
      'foreign',
      'PUT',
      CONTENT,
      503,
      'probe',
      { error: 'unavailable' },
      1_250,
      MEMBER_B,
    )
    const out = hydrate([baseline, issued, tampered, replayAt(1_300), foreign, readback])
    assert.equal(out.persistedImpact, undefined)
  })

  test('FP: an untimestamped thin replay has no host order against the readback -> no persistedImpact', () => {
    const out = hydrate([baseline, issued, tampered, replayAt(null), readback])
    assert.equal(out.persistedImpact, undefined)
  })

  test('FP: a replay host-ordered after the readback never persisted into it -> no persistedImpact', () => {
    const out = hydrate([baseline, issued, tampered, replayAt(1_500), readback])
    assert.equal(out.persistedImpact, undefined)
  })
})

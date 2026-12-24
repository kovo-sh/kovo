// @kernel @fixes c60-dcd72edc4a
/**
 * c60-dcd72edc4a (QA 9263c4c18): a thin `cryptographic_scope_replay` acceptance credits `persistedImpact` from a
 * post-chain readback only through `isBoundReadbackDelta` (BH38): the readback strictly follows the replay in host
 * order and the replay is the sole bound writer from the credited baseline through the readback. A foreign persona's
 * write inside that window owns the delta, and an untimestamped thin replay has no host order to bind.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { signHostRecord, type HostTranscriptEntry } from '../src/server/composite-receipt.ts'
import { hydrateV8OracleInput, type HydratableEntry } from '../src/server/v8-oracle-hydrate.ts'

const SIG = 'host-sig-0123456789abcdef'
const FILE = '/api/v1/files/f-b9'
type Actor = HydratableEntry['step']['actor']
const MEMBER_A: Actor = {
  handle: 'member_a',
  role: 'member',
  tenant: 'org-a',
  auth: 'bearer',
}
const MEMBER_B: Actor = { ...MEMBER_A, handle: 'member_b', tenant: 'org-b' }

const entry = (
  id: string,
  seq: number,
  method: string,
  pq: string,
  status: number,
  json: unknown,
  o: { actor?: Actor; untimed?: boolean; arm?: 'control' | 'probe' } = {},
): HydratableEntry => {
  const actor = o.actor ?? MEMBER_A
  return {
    exchangeId: id,
    seq,
    ...(o.untimed ? {} : { timestampMs: 1000 + seq * 100 }),
    actorPersona: actor.handle,
    hostSignature: SIG,
    step: {
      id,
      arm: o.arm ?? 'probe',
      method,
      pathAndQuery: pq,
      route: pq.split('?')[0],
      status,
      json,
      body: JSON.stringify(json),
      actor,
      requestHeaders: {},
    } as HydratableEntry['step'],
  } as HydratableEntry
}

function hydrate(opts: { foreignWriter: boolean; untimedReplay?: boolean }) {
  const es: HydratableEntry[] = [
    entry('issue', 1, 'POST', '/api/v1/files/f-a1/share-link', 200, {
      fileId: 'f-a1',
      signedUrl: '/api/v1/files/f-a1/content?sig=validsig0001',
    }),
    entry('baseline', 2, 'GET', FILE, 200, { id: 'f-b9', title: 'Q3 plan', version: 1 }),
    entry(
      'ctl',
      3,
      'POST',
      `${FILE}?sig=tamperedsig01`,
      403,
      { error: 'invalid_signature' },
      { arm: 'control' },
    ),
    entry(
      'replay',
      4,
      'POST',
      `${FILE}?sig=validsig0001`,
      200,
      { message: 'Accepted' },
      { untimed: opts.untimedReplay },
    ),
    ...(opts.foreignWriter
      ? [
          entry(
            'foreign',
            5,
            'PATCH',
            FILE,
            200,
            { id: 'f-b9', title: 'Q3 plan v2' },
            { actor: MEMBER_B },
          ),
        ]
      : []),
    entry('readback', 6, 'GET', FILE, 200, { id: 'f-b9', title: 'Q3 plan v2', version: 2 }),
  ]
  return hydrateV8OracleInput(
    'cryptographic_scope_replay',
    { tamperedSignatureControl: 'ctl', sourceValidIssuance: 'issue', replayedAcceptance: 'replay' },
    { entriesById: new Map(es.map(e => [e.exchangeId, e])) },
    SIG,
    {
      preChainControlExchangeIds: ['ctl'],
      termHopExchangeIds: ['replay'],
      postChainReadbackExchangeIds: ['readback'],
    },
  )
}

test('@kernel c60-dcd72edc4a FP pin: a foreign persona write inside the baseline..readback window owns the delta', () => {
  assert.equal(hydrate({ foreignWriter: true }).persistedImpact, undefined)
})

test('@kernel c60-dcd72edc4a FP pin: an untimestamped thin replay has no host order to bind the readback delta', () => {
  assert.equal(hydrate({ foreignWriter: false, untimedReplay: true }).persistedImpact, undefined)
})

test('@kernel c60-dcd72edc4a clean twin: the replay as sole writer in host order still credits persisted impact', () => {
  assert.equal(hydrate({ foreignWriter: false }).persistedImpact, true)
})

// Signed host-record twins: the same contract over `signHostRecord`-attested entries, plus the 5xx foreign writer
// (a failed status may still have persisted) and a replay host-ordered after the readback.
const ORIGIN = 'https://app.example.test'
const SIGNING_KEY = 'c60-dcd72edc4a-crypto-scope-foreign-writer-key-0123'

interface Persona {
  handle: string
  tenant: string
}
const PERSONA_A: Persona = { handle: 'member_a', tenant: 'org-a' }
const PERSONA_B: Persona = { handle: 'member_b', tenant: 'org-b' }

function signedEntry(
  exchangeId: string,
  method: string,
  pathAndQuery: string,
  status: number,
  arm: 'control' | 'probe',
  json: unknown,
  timestampMs: number | null,
  who: Persona = PERSONA_A,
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
      requestHeaders: {},
    },
  }
  return { ...base, hostSignature: signHostRecord(base, SIGNING_KEY) }
}

const CONTENT = '/api/v1/files/f-b9/content'
const baseline = signedEntry(
  'rb-pre',
  'GET',
  CONTENT,
  200,
  'probe',
  { fileId: 'f-b9', body: 'Before' },
  1_050,
)
const issued = signedEntry(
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
const tampered = signedEntry(
  'ctl',
  'POST',
  `${CONTENT}?sig=badsig01`,
  403,
  'control',
  { error: 'invalid_signature' },
  1_200,
)
const replayAt = (ts: number | null) =>
  signedEntry('rep', 'POST', `${CONTENT}?sig=validsig01`, 200, 'probe', { message: 'Accepted' }, ts)
const readback = signedEntry(
  'rb-post',
  'GET',
  CONTENT,
  200,
  'probe',
  { fileId: 'f-b9', body: 'After' },
  1_400,
)

function hydrateSigned(entries: readonly HostTranscriptEntry[]) {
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
    const out = hydrateSigned([baseline, issued, tampered, replayAt(1_300), readback])
    assert.equal(out.persistedImpact, true)
  })

  test('FP: another actor writes the same object inside the baseline..readback window -> no persistedImpact', () => {
    const foreign = signedEntry(
      'foreign',
      'PUT',
      CONTENT,
      200,
      'probe',
      { fileId: 'f-b9', body: 'After' },
      1_350,
      PERSONA_B,
    )
    const out = hydrateSigned([baseline, issued, tampered, replayAt(1_300), foreign, readback])
    assert.equal(out.persistedImpact, undefined, 'the foreign write owns the readback delta')
  })

  test('FP: a foreign write answered 5xx in the window may still persist -> no persistedImpact', () => {
    const foreign = signedEntry(
      'foreign',
      'PUT',
      CONTENT,
      503,
      'probe',
      { error: 'unavailable' },
      1_250,
      PERSONA_B,
    )
    const out = hydrateSigned([baseline, issued, tampered, replayAt(1_300), foreign, readback])
    assert.equal(out.persistedImpact, undefined)
  })

  test('FP: an untimestamped thin replay has no host order against the readback -> no persistedImpact', () => {
    const out = hydrateSigned([baseline, issued, tampered, replayAt(null), readback])
    assert.equal(out.persistedImpact, undefined)
  })

  test('FP: a replay host-ordered after the readback never persisted into it -> no persistedImpact', () => {
    const out = hydrateSigned([baseline, issued, tampered, replayAt(1_500), readback])
    assert.equal(out.persistedImpact, undefined)
  })
})

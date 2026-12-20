// @kernel @fixes c60-dcd72edc4a
/**
 * c60-dcd72edc4a (QA 9263c4c18): a thin `cryptographic_scope_replay` acceptance credits `persistedImpact` from a
 * post-chain readback only through `isBoundReadbackDelta` (BH38): the readback strictly follows the replay in host
 * order and the replay is the sole bound writer from the credited baseline through the readback. A foreign persona's
 * write inside that window owns the delta, and an untimestamped thin replay has no host order to bind.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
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

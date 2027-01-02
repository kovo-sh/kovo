/**
 * @kernel
 * A refused write or delete that "took effect anyway" credits only while the effect HOLDS on every later read by the same
 * peer. A read whose query repeats a key (`?include=a&include=b`) or carries a second `?` has no single decoded reading,
 * so its object binding is undecidable, never a contradiction: a byte-identical re-read of that target must still count.
 * The single-reading spelling of each round is the control. Synthetic app only.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, test } from 'node:test'
import type { RawFactExchangeInput } from '../src/server/kernel/fact-graph/types.ts'
import {
  evaluateSameTenantRefusedThenDone,
  type RefusedThenDoneInput,
} from '../src/server/kernel/oracles/same-tenant-refused-then-done.ts'
import { hostVerifiedPremiseForTest } from './helpers/host-verified-premise.ts'

type Raw = Omit<RawFactExchangeInput, 'exchangeId' | 'seq'>
const SINGLE = '?include=author'
const AMBIGUOUS = [
  '?include=author&include=tags',
  '?created=gte.2026-01-01&created=lt.2027-01-01',
  '?include=author?v=2',
]
const DROPPED = 'readback_marker_not_observed'

const CANARY = 'kovo-mut-7f3a9c2e51d4b8a6'
const NOTE = '/notes/n-1'
const JSON_TYPE = { 'content-type': 'application/json' }
const ex = (who: string, method: string, path: string, status: number, body: unknown): Raw => ({
  origin: 'http://127.0.0.1:4520',
  method,
  pathAndQuery: path,
  actorPersona: who,
  tenant: 'org-a',
  role: 'member',
  status,
  requestHeaders: { cookie: `sid=${who}` },
  attestedAuthHeaders: ['cookie'],
  responseHeaders: JSON_TYPE,
  responseBody: JSON.stringify(body),
  responseJson: body,
})
const read = (query: string, title: string): Raw =>
  ex('owner', 'GET', `${NOTE}${query}`, 200, { id: 'n-1', title })
const refusedPatch = (): Raw => ({
  ...ex('mia', 'PATCH', NOTE, 403, { error: 'forbidden' }),
  requestHeaders: { cookie: 'sid=mia', ...JSON_TYPE },
  requestJson: { title: CANARY },
  requestBody: JSON.stringify({ title: CANARY }),
})

function canaryVerdict(query: string, laterTitles: readonly string[]): string | null {
  const ids = ['d', 'r', 'rb']
  const round = [refusedPatch(), refusedPatch(), read(query, CANARY)]
  const v = evaluateSameTenantRefusedThenDone({
    transcript: [...round, ...laterTitles.map(t => read(query, t))].map((x, i) => ({
      ...x,
      exchangeId: ids[i] ?? `later-${i}`,
      seq: i + 1,
    })),
    deniedId: 'd',
    replayId: 'r',
    effect: { kind: 'canary_readback', canary: CANARY, readbackId: 'rb' },
    quiesce: {
      hostVerified: hostVerifiedPremiseForTest(),
      transcriptComplete: true,
      fromSeq: 0,
      toSeq: 99,
    },
  })
  return v.confirmed ? null : v.rejectedBy
}

const file = './parity/corpus/r305-rtd-removal-lent-sibling-views-01d8535fd414-fp.json'
const { refusedThenDonePins } = JSON.parse(
  readFileSync(new URL(file, import.meta.url), 'utf8'),
) as { readonly refusedThenDonePins: readonly { id: string; input: RefusedThenDoneInput }[] }
/** The recorded true positive: `p2` served the target, `after` is its cited `404`. */
const REMOVAL = refusedThenDonePins.find(p => p.id === 'tp-reader-own-sibling-views')!.input

/** The recorded removal with every read (target and sibling alike) under `query`, then `later` copies of the named arms. */
function removalVerdict(query: string, later: readonly ('p2' | 'after')[]): string | null {
  const round = REMOVAL.transcript.map(x =>
    x.method === 'GET' ? { ...x, pathAndQuery: `${x.pathAndQuery}${query}` } : x,
  )
  const tail = later.map((id, i) => ({
    ...round.find(x => x.exchangeId === id)!,
    exchangeId: `later-${i}`,
    seq: 11 + i,
  }))
  const v = evaluateSameTenantRefusedThenDone({ ...REMOVAL, transcript: [...round, ...tail] })
  return v.confirmed ? null : v.rejectedBy
}

describe('a refused write shown once on a target without a single query reading', () => {
  for (const query of [SINGLE, ...AMBIGUOUS]) {
    test(`TP: the canary still shows on the identical re-read of ${query}`, () => {
      assert.equal(canaryVerdict(query, []), null)
      assert.equal(canaryVerdict(query, [CANARY]), null)
    })
    test(`FP: the identical re-read of ${query} dropped the canary`, () => {
      assert.equal(canaryVerdict(query, ['old']), DROPPED)
    })
  }
})

describe('a refused delete read gone once on a target without a single query reading', () => {
  for (const query of [SINGLE, ...AMBIGUOUS]) {
    test(`TP: the object stays gone on the identical re-read of ${query}`, () => {
      assert.equal(removalVerdict(query, []), null)
      assert.equal(removalVerdict(query, ['after']), null)
    })
    test(`FP: the identical re-read of ${query} serves the object again`, () => {
      assert.equal(removalVerdict(query, ['p2']), DROPPED)
    })
  }
})

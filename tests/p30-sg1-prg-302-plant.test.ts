/**
 * @kernel
 * P30 SG1 (R3-05): a sealed Post-Redirect-Get `302` / `303` write plant lands a host-minted canary exactly like a
 * served `2xx` write, in BOTH `exported_artifact_read` and `read_disclosure` `secret_mint`, only when ALL FOUR hold:
 * (1) the sealed fold is a non-auth-sink `302` / `303` (never `301` / `307` / `308`); (2) the write names ONE created
 * `Location` (`exchangeNamesCreatedLocation`); (3) the ONE sealed wire `Location` is same-origin and resolves to it;
 * (4) a post-plant read witnesses the minted value that no read sealed before the plant showed. The positive PRG twins
 * confirm; every clean twin rejects. The exported-artifact pins live in `tests/parity/corpus/r305-p30-sg1-*-fp.json`
 * (`prgPlantPins`, each beside its confirming twin); `isEmptyCollectionRead` stays untouched.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, it } from 'node:test'
import {
  settleCausalProofRequest,
  type CausalProofRequest,
  type CausalSealedEvaluation,
} from '../src/server/kernel/causal/adapters/causal-request-sealer.ts'
import {
  evaluateReadDisclosureEffect,
  type ReadDisclosureEffectResult,
} from '../src/server/kernel/causal/effects/read-disclosure-effect.ts'
import { sealLiveEvidenceView } from '../src/server/kernel/evidence-view/seal.ts'
import { buildEvidenceFactGraph } from '../src/server/kernel/fact-graph/builder.ts'
import type { RawFactExchangeInput } from '../src/server/kernel/fact-graph/types.ts'
import { projectFactEvidence } from '../src/server/kernel/support/typed-outcome.ts'

type Request = Extract<CausalProofRequest, { readonly family: 'exported_artifact_read' }>
interface PrgPin {
  readonly id: string
  readonly side: 'tp' | 'fp'
  readonly expected: { readonly confirmed: boolean; readonly reason: string }
  readonly request: Request
}
interface Corpus {
  readonly id: string
  readonly side: string
  readonly expected: { readonly confirmed: boolean }
  readonly prgPlantPins: readonly PrgPin[]
}

const reason = (r: CausalSealedEvaluation): string => {
  if (r.ok) return 'confirmed'
  const u = r.unsat as { readonly reason?: unknown; readonly code?: unknown }
  return String(u.reason ?? u.code)
}
const corpus = (id: string): Corpus =>
  JSON.parse(readFileSync(new URL(`./parity/corpus/${id}.json`, import.meta.url), 'utf8')) as Corpus

const CASES = [
  'r305-p30-sg1-prg-302-auth-sink-fp',
  'r305-p30-sg1-prg-302-cross-origin-location-fp',
  'r305-p30-sg1-prg-301-307-308-fp',
  'r305-p30-sg1-prg-302-no-persistence-fp',
] as const

for (const id of CASES) {
  const c = corpus(id)
  describe(`${id}: exported_artifact_read PRG plant pins (@kernel)`, () => {
    it('is a rejecting FP corpus case carrying confirming PRG twins and rejecting pins', () => {
      assert.equal(c.id, id)
      assert.equal(c.side, 'fp')
      assert.equal(c.expected.confirmed, false)
      const tp = c.prgPlantPins.filter(p => p.side === 'tp').map(p => p.request.ledger[0]!.status)
      assert.deepEqual(tp.sort(), [302, 303], 'one confirming 302 and one 303 twin')
      assert.ok(c.prgPlantPins.some(p => p.side === 'fp'))
    })
    for (const pin of c.prgPlantPins) {
      it(`${pin.side} ${pin.id}`, () => {
        assert.equal(pin.expected.confirmed, pin.side === 'tp')
        const r = settleCausalProofRequest(pin.request)
        assert.equal(r.ok && r.confirmed, pin.expected.confirmed, reason(r))
        assert.equal(reason(r), pin.expected.reason, JSON.stringify(r.ok ? null : r.unsat))
      })
    }
  })
}

// ------------------------------------------------------------------------- read_disclosure secret_mint (in-process)
const ORIGIN = 'https://app.example.test'
const HEX = '0123456789abcdef'
const SECRET = '9f3c1a7e5b0d42c8e6a1f07b3d9c5e24'
const NOTE = '/notes/n-1'
const JSON_HDR = { 'content-type': 'application/json' }
type Raw = Omit<RawFactExchangeInput, 'exchangeId' | 'seq'>

const plane = (who: string | null): Record<string, string> => ({
  accept: 'application/json',
  ...(who === null ? {} : { cookie: `sid=${who}` }),
})
const read = (who: string | null, status: number, body: unknown): Raw => ({
  method: 'GET',
  pathAndQuery: `${NOTE}/preview`,
  requestHeaders: plane(who),
  status,
  responseHeaders: JSON_HDR,
  responseBody: JSON.stringify(body),
})
/** The owner's form write of the secret, answered by a bodyless redirect (`location: null`: no header at all). */
const prgWrite = (status: number, location: string | null): Raw => ({
  method: 'POST',
  pathAndQuery: `${NOTE}/edit`,
  requestHeaders: { ...plane('owner'), 'content-type': 'application/x-www-form-urlencoded' },
  requestBody: `memo=${SECRET}`,
  status,
  responseHeaders: location === null ? {} : { location },
  responseBody: '',
})
const SHOWN = { id: 'n-1', title: 't', memo: SECRET }
const HIDDEN = { id: 'n-1', title: 't' }

function secretRound(
  plant: Raw,
  o: { readonly before?: unknown; readonly after?: unknown } = {},
): ReadDisclosureEffectResult {
  const raws = [
    read('viewer', 200, o.before ?? HIDDEN),
    plant,
    read('viewer', 200, o.after ?? SHOWN),
    read(null, 401, { error: 'login' }),
  ]
  const exchanges = raws.map((r, i) => ({
    origin: ORIGIN,
    ...r,
    exchangeId: `ex-${i + 1}`,
    seq: i + 1,
  }))
  const facts = buildEvidenceFactGraph({ exchanges }).exchanges
  const p = projectFactEvidence(facts, sealLiveEvidenceView)
  assert.ok(p)
  const [lowBefore, planted, exposure, anonControl] = facts.map(f => {
    const a = p.arm(f)
    assert.ok(a)
    return a
  })
  return evaluateReadDisclosureEffect(p, exposure!, {
    kind: 'secret_mint',
    mint: { mintId: 's-1', alphabet: HEX, length: SECRET.length, value: SECRET },
    plant: planted!,
    viewerBaseline: { kind: 'observed', arm: lowBefore! },
    exposure: exposure!,
    fieldPath: [{ kind: 'key', key: 'memo' }],
    anonControl: anonControl!,
    otherWrites: [],
  })
}
function rejectsWith(r: ReadDisclosureEffectResult, want: string): void {
  assert.equal(r.ok, false, 'clean twin must never confirm')
  if (r.ok) return
  const u = r.unsat as { readonly reason?: unknown; readonly code?: unknown }
  assert.equal(String(u.reason ?? u.code), want, JSON.stringify(r.unsat))
}

describe('read_disclosure secret_mint: sealed PRG write plant (@kernel)', () => {
  for (const status of [302, 303]) {
    it(`TP: a persisted PRG ${status} plant to a same-origin Location confirms`, () => {
      const r = secretRound(prgWrite(status, NOTE))
      assert.equal(r.ok, true, JSON.stringify(r))
    })
  }
  it('TP: an absolute same-origin Location confirms', () => {
    assert.equal(secretRound(prgWrite(302, `${ORIGIN}${NOTE}`)).ok, true)
  })
  it('Pin 1: an auth-sink 302 / 303 plant rejects', () => {
    rejectsWith(secretRound(prgWrite(302, '/login')), 'plant_not_served_write')
    rejectsWith(secretRound(prgWrite(303, '/login')), 'plant_not_served_write')
  })
  it('Pin 2: a cross-origin, folded multi-Location or absent Location rejects', () => {
    for (const location of [
      'https://other.example.test/notes/n-1',
      '//other.example.test/notes/n-1',
      '/notes/n-1, /notes/n-2',
      null,
    ])
      rejectsWith(secretRound(prgWrite(302, location)), 'plant_not_served_write')
  })
  it('Pin 3: a 301 / 307 / 308 plant rejects', () => {
    for (const status of [301, 307, 308])
      rejectsWith(secretRound(prgWrite(status, NOTE)), 'plant_not_served_write')
  })
  it('Pin 4: a PRG plant without post-plant persistence, or already shown before it, rejects', () => {
    rejectsWith(secretRound(prgWrite(302, NOTE), { after: HIDDEN }), 'exposure_unread')
    rejectsWith(secretRound(prgWrite(302, NOTE), { before: SHOWN }), 'secret_in_baseline')
  })
})

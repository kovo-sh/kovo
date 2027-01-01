/**
 * CO-T3 (`CYBER-OPUS-VERIFIED-TRACKS` D2): a cited request's `otherWrites` is only a floor. For
 * `sensitive_disclosure`, `jwt_oauth_bypass` and `temporal_revocation` the id-addressed sealer
 * (`causal-request-sealer.ts` -> `ledger-write-floor.ts`) unions the cited write group with every unnamed poisoning
 * exchange of the sealed ledger, so a write the caller never listed can no longer sit unseen between a control and
 * its probe, or inside an effect window.
 *
 * Registry-driven, zero internal mocks: every confirming `causalSealerPins` TP of the three families is
 * auto-discovered from `tests/parity/corpus/*.json` and settled through the real facade (`kernel.evaluateCausalProof`).
 * Each pin is re-stamped on a sparse host order (`seq` / `sentOrder` / `doneOrder` x4, order-preserving) so one
 * exchange fits strictly between the probe and the exchange recorded before it, then:
 *  - clean twin: the re-stamped round still confirms (the re-stamp itself never moves a verdict);
 *  - unlisted write: a served, cookie-less, same-origin `POST` the request never cites rejects, its miss citing it;
 *  - refused write: a clean `401` refusal of the same write (it mutated nothing and minted no credential) is not an
 *    intrusion, so the round still confirms (the floor buys no recall loss on refused hops).
 * Plus the `count-dose.ts` width floor (`hi - lo >= 2`): a 1-bit two-point draw never discharges, a 3-wide one does.
 */
import assert from 'node:assert/strict'
import { readdirSync, readFileSync } from 'node:fs'
import { join } from 'node:path'
import { describe, it } from 'node:test'
import { createKernel, type CausalProofRequest } from '../../src/server/kernel/index.ts'

type Family = 'sensitive_disclosure' | 'jwt_oauth_bypass' | 'temporal_revocation'
type FamilyRequest = Extract<CausalProofRequest, { readonly family: Family }>
type LedgerRow = FamilyRequest['ledger'][number]
interface Pin {
  readonly file: string
  readonly id: string
  readonly request: FamilyRequest
}

const FAMILIES: readonly Family[] = [
  'sensitive_disclosure',
  'jwt_oauth_bypass',
  'temporal_revocation',
]
const isFamily = (f: unknown): f is Family => FAMILIES.some(x => x === f)
/** The probe arm the family's boundary and effect windows close on. */
const probeOf = (r: FamilyRequest): string => {
  switch (r.family) {
    case 'sensitive_disclosure':
      return r.boundary.probe
    case 'jwt_oauth_bypass':
      return r.probe
    case 'temporal_revocation':
      return r.postRevokeReplay
  }
}

const CORPUS = join(import.meta.dirname, '..', 'parity', 'corpus')
const pins: readonly Pin[] = readdirSync(CORPUS)
  .filter(f => f.endsWith('.json'))
  .flatMap(file => {
    const doc: unknown = JSON.parse(readFileSync(join(CORPUS, file), 'utf8'))
    const raw = (doc as { readonly causalSealerPins?: unknown }).causalSealerPins
    if (!Array.isArray(raw)) return []
    return raw.flatMap(
      (p: { id: string; request: FamilyRequest; expected: { confirmed: unknown } }) =>
        isFamily(p.request?.family) && p.expected?.confirmed === true
          ? [{ file, id: p.id, request: p.request }]
          : [],
    )
  })

const kernel = createKernel()
const INJECTED = 'ex-unlisted-write'
const SPREAD = 4
const spread = (n: number | null | undefined) => (typeof n === 'number' ? n * SPREAD : n)

/** The pin on a sparse, order-preserving host order (every stamp x4). */
function restamp(r: FamilyRequest): FamilyRequest {
  const ledger = r.ledger.map(x => ({
    ...x,
    seq: x.seq * SPREAD,
    ...('sentOrder' in x ? { sentOrder: spread(x.sentOrder) } : {}),
    ...('doneOrder' in x ? { doneOrder: spread(x.doneOrder) } : {}),
  }))
  return { ...r, ledger } as FamilyRequest
}

/** The re-stamped pin plus one never-cited write strictly before its probe (after the exchange before the probe). */
function withUnlistedWrite(r: FamilyRequest, status: 200 | 401): FamilyRequest {
  const sparse = restamp(r)
  const probe = sparse.ledger.find(x => x.exchangeId === probeOf(r))
  assert.ok(probe, `probe ${probeOf(r)} is a ledger exchange`)
  const sent = typeof probe.sentOrder === 'number' ? probe.sentOrder : null
  const write: LedgerRow = {
    ...probe,
    exchangeId: INJECTED,
    seq: probe.seq - 1,
    ...(sent === null ? {} : { sentOrder: sent - 3, doneOrder: sent - 2 }),
    method: 'POST',
    pathAndQuery: '/api/unlisted-write',
    requestHeaders: { ...probe.requestHeaders, 'content-type': 'application/json' },
    requestBody: '{"flag":true}',
    status,
    responseHeaders: { 'content-type': 'application/json' },
    responseBody: status === 200 ? '{"ok":true}' : '{"error":"unauthorized"}',
  }
  const at = sparse.ledger.indexOf(probe)
  const ledger = [...sparse.ledger.slice(0, at), write, ...sparse.ledger.slice(at)]
  return { ...sparse, ledger } as FamilyRequest
}

describe('CO-T3: an unlisted poisoning write never confirms (sensitive_disclosure, jwt_oauth_bypass, temporal_revocation)', () => {
  it('the registry discovers confirming TPs of every family', () => {
    for (const f of FAMILIES)
      assert.ok(
        pins.some(p => p.request.family === f),
        `no confirming ${f} pin`,
      )
  })

  for (const pin of pins)
    describe(`${pin.request.family} ${pin.id} (${pin.file})`, () => {
      it('clean twin: the re-stamped round confirms', () => {
        const v = kernel.evaluateCausalProof(restamp(pin.request))
        assert.equal(v.ok, true, JSON.stringify(v))
      })

      it('an unlisted served write before the probe rejects, its miss citing it', () => {
        const v = kernel.evaluateCausalProof(withUnlistedWrite(pin.request, 200))
        assert.equal(v.ok, false, JSON.stringify(v))
        assert.equal(v.confirmed, false)
        assert.ok(JSON.stringify(v).includes(INJECTED), JSON.stringify(v))
      })

      it('a clean 401 refusal of the same write is no intrusion', () => {
        const v = kernel.evaluateCausalProof(withUnlistedWrite(pin.request, 401))
        assert.equal(v.ok, true, JSON.stringify(v))
      })
    })
})

describe('CO-T3: the count-dose width floor (hi - lo >= 2)', () => {
  const dosed = pins.find(
    p => p.request.family === 'jwt_oauth_bypass' && p.request.effect.kind === 'count_dose',
  )
  const withSupport = (lo: number, hi: number): FamilyRequest => {
    assert.ok(dosed && dosed.request.family === 'jwt_oauth_bypass')
    const { request } = dosed
    assert.ok('baseline' in request)
    const e = request.effect
    assert.ok(e.kind === 'count_dose')
    const magnitude = { ...e.witness.magnitude, lo, hi }
    return { ...request, effect: { ...e, witness: { ...e.witness, magnitude } } }
  }

  it('a 1-bit two-point draw around the dose never discharges', () => {
    for (const [lo, hi] of [
      [2, 3],
      [3, 4],
    ] as const) {
      const v = kernel.evaluateCausalProof(withSupport(lo, hi))
      assert.equal(v.ok, false, JSON.stringify(v))
      assert.ok(JSON.stringify(v).includes('dose_support_invalid'), JSON.stringify(v))
    }
  })

  it('a 3-wide draw containing the dose still discharges', () => {
    const v = kernel.evaluateCausalProof(withSupport(1, 3))
    assert.equal(v.ok, true, JSON.stringify(v))
  })
})

describe('CO-T3: the R3-05 rejecting FP pins (r305-co-t3-unlisted-write-and-dose-fp)', () => {
  interface FpPin {
    readonly id: string
    readonly side: 'fp'
    readonly request: FamilyRequest
    readonly expected: {
      readonly confirmed: false
      readonly rejectCode: string
      readonly reason: string
    }
  }
  const doc = JSON.parse(
    readFileSync(join(CORPUS, 'r305-co-t3-unlisted-write-and-dose-fp.json'), 'utf8'),
  ) as { readonly id: string; readonly side: string; readonly causalSealerPins: readonly FpPin[] }

  it('is a rejecting FP case covering every floored family and the 1-bit draw', () => {
    assert.equal(doc.side, 'fp')
    for (const f of FAMILIES)
      assert.ok(
        doc.causalSealerPins.some(p => p.request.family === f),
        f,
      )
    assert.ok(doc.causalSealerPins.some(p => p.expected.reason === 'dose_support_invalid'))
  })

  for (const pin of doc.causalSealerPins)
    it(`fp ${pin.id}: ${pin.expected.rejectCode} / ${pin.expected.reason}`, () => {
      const v = kernel.evaluateCausalProof(pin.request)
      assert.equal(v.ok, false, JSON.stringify(v))
      if (v.ok) return
      assert.equal(v.rejectCode, pin.expected.rejectCode)
      const miss = v.unsat as { readonly code?: string; readonly reason?: string }
      assert.equal(miss.code ?? miss.reason, pin.expected.reason)
    })
})

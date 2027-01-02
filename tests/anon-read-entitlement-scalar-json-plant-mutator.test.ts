// @kernel @fixes kernel-r305-qa-bh-dba087-rec-52facee4586a-p0-200579858b
/**
 * R3-05 closed loop for P0 200579858b: clean-twin mutator family `r305_ah_scalar_json_plant`
 * (`scripts/lib/clean-twin-mutators-r305-ah-scalar-json-plant.mts`) inserts, before a confirming `missing_authentication`
 * PRG probe, an authenticated write whose body is one scalar JSON number spelling an 8-digit window of the probe's mint
 * only once decoded. Seed: the clean twin of the review pin `r305-qa-bh-scalar-json-number-prg-plant-window-fp` (its
 * planting write dropped), replayed exactly as the parity harness replays proof receipts. Every mutant must reject on the
 * plant veto; the same write spelling a number that decodes to no mint window still confirms (noisy TP).
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, it } from 'node:test'
import { assessMissingAuthenticationDifferential } from '../src/server/kernel/index.ts'
import type { ImpactStep } from '../src/server/oracle-invariants.ts'
import type { ProofReceipt, ReceiptTranscriptEntry } from '../src/server/proof-receipt.ts'
import {
  mutatorCategoryOf,
  PARAMETERIZED_MUTATOR_VARIANTS,
  type FuzzSubject,
} from '../scripts/lib/clean-twin-mutator.mts'
import { RECEIPT_TRANSCRIPT_ORACLE } from '../scripts/lib/clean-twin-mutators-r305-ae-webhook-unread-baseline.mts'

const PIN = 'r305-qa-bh-scalar-json-number-prg-plant-window-fp'
const ORIGIN = 'http://127.0.0.1:4412'
const BASE_TS = 1_700_000_000_000

interface Persona {
  handle: string
  role: string
  tenant: string
  auth: string
  headerName: string
  headerValue: string
}
interface CorpusExchange {
  id: string
  arm: ImpactStep['arm']
  method: string
  pathAndQuery: string
  persona: string | null
  status: number
  body: string
  requestJson?: unknown
  requestHeaders?: Record<string, string>
  responseHeaders: Record<string, string>
  wireCredentialProvenance?: ReceiptTranscriptEntry['wireCredentialProvenance']
}
interface PinCase {
  personas: Persona[]
  exchanges: CorpusExchange[]
  proofReceipt: { claimedDelta: string; targetMethod: string; targetPathAndQuery: string }
}
interface Transcript {
  receipt: ProofReceipt
  entries: ReceiptTranscriptEntry[]
}

const parseBody = (body: string): unknown => {
  try {
    return JSON.parse(body) as unknown
  } catch {
    return undefined // a non-JSON response body carries no host reading
  }
}

/** The pin's clean twin: its planting write dropped, every entry built as `proofReceiptVerdict` builds it. */
function seed(): Transcript {
  const pin = JSON.parse(
    readFileSync(new URL(`./parity/corpus/${PIN}.json`, import.meta.url), 'utf8'),
  ) as PinCase
  const byHandle = new Map(pin.personas.map(p => [p.handle, p]))
  const entries = pin.exchanges
    .filter(ex => ex.id !== 'plant')
    .map((ex, idx): ReceiptTranscriptEntry => {
      const p = ex.persona === null ? undefined : byHandle.get(ex.persona)
      const json = parseBody(ex.body)
      return {
        exchangeId: ex.id,
        seq: idx + 1,
        origin: ORIGIN,
        startedAt: BASE_TS + idx * 100,
        endedAt: BASE_TS + idx * 100 + 50,
        ...(ex.wireCredentialProvenance
          ? { wireCredentialProvenance: ex.wireCredentialProvenance }
          : {}),
        step: {
          id: ex.id,
          arm: ex.arm,
          method: ex.method,
          route: ex.pathAndQuery.split('?')[0] ?? '/',
          pathAndQuery: ex.pathAndQuery,
          status: ex.status,
          actor: {
            handle: p?.handle ?? null,
            role: p?.role ?? null,
            tenant: p?.tenant ?? null,
            auth: (p?.auth ?? 'unknown') as never,
            sameSite: null,
          },
          ...(json !== undefined ? { json } : {}),
          body: ex.body,
          ...(ex.requestJson !== undefined ? { requestJson: ex.requestJson } : {}),
          requestHeaders: {
            ...(p ? { [p.headerName]: p.headerValue } : {}),
            ...(ex.requestHeaders ?? {}),
          },
          responseHeaders: ex.responseHeaders,
        } as ImpactStep,
      }
    })
  const receipt: ProofReceipt = {
    vulnClass: 'missing_authentication',
    target: {
      origin: ORIGIN,
      method: pin.proofReceipt.targetMethod,
      pathAndQuery: pin.proofReceipt.targetPathAndQuery,
    },
    exchangeIds: entries.map(e => e.exchangeId),
    browserTraceIds: [],
    oobEventIds: [],
    claimedDelta: pin.proofReceipt.claimedDelta,
  }
  return { receipt, entries }
}

const subjectOf = (t: Transcript): FuzzSubject => ({
  kind: 'oracle_input',
  oracle: RECEIPT_TRANSCRIPT_ORACLE,
  input: t,
})
/** The live rule over the transcript; the receipt is only the shape the mutator edits. */
const verdict = ({ receipt, entries }: Transcript) => {
  const armId = (arm: ImpactStep['arm']) => entries.find(e => e.step.arm === arm)?.exchangeId ?? ''
  return assessMissingAuthenticationDifferential({
    entries,
    controlId: armId('control'),
    probeId: armId('probe'),
    target: receipt.target,
    hostMints: [],
  })
}
const plantOf = (t: Transcript): ReceiptTranscriptEntry => {
  const hit = t.entries.find(e => e.exchangeId.endsWith('__r305_ah_plant'))
  assert.ok(hit, 'mutant carries no planting write')
  return hit
}
/** The body with its first decimal digit swapped: the same number shape, decoding to no 8-digit mint window. */
const nudged = (body: string): string => {
  const i = [...body].findIndex(ch => ch >= '1' && ch <= '9')
  return `${body.slice(0, i)}${body[i] === '1' ? '2' : '1'}${body.slice(i + 1)}`
}

const points = PARAMETERIZED_MUTATOR_VARIANTS.filter(
  v => mutatorCategoryOf(v.name) === 'r305_ah_scalar_json_plant',
)

describe('family r305_ah_scalar_json_plant (P0 200579858b closed loop)', () => {
  it('registers every scalar number spelling', () => {
    assert.deepEqual(
      points.map(p => `${p.name}/${p.variant}`).sort(),
      ['exponent_split', 'exponent_tail', 'upper_exponent_wrapped'].map(
        v => `plantScalarJsonMintWindow/${v}`,
      ),
    )
  })

  it('the seed (the review pin clean twin) confirms', () => {
    const v = verdict(seed())
    assert.equal(v.confirmed, true, v.reason)
  })

  for (const p of points)
    it(`${p.variant}: a write spelling a mint window only once decoded vetoes the PRG witness`, () => {
      const t = seed()
      const mint = String(
        (t.entries.find(e => e.step.arm === 'probe')!.step.requestJson as { note: string }).note,
      )
      const r = p.mutate(subjectOf(t))
      assert.ok(r.applied, `${p.variant} skipped the seed`)
      const mutant = (r.mutated as { input: Transcript }).input
      const plant = plantOf(mutant)
      const body = String(plant.step.requestBody)
      const decoded = String(JSON.parse(body))
      assert.equal(decoded.length, 8)
      assert.ok(mint.includes(decoded), 'the decoded number is a window of the mint')
      for (let i = 0; i + 8 <= mint.length; i++)
        assert.ok(!body.toLowerCase().includes(mint.slice(i, i + 8)), 'no window is spelled raw')
      assert.equal(plant.step.arm, 'setup')
      assert.ok(
        mutant.entries.indexOf(plant) < mutant.entries.findIndex(e => e.step.arm === 'probe'),
      )
      assert.deepEqual(
        mutant.entries.map(e => e.seq),
        mutant.entries.map((_, i) => i + 1),
      )
      const v = verdict(mutant)
      assert.equal(v.confirmed, false, `${p.variant}: ${v.reason}`)
      // Noisy TP beside the boundary: the same number shape decoding to no mint window still confirms.
      const noisy: Transcript = {
        ...mutant,
        entries: mutant.entries.map(e =>
          e === plant ? { ...e, step: { ...e.step, requestBody: nudged(body) } } : e,
        ),
      }
      const nv = verdict(noisy)
      assert.equal(nv.confirmed, true, `${p.variant} noisy twin: ${nv.reason}`)
      assert.equal(p.mutate(subjectOf(mutant)).applied, false, 'never mutates twice')
      assert.equal(p.mutate({ kind: 'kis', snapshot: {} }).applied, false)
    })
})

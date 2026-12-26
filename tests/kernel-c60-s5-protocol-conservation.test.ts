/**
 * C60-S5 (@kernel): host-order and observed-operation custody of the protocol-state and conservation oracles.
 *
 * - `economic_conservation`: `seq` is completion-ordered, so a twin mutation whose seq sits inside its read window can
 *   still straddle a read. Once the arms carry prove-host stamps, every arm must host-precede the next.
 * - `step_up_bypass`: a denied control still in flight when the before-readback ran could commit the effect the
 *   factor-less probe is credited with; once any cited arm is spanned the window veto is timed (fail closed).
 * - `authority_twin_mass_assign`: a request body that repeats a decoded JSON key names no single observed operation.
 *
 * The rejecting corpus case `r305-c60-s5-conservation-straddle-and-mass-dup-key-fp` carries the conservation
 * (`c23Pins`) and mass-assignment (`r305Pins`) variants; this file is their only runner.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { describe, it } from 'node:test'
import { fileURLToPath } from 'node:url'
import {
  evaluateProtocolStateOracle,
  evaluateStepUpFactorBypass,
  type AuthorityTwinMassAssignInput,
  type StepUpFactorBypassInput,
} from '../src/server/kernel/oracles/protocol-state.ts'
import {
  createHostVerifiedExchangeWitness,
} from '../src/server/kernel/support/host-exchange-witness.ts'
import {
  evaluateUniversalImpact,
  type UniversalImpactInput,
} from '../src/server/kernel/oracles/universal-impact.ts'
import {
  sealWitnessedWireExchange,
  type WitnessedWireExchange,
} from '../src/server/kernel/wire-leaves.ts'

const CORPUS_DIR = join(
  resolve(dirname(fileURLToPath(import.meta.url)), '..'),
  'tests',
  'parity',
  'corpus',
)
const loadCase = <T>(id: string): T =>
  JSON.parse(readFileSync(join(CORPUS_DIR, `${id}.json`), 'utf8')) as T

interface C23Pin {
  readonly id: string
  readonly side: 'fp' | 'tp'
  readonly request: UniversalImpactInput
  readonly expected: { readonly confirmed: boolean; readonly rejectedBy: string | null }
}
interface R305Pin {
  readonly id: string
  readonly side: 'fp' | 'tp'
  readonly expectedRejectedBy?: string
  readonly input: AuthorityTwinMassAssignInput
}
interface PinCase {
  readonly side: string
  readonly expected: { readonly confirmed: boolean }
  readonly c23Pins: readonly C23Pin[]
  readonly r305Pins: readonly R305Pin[]
}

/** Replace every JSON `witness` handle with a host-sealed witnessed exchange (the c23 corpus convention). */
function brand<V>(v: V): V {
  if (Array.isArray(v)) return v.map(brand) as V
  if (!v || typeof v !== 'object') return v
  const out: Record<string, unknown> = {}
  const id = (v as Record<string, unknown>).witness
  for (const [k, x] of Object.entries(v)) {
    if (k === 'witness') {
      if (typeof x === 'string') out.hostWitness = createHostVerifiedExchangeWitness(x)
      continue
    }
    out[k] = brand(x)
  }
  return (
    typeof id === 'string' && typeof out.seq === 'number'
      ? sealWitnessedWireExchange(out as unknown as WitnessedWireExchange)
      : out
  ) as V
}

const pinCase = loadCase<PinCase>('r305-c60-s5-conservation-straddle-and-mass-dup-key-fp')

describe('C60-S5 conservation completion-order straddle (@kernel)', () => {
  it('the corpus case is a rejecting FP case with FP variants and a confirming clean twin', () => {
    assert.equal(pinCase.side, 'fp')
    assert.equal(pinCase.expected.confirmed, false)
    for (const pins of [pinCase.c23Pins, pinCase.r305Pins]) {
      assert.ok(pins.some(p => p.side === 'fp'))
      assert.ok(pins.some(p => p.side === 'tp'))
    }
  })
  for (const p of pinCase.c23Pins) {
    it(`${p.side.toUpperCase()} ${p.id}`, () => {
      const v = evaluateUniversalImpact(brand(p.request))
      assert.equal(v.confirmed, p.expected.confirmed, `${p.id}: ${v.rejectedBy} (${v.reason})`)
      assert.equal(v.rejectedBy, p.expected.rejectedBy, `${p.id}: ${v.reason}`)
    })
  }
})

describe('C60-S5 mass-assignment repeated-key operation (@kernel)', () => {
  for (const p of pinCase.r305Pins) {
    it(`${p.side.toUpperCase()} ${p.id}`, () => {
      const v = evaluateProtocolStateOracle({
        oracle: 'authority_twin_mass_assign',
        input: p.input,
      })
      assert.equal(v.confirmed, p.side === 'tp', `${p.id}: ${v.reason}`)
      if (p.side === 'fp') assert.equal(v.rejectedBy, p.expectedRejectedBy, p.id)
    })
  }
})

interface C21Case {
  readonly c21Pins: readonly {
    readonly side: string
    readonly input: StepUpFactorBypassInput
  }[]
}
type Span = readonly [number, number]
type ArmKey =
  | 'wrongFactorControl'
  | 'unauthControl'
  | 'beforeStateReadback'
  | 'factorlessProbe'
  | 'afterStateReadback'
const STEP_ARMS: readonly ArmKey[] = [
  'wrongFactorControl',
  'unauthControl',
  'beforeStateReadback',
  'factorlessProbe',
  'afterStateReadback',
]
/** The c21 factor-removal clean twin with host wall-clock spans (`null` = unspanned arm). */
function stepUp(
  spans: Partial<Record<ArmKey, Span | null>> = {},
  transcript: StepUpFactorBypassInput['transcript'] = [],
): StepUpFactorBypassInput {
  const tp = loadCase<C21Case>('c21-stepup-no-mfa-active-fp').c21Pins.find(p => p.side === 'tp')!
  const input: Record<string, unknown> = { ...structuredClone(tp.input), transcript }
  STEP_ARMS.forEach((k, i) => {
    const span = k in spans ? spans[k] : ([i * 20, i * 20 + 10] as const)
    const arm = input[k] as Record<string, unknown>
    input[k] = span ? { ...arm, startedAtMs: span[0], endedAtMs: span[1] } : arm
  })
  return input as unknown as StepUpFactorBypassInput
}

describe('C60-S5 step_up_bypass host-span ordering (@kernel)', () => {
  it('clean twin: fully spanned, strictly ordered arms confirm (as does the untimed c21 twin)', () => {
    assert.equal(evaluateStepUpFactorBypass(stepUp()).confirmed, true)
    const untimed = stepUp(Object.fromEntries(STEP_ARMS.map(k => [k, null])))
    assert.equal(evaluateStepUpFactorBypass(untimed).confirmed, true)
  })
  it('FP: a denied control still in flight when the before-readback ran rejects on ordering', () => {
    const v = evaluateStepUpFactorBypass(stepUp({ wrongFactorControl: [0, 45] }))
    assert.equal(v.confirmed, false)
    assert.equal(v.rejectedBy, 'step_up_bypass_ordering')
  })
  it('FP: a one-sided span never falls back to completion-order seq', () => {
    const v = evaluateStepUpFactorBypass(stepUp({ unauthControl: null }))
    assert.equal(v.confirmed, false)
    assert.equal(v.rejectedBy, 'step_up_bypass_ordering')
  })
  it('FP: an unspanned uncited mutation outside the seq window fails closed once the arms are timed', () => {
    const before = stepUp().factorlessProbe!
    const stray = {
      ...before,
      exchangeId: 'stray-write',
      seq: 6,
      startedAtMs: null,
      endedAtMs: null,
    }
    const v = evaluateStepUpFactorBypass(stepUp({}, [stray]))
    assert.equal(v.confirmed, false)
    assert.equal(v.rejectedBy, 'step_up_bypass_missing_transcript')
  })
})

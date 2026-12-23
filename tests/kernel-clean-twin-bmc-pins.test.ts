// @kernel
/**
 * Runner of the bounded model checker's corpus pins: every `tests/parity/corpus/*.json` case whose archetype is
 * `clean-twin-bmc` is discovered here (no registry) and each trace of its `bmcPins` record replays through its family's
 * real-kernel `evaluate`. An FP pin must be rejected by exactly the guard it names, its paired positive must confirm.
 *
 * The runner is proven non-vacuous without any recorded pin: a freshly formatted pin of each family goes through the
 * same path, and a pin with a wrong guard or side fails it.
 */
import assert from 'node:assert/strict'
import { readdirSync, readFileSync } from 'node:fs'
import { join, resolve } from 'node:path'
import { describe, test } from 'node:test'

import { WAVE0_BMC_FAMILIES } from '../scripts/lib/clean-twin-bmc-auth.mts'
import {
  BMC_PIN_ARCHETYPE,
  type BmcTracePin,
  bmcOuterSignatureOf,
  formatBmcCorpusPin,
} from '../scripts/lib/clean-twin-bmc-pin.mts'
import {
  type AnyBmcFamily,
  type BoundedTrace,
  deepFreeze,
  GENERIC_REJECT_CODES,
} from '../scripts/lib/clean-twin-bmc.mts'

interface PinCase {
  readonly id: string
  readonly side: string
  readonly archetype: string
  readonly expected: { readonly confirmed: boolean; readonly rejectedBy: string }
  readonly bmcPins: readonly BmcTracePin[]
}

const CORPUS = join(resolve(import.meta.dirname, '..'), 'tests', 'parity', 'corpus')
const recorded = readdirSync(CORPUS)
  .filter(f => f.endsWith('.json'))
  .map(f => [f, readFileSync(join(CORPUS, f), 'utf8')] as const)
  .filter(([, bytes]) => bytes.includes(BMC_PIN_ARCHETYPE))
  .map(([file, bytes]) => ({ file, pinCase: JSON.parse(bytes) as PinCase }))
  .filter(({ pinCase }) => pinCase.archetype === BMC_PIN_ARCHETYPE)

function replay(c: PinCase): void {
  assert.equal(c.side, 'fp', c.id)
  assert.equal(c.expected.confirmed, false, c.id)
  assert.deepEqual([...new Set(c.bmcPins.map(p => p.side))].sort(), ['fp', 'tp'], c.id)
  for (const pin of c.bmcPins) {
    const family = WAVE0_BMC_FAMILIES.find(f => f.id === pin.trace.family)
    assert.ok(family, `${pin.id}: unregistered family ${pin.trace.family}`)
    const v = family.evaluate(deepFreeze(pin.trace))
    if (pin.side === 'tp') {
      assert.equal(v.confirmed, true, `${pin.id}: ${JSON.stringify(v)}`)
      continue
    }
    assert.equal(v.confirmed, false, `${pin.id}: the false positive is back`)
    if (v.confirmed || pin.expected.confirmed) assert.fail(`${pin.id}: an FP pin expects a reject`)
    assert.ok(!GENERIC_REJECT_CODES.has(v.rejectCode), `${pin.id}: ${v.rejectCode}`)
    assert.equal(v.rejectCode, pin.expected.rejectedBy, `${pin.id}: ${v.detail}`)
    assert.equal(pin.expected.rejectedBy, c.expected.rejectedBy, pin.id)
  }
}

/** A clean twin the family rejects today by the guard its own facts name, as if a past kernel had confirmed it. */
function rejectedTwin(family: AnyBmcFamily): { trace: BoundedTrace; guard: string; why: string } {
  for (const cell of family.enumerate('fast')) {
    const trace = family.buildTrace(cell)
    const e = family.isCleanTwin(trace)
    if (e.mustReject && !e.allowMalformedSpec) return { trace, guard: e.guard, why: e.why }
  }
  throw new Error(`${family.id}: no clean twin`)
}
function formatted(family: AnyBmcFamily, rejectCode: string): PinCase {
  const { trace, guard, why } = rejectedTwin(family)
  const files = formatBmcCorpusPin({
    witness: {
      family: family.id,
      trace,
      expectedCleanTwin: { mustReject: true, guard, why, allowMalformedSpec: false },
      verdict: { confirmed: true, family: family.id, proofSummary: 'a past kernel confirmed it' },
      replayVerified: true,
    },
    fixedVerdict: { confirmed: false, family: family.id, rejectCode, detail: why },
    positiveTwin: family.positiveWitnesses()[0]!,
    outerSignature: bmcOuterSignatureOf(family.id),
  })
  return JSON.parse(files[0]!.bytes) as PinCase
}

describe('clean-twin BMC corpus pins (real kernel)', () => {
  for (const { file, pinCase } of recorded)
    test(`recorded ${file}`, () => {
      assert.equal(`${pinCase.id}.json`, file)
      replay(pinCase)
    })

  for (const family of WAVE0_BMC_FAMILIES)
    test(`${family.id}: a formatted pin round-trips through the runner, a drifted one fails it`, () => {
      const pinCase = formatted(family, rejectedTwin(family).guard)
      replay(pinCase)
      assert.throws(() => replay(formatted(family, 'another_guard')), /another_guard/)
      const [fp, tp] = pinCase.bmcPins
      assert.ok(fp && tp)
      const swapped = { ...pinCase, bmcPins: [{ ...fp, trace: tp.trace }, tp] }
      assert.throws(() => replay(swapped), /the false positive is back/)
    })
})

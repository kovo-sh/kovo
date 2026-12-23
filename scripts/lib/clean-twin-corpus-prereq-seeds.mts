/**
 * Clean-twin `prerequisite_omission` corpus seeds (pure read of the parity corpus, no seam pool): every
 * `prerequisiteOmissionPins.confirming` input of `tests/parity/corpus/*.json` the untouched kernel still confirms, as a
 * JSON-plain `oracle_input` fuzz subject. The pinned input carries its run and boundary arms; its host transcript is
 * every recorded arm in host order, exactly as `tests/kernel-prerequisite-omission.test.ts` replays it. Family N
 * (`clean-twin-mutators-r305-n.mts`) and every generic mutator rewrite these seeds.
 */
import {
  evaluateProtocolStateOracle,
  type ProtocolStateOracleRequest,
} from '../../src/server/kernel/oracles/protocol-state.ts'
import type { FuzzFixture } from './clean-twin-mutator.mts'
import { isRec, type Rec } from './clean-twin-subject.mts'

/** The corpus text marker a seed file carries (the walker parses only those files). */
export const PREREQUISITE_PIN_KEY = '"prerequisiteOmissionPins"'

type Input = Extract<ProtocolStateOracleRequest, { oracle: 'prerequisite_omission' }>['input']
const isArm = (v: unknown): v is Rec & { seq: number } =>
  isRec(v) && typeof v.exchangeId === 'string' && typeof v.seq === 'number'
const armsOf = (v: unknown): Rec[] =>
  isArm(v) ? [v] : isRec(v) ? Object.values(v).flatMap(armsOf) : []

/** The confirming pinned inputs of one parsed corpus case (sorted by base name), each with its host transcript. */
export function prerequisiteSeedsOf(file: string, parsed: unknown): FuzzFixture[] {
  const pins = isRec(parsed) ? parsed.prerequisiteOmissionPins : undefined
  const confirming = isRec(pins) && isRec(pins.confirming) ? pins.confirming : {}
  return Object.keys(confirming)
    .sort()
    .flatMap(base => {
      const raw = confirming[base]
      if (!isRec(raw)) return []
      const arms = structuredClone({ ...raw, transcript: [] })
      const transcript = armsOf(arms).sort((a, b) => (a.seq as number) - (b.seq as number))
      const input: unknown = { ...arms, transcript }
      try {
        const v = evaluateProtocolStateOracle({
          oracle: 'prerequisite_omission',
          input: input as Input,
        })
        if (!v.confirmed) return [] // a stale / rejecting pin is a parity-pin concern, not a fuzz seed
      } catch {
        return [] // a kernel throw on a pinned input is a fail-closed non-confirming seed
      }
      const subject = { kind: 'oracle_input', oracle: 'prerequisite_omission', input } as const
      return [{ fixture: `tests/parity/corpus/${file}#prerequisiteOmission:${base}`, subject }]
    })
}

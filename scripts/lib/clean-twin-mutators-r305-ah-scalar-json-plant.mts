/**
 * R3-05 P0 clean-twin mutator Family AH: a pre-probe authenticated write whose request body is one scalar JSON number
 * that spells a window of the probe's host mint only once decoded (pure, deterministic, no I/O, kernel-free).
 *
 * Distilled from P0 kernel-r305-qa-bh-dba087-rec-52facee4586a-p0-200579858b: once `decodedPlaneSpellings` read its
 * parsed spelling through the object / array codec alone, a scalar JSON body added no spelling, and none of its raw,
 * percent / form decoded or string-literal spellings holds the number's decoded digits. A write that could have planted
 * the anonymous probe's canary then no longer vetoed the PRG persistence witness (and, in the row-insert stage, a
 * credential-free read naming the row by a scalar body no longer vetoed the public readback). The mutant takes a
 * confirming `missing_authentication` receipt transcript, picks the first 8-digit decimal window (no leading zero) of a
 * 32+ hex-digit token in the probe's request body, and inserts, right before the probe, a clone of the authenticated
 * control re-armed as a `setup` write whose JSON body is that window spelled as one number literal; every mutant must
 * reject (the write may have planted the canary).
 *   - `exponent_tail`: `dddddddd` as `ddddddd.de1`.
 *   - `exponent_split`: as `dddd.dddde4`.
 *   - `upper_exponent_wrapped`: as `dd.ddddddE+6` inside leading / trailing JSON whitespace.
 *
 * Subject: the `receipt_transcript` oracle input of Family AE (`{ receipt, entries }`, the exact `verifyReceipt`
 * arguments); the corpus fuzz lanes emit no such subject, so the family is replayed over the clean twin of the P0's
 * review pin in `tests/anon-read-entitlement-scalar-json-plant-mutator.test.ts`.
 */
import type { CategoriesOf, ParameterizedMutatorFamily } from './clean-twin-mutator-registry.mts'
import { RECEIPT_TRANSCRIPT_ORACLE } from './clean-twin-mutators-r305-ae-webhook-unread-baseline.mts'
import {
  done,
  isRec,
  skip,
  str,
  type FuzzSubject,
  type MutationResult,
  type Rec,
} from './clean-twin-subject.mts'

const SPELLINGS = ['exponent_tail', 'exponent_split', 'upper_exponent_wrapped'] as const
export const R305_AH_VARIANTS = { plantScalarJsonMintWindow: SPELLINGS } as const
export type R305AHMutatorName = keyof typeof R305_AH_VARIANTS
type V = (typeof SPELLINGS)[number]
type Mutate = (s: FuzzSubject) => MutationResult

const PLANT_SUFFIX = '__r305_ah_plant'
/** The kernel's plant window (`CANARY_WINDOW_CHARS`): an 8-char run of the canary body. */
const WINDOW = 8
/** A host mint body is a 32+ hex-digit token (128 bits). */
const MINT_HEX_MIN = 32

const stepOf = (e: Rec): Rec | null => (isRec(e.step) ? e.step : null)
const isDigit = (ch: string): boolean => ch >= '0' && ch <= '9'
const isHex = (ch: string): boolean =>
  isDigit(ch) || (ch.toLowerCase() >= 'a' && ch.toLowerCase() <= 'f')
const isAlnum = (ch: string): boolean =>
  isDigit(ch) || (ch.toLowerCase() >= 'a' && ch.toLowerCase() <= 'z')

/** The probe's raw request body text (the recorded wire text, else the serialized record), or `null`. */
function probeText(step: Rec): string | null {
  if (typeof step.requestBody === 'string') return step.requestBody
  return step.requestJson === undefined ? null : (JSON.stringify(step.requestJson) ?? null)
}

/** The first 8-digit window, not starting with `0`, of a decimal run inside a 32+ hex-digit token of `text`. */
function mintDigitWindow(text: string): string | null {
  const tokens: string[] = []
  let cur = ''
  for (const ch of `${text} `) {
    if (isAlnum(ch)) cur += ch
    else if (cur !== '') {
      tokens.push(cur)
      cur = ''
    }
  }
  for (const t of tokens) {
    if (t.length < MINT_HEX_MIN || ![...t].every(isHex)) continue
    for (let i = 0; i + WINDOW <= t.length; i++) {
      const w = t.slice(i, i + WINDOW)
      if (w[0] !== '0' && [...w].every(isDigit)) return w
    }
  }
  return null
}

/** `d` (8 digits) as one JSON number literal whose decoded value is exactly `d`, never spelling `d` raw. */
function spell(d: string, v: V): string {
  switch (v) {
    case 'exponent_tail':
      return `${d.slice(0, 7)}.${d.slice(7)}e1`
    case 'exponent_split':
      return `${d.slice(0, 4)}.${d.slice(4)}e4`
    case 'upper_exponent_wrapped':
      return ` \n${d.slice(0, 2)}.${d.slice(2)}E+6\t`
  }
}

function mutate(s: FuzzSubject, v: V): MutationResult {
  if (s.kind !== 'oracle_input' || s.oracle !== RECEIPT_TRANSCRIPT_ORACLE || !isRec(s.input))
    return skip('not a receipt transcript')
  const { receipt, entries: raw } = s.input
  if (!isRec(receipt) || str(receipt.vulnClass) !== 'missing_authentication')
    return skip('not a missing_authentication receipt')
  const entries = Array.isArray(raw) ? raw.filter(isRec) : []
  if (entries.some(e => str(e.exchangeId)?.endsWith(PLANT_SUFFIX))) return skip('already mutated')
  const probeAt = entries.findIndex(e => stepOf(e)?.arm === 'probe')
  const probe = probeAt < 0 ? null : stepOf(entries[probeAt]!)
  const text = probe === null ? null : probeText(probe)
  const window = text === null ? null : mintDigitWindow(text)
  if (window === null) return skip('no 8-digit window of a host mint in the probe body')
  const body = spell(window, v)
  // The class: the decoded number spells the window, the raw text never does.
  if (body.includes(window) || String(JSON.parse(body)) !== window)
    return skip('the spelling does not decode to the window alone')
  const control = entries.find(e => stepOf(e)?.arm === 'control')
  const cStep = control === undefined ? null : stepOf(control)
  if (control === undefined || cStep === null) return skip('no authenticated control to re-arm')
  const id = `${str(control.exchangeId) ?? 'control'}${PLANT_SUFFIX}`
  const { requestJson: _record, ...wire } = cStep
  const headers = isRec(cStep.requestHeaders) ? cStep.requestHeaders : {}
  const clone: Rec = {
    ...control,
    exchangeId: id,
    step: {
      ...wire,
      id,
      arm: 'setup',
      method: 'POST',
      requestHeaders: { ...headers, 'content-type': 'application/json' },
      requestBody: body,
    },
  }
  const moved = [...entries.slice(0, probeAt), clone, ...entries.slice(probeAt)].map(
    (e, i): Rec => ({ ...e, seq: i + 1 }),
  )
  const ids = moved.map(e => str(e.exchangeId)).filter((x): x is string => x !== null)
  return done(s, { ...s.input, receipt: { ...receipt, exchangeIds: ids }, entries: moved })
}

const plantScalarJsonMintWindow =
  (v: V): Mutate =>
  s =>
    mutate(s, v)

export const R305_AH_FACTORIES: { readonly [N in R305AHMutatorName]: (v: V) => Mutate } = {
  plantScalarJsonMintWindow,
}

/** Registration, discovered by `clean-twin-mutator-registry.mts`. */
export const MUTATOR_FAMILY_MODULE = {
  kind: 'parameterized',
  order: 33,
  variants: R305_AH_VARIANTS,
  factories: R305_AH_FACTORIES,
  families: { plantScalarJsonMintWindow: 'r305_ah_scalar_json_plant' },
} as const satisfies ParameterizedMutatorFamily<R305AHMutatorName>
declare module './clean-twin-mutator-registry.mts' {
  interface MutatorCategories extends CategoriesOf<typeof MUTATOR_FAMILY_MODULE> {}
}

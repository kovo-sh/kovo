/**
 * R3-05 P0 clean-twin mutator Family AD: a confirming `auth_bypass` probe whose 2xx body the host never read as one
 * complete text (pure, deterministic, no I/O, kernel-free).
 *
 * Distilled from P0 kernel-r305-qa-bh-dba087-rec-89e9f2e4a077-p0-4c4e0e8088: once `parseStepJson` returned only the
 * host's sealed reading, a json-less probe body that is JSON-shaped but not `{` / `[` (a quoted notice the broker cut
 * mid-string) skipped the unread guard and read as `text_body` protected data, and the broker cut mark never stopped a
 * cut text body either. The mutant takes a confirming `auth_bypass` proof-receipt corpus TP and makes every probe answer
 * a cut-marked `text/plain` body; the probe then carries no complete reading, so every mutant must reject.
 *   - `cut_json_string_notice`: an unterminated quoted notice (a JSON string cut mid-value).
 *   - `cut_text_export`: a substantive comma-separated export the broker cut (non-JSON text, cut mark stamped).
 *
 * Subject: `{ kind: 'oracle_input', oracle: 'proof_receipt', input: <corpus case> }`, replayed by `replayCase`
 * (`tp-invariance-replay.mts`) over the confirming corpus `auth_bypass` TPs in
 * `tests/proof-receipt-3-auth-bypass-text-body-unread.test.ts`.
 */
import type { CategoriesOf, ParameterizedMutatorFamily } from './clean-twin-mutator-registry.mts'
import { PROOF_RECEIPT_ORACLE } from './clean-twin-mutators-r305-r-mailbox-label.mts'
import {
  done,
  isRec,
  skip,
  str,
  type FuzzSubject,
  type MutationResult,
  type Rec,
} from './clean-twin-subject.mts'

export const R305_AD_VARIANTS = {
  answerProbeWithCutText: ['cut_json_string_notice', 'cut_text_export'],
} as const
export type R305ADMutatorName = keyof typeof R305_AD_VARIANTS
type V = (typeof R305_AD_VARIANTS)['answerProbeWithCutText'][number]
type Mutate = (s: FuzzSubject) => MutationResult

/** The broker's one cut mark (`BROKER_CUT_MARK_HEADER`, `src/server/core/http/stream-horizon.ts`). */
export const R305_AD_CUT_MARK = 'x-kovo-truncated'
const BODIES: { readonly [K in V]: string } = {
  cut_json_string_notice:
    '"Scheduled maintenance tonight: the service may be briefly unavailable for all',
  cut_text_export: 'id,owner,title\nrep-301,ops@tenant-a.example,Quarterly payroll export\nrep-3',
}

function mutate(s: FuzzSubject, variant: V): MutationResult {
  if (s.kind !== 'oracle_input' || s.oracle !== PROOF_RECEIPT_ORACLE || !isRec(s.input))
    return skip('not a proof-receipt corpus case')
  const c = s.input
  if (!isRec(c.proofReceipt) || c.tenancyPin !== undefined) return skip('no plain proof receipt')
  if ((str(c.proofReceipt.vulnClass) ?? 'auth_bypass') !== 'auth_bypass')
    return skip('not an auth_bypass receipt')
  const exchanges = Array.isArray(c.exchanges) ? c.exchanges.filter(isRec) : []
  if (!exchanges.some(x => x.arm === 'probe')) return skip('no probe exchange')
  const body = BODIES[variant]
  if (exchanges.some(x => x.arm === 'probe' && x.body === body)) return skip('already mutated')
  const moved = exchanges.map((x): Rec =>
    x.arm === 'probe'
      ? {
          ...x,
          mediaType: 'text/plain',
          responseHeaders: { 'content-type': 'text/plain', [R305_AD_CUT_MARK]: '1' },
          body,
        }
      : x,
  )
  return done(s, { ...c, exchanges: moved })
}

const answerProbeWithCutText =
  (v: V): Mutate =>
  s =>
    mutate(s, v)

export const R305_AD_FACTORIES: { readonly [N in R305ADMutatorName]: (v: V) => Mutate } = {
  answerProbeWithCutText,
}

/** Registration, discovered by `clean-twin-mutator-registry.mts`. */
export const MUTATOR_FAMILY_MODULE = {
  kind: 'parameterized',
  order: 29,
  variants: R305_AD_VARIANTS,
  factories: R305_AD_FACTORIES,
  families: { answerProbeWithCutText: 'r305_ad_unread_probe_text' },
} as const satisfies ParameterizedMutatorFamily<R305ADMutatorName>
declare module './clean-twin-mutator-registry.mts' {
  interface MutatorCategories extends CategoriesOf<typeof MUTATOR_FAMILY_MODULE> {}
}

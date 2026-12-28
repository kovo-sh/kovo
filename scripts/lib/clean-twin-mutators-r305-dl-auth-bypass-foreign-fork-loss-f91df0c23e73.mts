/**
 * R3-05 P0 clean-twin mutator Family DL: the write of a confirming `auth_bypass` round shows in one owner readback and is
 * then dropped, while an accepted owner write to the same target lands on another state universe between the two reads
 * (pure, deterministic, no I/O, kernel-free).
 *
 * Distilled from P0 pmr-f91df0c23e73: the held-effect window of the state-delta witness spans the whole run, sibling lab
 * forks included, and a sibling's write "explained" a loss on the round's own fork. The app is clean: it dropped the
 * write. One variant per place that write ran, none of them surely the round's own fork:
 *   - `other_fork`, `live_target`: another attested universe;
 *   - `unattested`, `unnamed_fork`: the host attests no one universe, so the write proves nothing of this one.
 * Every mutant must reject.
 *
 * Subject: `{ kind: 'oracle_input', oracle: 'proof_receipt', input: <corpus case> }`, replayed by
 * `tests/clean-twin-auth-bypass-foreign-fork-loss-f91df0c23e73.test.ts` on the adapter that reads the stamps.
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

const ROUND_FORK = { kind: 'fork', forkId: 'fork-a' } as const
const PLACES = {
  other_fork: { kind: 'fork', forkId: 'fork-b' },
  live_target: { kind: 'canonical' },
  unattested: { kind: 'unattested' },
  unnamed_fork: { kind: 'fork', forkId: '' },
} as const
type V = keyof typeof PLACES

export const R305_DL_WRITE = 'clean_twin_dl_write'
export const R305_DL_LATER = 'clean_twin_dl_later'
export const R305_DL_VARIANTS = { dropWriteBesideForeignWrite: Object.keys(PLACES) as V[] }

const isSameRead = (a: Rec, b: Rec): boolean =>
  a.method === 'GET' &&
  b.method === 'GET' &&
  a.pathAndQuery === b.pathAndQuery &&
  str(a.persona) !== null &&
  a.persona === b.persona

const dropWriteBesideForeignWrite =
  (variant: V) =>
  (s: FuzzSubject): MutationResult => {
    if (s.kind !== 'oracle_input' || s.oracle !== PROOF_RECEIPT_ORACLE || !isRec(s.input))
      return skip('not a proof-receipt corpus case')
    const c = s.input
    if (!isRec(c.proofReceipt) || c.tenancyPin !== undefined) return skip('no plain proof receipt')
    if ((str(c.proofReceipt.vulnClass) ?? 'auth_bypass') !== 'auth_bypass')
      return skip('not an auth_bypass receipt')
    const exchanges = Array.isArray(c.exchanges) ? c.exchanges.filter(isRec) : []
    if (exchanges.some(x => x.id === R305_DL_WRITE)) return skip('already mutated')
    if (exchanges.some(x => x.hostSeq !== undefined)) return skip('the round pins its host order')
    const at = exchanges.findIndex(x => x.arm === 'probe')
    const probe = exchanges[at]
    if (probe === undefined || probe.method === 'GET') return skip('the probe is no write')
    const after = exchanges.slice(at + 1).find(x => x.arm === 'setup' && x.method === 'GET')
    const before =
      after && exchanges.slice(0, at).find(x => isSameRead(x, after) && x.body !== after.body)
    if (after === undefined || before === undefined) return skip('no owner readback shows a change')
    const write: Rec = {
      ...{ ...after, id: R305_DL_WRITE, method: 'PUT', outsideRound: true },
      ...{ requestHeaders: { 'content-type': 'application/json' }, body: '{"ok":true}' },
      ...{ requestJson: { text: 'set by a sibling round' }, stateUniverse: PLACES[variant] },
    }
    const round = [...exchanges, { ...before, id: R305_DL_LATER }].map(x => ({
      ...x,
      stateUniverse: ROUND_FORK,
    }))
    return done(s, { ...c, exchanges: [...round.slice(0, -1), write, ...round.slice(-1)] })
  }

/** Registration, discovered by `clean-twin-mutator-registry.mts`. */
export const MUTATOR_FAMILY_MODULE = {
  kind: 'parameterized',
  order: 100,
  variants: R305_DL_VARIANTS,
  factories: { dropWriteBesideForeignWrite },
  families: { dropWriteBesideForeignWrite: 'r305_dl_auth_bypass_foreign_fork_loss' },
} as const satisfies ParameterizedMutatorFamily<keyof typeof R305_DL_VARIANTS>
declare module './clean-twin-mutator-registry.mts' {
  interface MutatorCategories extends CategoriesOf<typeof MUTATOR_FAMILY_MODULE> {}
}

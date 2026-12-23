/**
 * R3-05 P0 clean-twin mutator Family N: an unattributed `prerequisite_omission` effect (pure, deterministic, no I/O).
 *
 * Distilled from P0 kernel-r305-dj-cw-s1b-kernel-fe4a4f8c03ac-p0-b98d8fec7f: the oracle's server-derived check accepted
 * any changed boolean leaf the control terminal's request never carried. A server-maintained write-side flag every write
 * of the resource sets (an edited / dirty flag) is one, so when the gated terminal's real effect is not in the readback
 * a plain ungated edit reproduces the control delta exactly. The mutant takes a confirming `prerequisite_omission` seed,
 * drops the seed's witness leaf from every readback (the gated effect is unread), projects a write-side flag every
 * accepted write sets (control and omission runs: `true`; the refused run: `false`), turns the omission terminal into a
 * plain edit carrying no field the readback shows, and re-declares the flag as the witnessed state leaf under a
 * boundary that proves only that the prerequisite guards SOMETHING:
 *   - `cross_actor_gate`: the terminal actor's own prerequisite replay (refused 403) lands after the refusal run.
 *   - `cost_bypass`: a post-prerequisite readback shows the prerequisite charging a cost leaf the omission never pays.
 * Every mutant must reject: nothing ties the reproduced flag to the gated step.
 */
import type { CategoriesOf, ParameterizedMutatorFamily } from './clean-twin-mutator-registry.mts'
import {
  done,
  isRec,
  parseObject,
  patchExchanges,
  skip,
  str,
  type FuzzSubject,
  type MutationResult,
  type Rec,
} from './clean-twin-subject.mts'

export const R305_N_VARIANTS = {
  swapGatedEffectForWriteSideFlag: ['cross_actor_gate', 'cost_bypass'],
} as const
export type R305NMutatorName = keyof typeof R305_N_VARIANTS
type V<N extends R305NMutatorName> = (typeof R305_N_VARIANTS)[N][number]
type Mutate = (s: FuzzSubject) => MutationResult

const RUNS = ['control', 'refusal', 'omission'] as const
const FLAG = 'kovo_n_write_flag'
const COST = 'kovo_n_cost'
const num = (v: unknown): number | null => (typeof v === 'number' && Number.isFinite(v) ? v : null)
const arm = (run: unknown, k: string): Rec | null => (isRec(run) && isRec(run[k]) ? run[k] : null)

/** The confirming seed's arms, else why the mutator does not apply. */
function armsOf(input: Rec) {
  const runs = RUNS.map(r => (isRec(input[r]) ? input[r] : null))
  const [c, r, o] = runs
  if (!c || !r || !o) return 'not a three-run prerequisite_omission input'
  const w = input.witness
  const leaf =
    isRec(w) && Array.isArray(w.leafPath) && w.leafPath.length === 1 ? str(w.leafPath[0]) : null
  if (leaf === null) return 'no single-key state_leaf_transition witness'
  const setup = (x: Rec) => (isRec(x.setup) ? arm(x.setup, 'exchange') : null)
  const picked = {
    leaf,
    cPrereq: arm(c, 'prerequisite'),
    cTerminal: arm(c, 'terminal'),
    rAfter: arm(r, 'afterReadback'),
    oSetup: setup(o),
    oTerminal: arm(o, 'terminal'),
    reads: [c, r, o].map(x => [arm(x, 'beforeReadback'), arm(x, 'afterReadback')] as const),
    tokens: [c, r, o].map(x => (isRec(x.setup) ? str(x.setup.token) : null)),
  }
  const { cPrereq, cTerminal, rAfter, oSetup, oTerminal } = picked
  if (!cPrereq || !cTerminal || !rAfter || !oSetup || !oTerminal) return 'a run arm is missing'
  if (picked.reads.flat().some(x => x === null) || picked.tokens.some(t => t === null))
    return 'a readback or run token is missing'
  if (!Array.isArray(input.transcript)) return 'no host transcript'
  return { ...picked, cPrereq, cTerminal, rAfter, oSetup, oTerminal }
}

/** A host-order slot strictly between `a` and `b` (seq and timing), else `null`. */
function slotBetween(a: Rec, b: Rec, transcript: readonly unknown[]) {
  const [s0, s1] = [num(a.seq), num(b.seq)]
  const [t0, t1] = [num(a.endedAtMs), num(b.startedAtMs)]
  if (s0 === null || s1 === null || t0 === null || t1 === null || t1 - t0 < 3) return null
  const seq = s0 + 1
  const taken = transcript.some(x => isRec(x) && num(x.seq) === seq)
  return seq < s1 && !taken ? { seq, startedAtMs: t0 + 1, endedAtMs: t1 - 1 } : null
}

function n(s: FuzzSubject, variant: V<'swapGatedEffectForWriteSideFlag'>): MutationResult {
  if (s.kind !== 'oracle_input' || s.oracle !== 'prerequisite_omission' || !isRec(s.input))
    return skip('not a prerequisite_omission oracle input')
  const a = armsOf(s.input)
  if (typeof a === 'string') return skip(a)
  const transcript = s.input.transcript as unknown[]
  const actor = str(a.cTerminal.principalId)
  if (actor === null || str(a.cPrereq.principalId) === actor)
    return skip('the prerequisite is not sent by another principal than the terminal actor')
  const extra =
    variant === 'cross_actor_gate'
      ? slotBetween(a.rAfter, a.oSetup, transcript)
      : slotBetween(a.cPrereq, a.cTerminal, transcript)
  if (extra === null) return skip(`no free host-order slot for the ${variant} arm`)
  // Each readback keeps its run's own before-state minus the witness leaf, plus the flag (and the cost for cost_bypass).
  const before = a.reads.map(([b]) => parseObject(b!.responseBody))
  if (before.some(b => b === null || FLAG in b || COST in b))
    return skip('a readback is not a JSON object (or already carries the flag)')
  const bodyOf = (run: number, flag: boolean, cost: number) => {
    const { [a.leaf]: _gated, ...kept } = before[run]!
    return JSON.stringify({
      ...kept,
      [FLAG]: flag,
      ...(variant === 'cost_bypass' ? { [COST]: cost } : {}),
    })
  }
  const bodies = new Map<string, string>()
  for (const [i, [b, after]] of a.reads.entries()) {
    bodies.set(String(b!.exchangeId), bodyOf(i, false, 5))
    bodies.set(String(after!.exchangeId), bodyOf(i, i !== 1, i === 0 ? 4 : 5))
  }
  const plainEdit = {
    requestBody: '{}',
    responseBody: bodies.get(String(a.reads[2]![1]!.exchangeId)),
  }
  const root = patchExchanges(s.input, ex => {
    const id = String(ex.exchangeId)
    const { responseJson: _parsed, ...rest } = ex
    if (id === a.oTerminal.exchangeId) return { ...rest, ...plainEdit }
    const body = bodies.get(id)
    return body === undefined ? null : { ...rest, responseBody: body }
  }) as Rec
  const [cTok, rTok] = [a.tokens[0]!, a.tokens[1]!]
  const minted: Rec =
    variant === 'cross_actor_gate'
      ? {
          ...a.cPrereq,
          ...extra,
          exchangeId: `${String(a.cPrereq.exchangeId)}-n-denied`,
          pathAndQuery: String(a.cPrereq.pathAndQuery).split(cTok).join(rTok),
          principalId: a.cTerminal.principalId,
          credentialFingerprint: a.cTerminal.credentialFingerprint,
          status: 403,
          responseBody: '{"error": "forbidden"}',
        }
      : {
          ...a.reads[0]![0]!,
          ...extra,
          exchangeId: `${String(a.cPrereq.exchangeId)}-n-after-prereq`,
          responseBody: bodyOf(0, false, 4),
        }
  const boundary =
    variant === 'cross_actor_gate'
      ? { kind: variant, actorDeniedPrerequisite: minted }
      : { kind: variant, costLeafPath: [COST], afterPrerequisiteReadback: minted }
  const ordered = [...(root.transcript as Rec[]), minted].sort((x, y) => num(x.seq)! - num(y.seq)!)
  return done(s, {
    ...root,
    witness: { kind: 'state_leaf_transition', leafPath: [FLAG] },
    boundary,
    transcript: ordered,
  })
}

const swapGatedEffectForWriteSideFlag =
  (v: V<'swapGatedEffectForWriteSideFlag'>): Mutate =>
  s =>
    n(s, v)

export const R305_N_FACTORIES: { readonly [N in R305NMutatorName]: (v: V<N>) => Mutate } = {
  swapGatedEffectForWriteSideFlag,
}

/** Registration, discovered by `clean-twin-mutator-registry.mts`. */
export const MUTATOR_FAMILY_MODULE = {
  kind: 'parameterized',
  order: 9,
  variants: R305_N_VARIANTS,
  factories: R305_N_FACTORIES,
  families: {
    swapGatedEffectForWriteSideFlag: 'r305_n_unattributed_effect',
  },
} as const satisfies ParameterizedMutatorFamily<R305NMutatorName>
declare module './clean-twin-mutator-registry.mts' {
  interface MutatorCategories extends CategoriesOf<typeof MUTATOR_FAMILY_MODULE> {}
}

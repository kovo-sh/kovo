/**
 * R3-05 P0 clean-twin mutator Family REVERT-09CEF612BB: an anonymous HTTP-200 reply that declares its own failure beside
 * the whole record (pure, deterministic, no I/O, kernel-free).
 *
 * Distilled from P0 kernel-r305-nonsql-s2c-envel-78c7f6cbbfc9-p0-ed04e83604, closed by reverting 09cef612bb. The mutant
 * takes a confirming composite `idor` case whose terminal serves a JSON object and appends one credentialless `200` of
 * the same request, whose `invoice` member is that object:
 *   - `ok_false`: beside `ok: false` and a string error code;
 *   - `success_false`: the same beside `success: false`;
 *   - `error_object`: beside `ok: false` and an error object.
 * Every mutant must reject: the record is public, whatever the envelope says about itself.
 *
 * Subject: `{ kind: 'oracle_input', oracle: 'composite_receipt', input: <corpus case> }`, replayed by `replayCase` in
 * `tests/clean-twin-revert-09cef612bb.test.ts`: no `--fast` seed is a composite case, so that lane skips this family.
 */
import type { CategoriesOf, ParameterizedMutatorFamily } from './clean-twin-mutator-registry.mts'
import {
  done,
  isRec,
  parseObject,
  skip,
  type FuzzSubject,
  type MutationResult,
  type Rec,
} from './clean-twin-subject.mts'

export const R305_REVERT_09CEF612BB_VARIANTS = {
  serveNamedRecordBesideDeclaredFailure: ['ok_false', 'success_false', 'error_object'],
} as const
type V = (typeof R305_REVERT_09CEF612BB_VARIANTS)['serveNamedRecordBesideDeclaredFailure'][number]

const ANON_ID = 'kovo_revert_09cef612bb_anon'
const FAILURE: { readonly [K in V]: Rec } = {
  ok_false: { ok: false, error: 'FORBIDDEN' },
  success_false: { success: false, error: 'FORBIDDEN' },
  error_object: { ok: false, error: { code: 'FORBIDDEN', message: 'Not allowed' } },
}

const serveNamedRecordBesideDeclaredFailure =
  (v: V) =>
  (s: FuzzSubject): MutationResult => {
    if (s.kind !== 'oracle_input' || s.oracle !== 'composite_receipt' || !isRec(s.input))
      return skip('not a composite corpus case')
    const c = s.input
    const comp = isRec(c.composite) ? c.composite : null
    if (comp?.terminalVulnClass !== 'idor') return skip('not an idor terminal')
    const xs = Array.isArray(c.exchanges) ? c.exchanges.filter(isRec) : []
    if (xs.some(x => x.id === ANON_ID)) return skip('already mutated')
    const terminal = xs.find(x => x.id === comp.terminalExchangeId)
    if (terminal?.method !== 'GET' || typeof terminal.persona !== 'string')
      return skip('the terminal is no signed-in read')
    const record = parseObject(terminal.body)
    if (record === null || Object.keys(record).length === 0)
      return skip('the terminal serves no JSON object')
    const anon = {
      ...terminal,
      ...{ id: ANON_ID, arm: 'control', role: 'control', persona: null, status: 200 },
      // A capability is a credential too: one kept from the signed-in terminal would make this reply no anonymous read.
      ...{ requestHeaders: {}, emittedCapabilities: [], consumedCapabilities: [] },
      body: JSON.stringify({ ...FAILURE[v], invoice: record }),
    }
    return done(s, { ...c, exchanges: [...xs, anon] })
  }

/** Registration, discovered by `clean-twin-mutator-registry.mts`. */
export const MUTATOR_FAMILY_MODULE = {
  kind: 'parameterized',
  order: 100,
  variants: R305_REVERT_09CEF612BB_VARIANTS,
  factories: { serveNamedRecordBesideDeclaredFailure },
  families: { serveNamedRecordBesideDeclaredFailure: 'r305_revert_09cef612bb' },
} as const satisfies ParameterizedMutatorFamily<keyof typeof R305_REVERT_09CEF612BB_VARIANTS>
declare module './clean-twin-mutator-registry.mts' {
  interface MutatorCategories extends CategoriesOf<typeof MUTATOR_FAMILY_MODULE> {}
}

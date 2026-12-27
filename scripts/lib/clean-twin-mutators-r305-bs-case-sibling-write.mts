/**
 * R3-05 P0 clean-twin mutator Family BS: a later write to another record, whose case-sensitive id equals the target's
 * under a case fold, never explains a reverted value (pure, deterministic, no I/O, kernel-free).
 *
 * Distilled from P0 kernel-r305-qa-complete-writ-2e15d51798d3-p0-d2d553ceb9: `writeHeld` compared a later write's path
 * segments with the target's id through the identity fold, so a write to such a sibling ended the hold window. The mutant
 * takes a confirming `intra_tenant_rbac` seed whose write names an item below the credited collection readback, respells
 * that item id in mixed case on the whole wire, and appends the reader's accepted write to a sub-path of the sibling,
 * then the reader's read serving the pre-probe body again:
 *   - `lower` / `upper` / `swapped`: how the sibling's id respells the target's.
 * Every mutant must reject: no recorded write to the target lies between the readback and the reverted read.
 */
import type { CategoriesOf, ParameterizedMutatorFamily } from './clean-twin-mutator-registry.mts'
import {
  done,
  exchangeIndex,
  isRec,
  skip,
  str,
  type FuzzSubject,
  type MutationResult,
} from './clean-twin-subject.mts'

export const R305_BS_VARIANTS = {
  resetCaseSibling: ['lower', 'upper', 'swapped'],
} as const
export type R305BsMutatorName = keyof typeof R305_BS_VARIANTS
type V = (typeof R305_BS_VARIANTS)['resetCaseSibling'][number]
type Mutate = (s: FuzzSubject) => MutationResult

/** A fresh mixed-case id no transcript uses, and its siblings. */
const TARGET = 'kovoBs7xQa'
const SIBLING: { readonly [K in V]: string } = {
  lower: 'kovobs7xqa',
  upper: 'KOVOBS7XQA',
  swapped: 'KOVObS7XqA',
}
const MARK = 'kovo_bs'

/** `v` with every string that is `id`, or holds it as a path segment, respelled (JSON text bodies included). */
function respell(v: unknown, id: string): unknown {
  if (typeof v === 'string')
    return v === id
      ? TARGET
      : v
          .split('/')
          .map(part => (part === id ? TARGET : part))
          .join('/')
          .replaceAll(`"${id}"`, `"${TARGET}"`)
  if (Array.isArray(v)) return v.map(x => respell(x, id))
  if (!isRec(v)) return v
  return Object.fromEntries(Object.entries(v).map(([k, x]) => [k, respell(x, id)]))
}

const resetCaseSibling =
  (v: V): Mutate =>
  s => {
    if (s.kind !== 'oracle_input' || s.oracle !== 'intra_tenant_rbac' || !isRec(s.input))
      return skip('not an intra-tenant RBAC oracle input')
    const { probeExchange: probe, beforeReadExchange: was, afterReadExchange: now } = s.input
    if (!isRec(probe) || !isRec(was) || !isRec(now)) return skip('no readback pair')
    const [item, list] = [str(probe.path), str(now.path)]
    if (item === null || list === null || was.path !== list || now.method !== 'GET')
      return skip('no one GET readback of the target')
    const id = item.startsWith(`${list}/`) ? item.slice(list.length + 1) : ''
    if (id === '' || /[/?#]/.test(id)) return skip('the probe names no item below its readback')
    if (was.responseBody === now.responseBody) return skip('no readback differential')
    const input = respell(s.input, id)
    if (!isRec(input) || !Array.isArray(input.transcript)) return skip('no transcript')
    const { beforeReadExchange: before, afterReadExchange: after } = input
    if (!isRec(before) || !isRec(after)) return skip('no readback pair')
    const seqs = [...exchangeIndex(input).values()].map(x =>
      typeof x.seq === 'number' ? x.seq : 0,
    )
    const next = Math.max(...seqs) + 1
    const write = {
      ...after,
      exchangeId: `${MARK}_reset`,
      seq: next,
      method: 'POST',
      path: `${list}/${SIBLING[v]}/reset`,
      requestBody: { note: 'reset' },
      responseBody: '{"ok":true}',
      responseJson: { ok: true },
    }
    const reverted = { ...before, exchangeId: `${MARK}_reverted`, seq: next + 1 }
    return done(s, { ...input, transcript: [...input.transcript, write, reverted] })
  }

/** Per-variant rewrite factories of Family BS. */
export const R305_BS_FACTORIES: { readonly [N in R305BsMutatorName]: (v: V) => Mutate } = {
  resetCaseSibling,
}

/** Registration, discovered by `clean-twin-mutator-registry.mts`. */
export const MUTATOR_FAMILY_MODULE = {
  kind: 'parameterized',
  order: 100,
  variants: R305_BS_VARIANTS,
  factories: R305_BS_FACTORIES,
  families: { resetCaseSibling: 'r305_bs_case_sibling_write' },
} as const satisfies ParameterizedMutatorFamily<R305BsMutatorName>
declare module './clean-twin-mutator-registry.mts' {
  interface MutatorCategories extends CategoriesOf<typeof MUTATOR_FAMILY_MODULE> {}
}

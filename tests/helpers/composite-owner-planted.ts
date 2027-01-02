/** Rebuilds owner-planted composite corpus chains and reads them with the AuthZ adapter alone, no receipt around it. */
import { dirname, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'

import { compositeEntries } from '../../scripts/lib/corpus-entry-builder.mts'
import { loadCorpus, type CorpusCase } from '../../scripts/lib/tp-invariance-replay.mts'
import { isDynamicResourceIdSegment } from '../../src/server/composite-terminal.ts'
import type { evaluateCompositeAuthzTerminal } from '../../src/server/kernel/authz/composite-authz-adapter.ts'
import {
  hasBracketingBaselineDelta,
  isCredentiallessEntry,
  isZeroDeltaPostMutationReadback,
} from '../../src/server/kernel/invariants/index.ts'

export type Ex = CorpusCase['exchanges'][number]

const corpus = loadCorpus(resolve(dirname(fileURLToPath(import.meta.url)), '../..'))
export const caseOf = (id: string): CorpusCase => corpus.find(c => c.id === id)!
export const exOf = (c: CorpusCase, id: string): Ex => c.exchanges.find(e => e.id === id)!
export const patched = (c: CorpusCase, id: string, patch: Partial<Ex>): CorpusCase => ({
  ...c,
  exchanges: c.exchanges.map(e => (e.id === id ? { ...e, ...patch } : e)),
})
/**
 * `c` with its control `hop2_ctl` sent by the prober for another object beside the terminal's, and refused by a `403`. An
 * anonymous refusal says nothing of the prober, so it qualifies no chain (FP-18).
 */
export function refusedProber(c: CorpusCase): CorpusCase {
  const own = String(exOf(c, 'hop2_prb').pathAndQuery)
  const pathAndQuery = `${own.slice(0, -1)}${own.endsWith('7') ? '3' : '7'}`
  const refusal = { persona: 'user_b', status: 403, body: '{"error":"forbidden"}' }
  return patched(c, 'hop2_ctl', { ...refusal, pathAndQuery })
}
/** `c` with its control `hop2_ctl` sent without a credential for the terminal's own object, and refused by a `401`. */
export const refusedAnonymous = (c: CorpusCase): CorpusCase =>
  patched(c, 'hop2_ctl', {
    ...{ persona: null, status: 401, body: '{"error":"unauthorized"}' },
    pathAndQuery: exOf(c, 'hop2_prb').pathAndQuery,
  })
/** `c` with `extra` sent right before (`after`: right after) exchange `id`. */
export const inserted = (
  c: CorpusCase,
  id: string,
  extra: Ex,
  at: 'before' | 'after' = 'before',
): CorpusCase => ({
  ...c,
  exchanges: c.exchanges.flatMap(e =>
    e.id !== id ? [e] : at === 'before' ? [extra, e] : [e, extra],
  ),
})

/** The outcome of `evaluate` for `c`: `qualified`, or the kind and reason it did not qualify for. */
export function terminalOf(evaluate: typeof evaluateCompositeAuthzTerminal, c: CorpusCase): string {
  const entries = compositeEntries(c, false, null, 'composite-owner-planted-test-key')
  const entriesById = new Map(entries.map(e => [e.exchangeId, e]))
  const comp = c.composite!
  type E = (typeof entries)[number]
  const out = evaluate<E>({
    receipt: {
      hops: [
        { hopId: 'hop_1', exchangeIds: ['hop1_ex'] },
        { hopId: 'hop_2', exchangeIds: ['hop2_ctl', 'hop2_prb'] },
      ],
      terminalImpact: {
        terminalHopId: 'hop_2',
        preChainControlExchangeIds: comp.preChainControlIds ?? [],
        postChainReadbackExchangeIds: comp.postChainReadbackIds ?? [],
      },
    },
    entriesById,
    verifiedEdges: [
      {
        kind: 'value_binding',
        verified: true,
        fromHopId: 'hop_1',
        toHopId: 'hop_2',
        evidence: { digestPair: { from: 'hop1_ex', to: 'hop2_prb' } },
      },
    ],
    termEx: entriesById.get('hop2_prb'),
    contract: 'access_control',
    isPrivEscCls: false,
    helpers: {
      canonKey: h => h ?? null,
      tenantOf: e => c.personas.find(p => p.handle === e.actorPersona)?.tenant ?? null,
      roleOf: () => 'member',
      sameAccount: (a, b) => a.actorPersona === b.actorPersona,
      isCredentialless: isCredentiallessEntry,
      isAllowedAttacker: a => a === 'user_b',
      isForbiddenShortcut: () => false,
      isElevatedActor: () => false,
      isLoginCap: () => false,
    },
    isObjectId: isDynamicResourceIdSegment,
    movedSinceBaseline: (rb, term) =>
      hasBracketingBaselineDelta(rb, term, entriesById) &&
      !isZeroDeltaPostMutationReadback(rb, term, entriesById),
  })
  return out.kind === 'qualified' ? out.kind : `${out.kind}:${out.reason}`
}

const VIEW_LIMITED = caseOf('r305-pmr-composite-view-limited-delete-4635be29cc4a-fp')
/** A teammate's `DELETE` of a note, its owner reading it with each of `reads` before it and finding it gone after. */
export function deletion(reads: readonly Partial<Ex>[]): CorpusCase {
  const first = exOf(VIEW_LIMITED, 'hop2_rb_pre')
  return {
    ...VIEW_LIMITED,
    exchanges: VIEW_LIMITED.exchanges.flatMap(e =>
      e === first ? reads.map((r, i) => ({ ...first, id: `hop2_rb_pre${i}`, ...r })) : [e],
    ),
  }
}
export const NOTE = JSON.parse(String(exOf(VIEW_LIMITED, 'hop2_rb_pre').body)) as {
  readonly id: string
  readonly title: string
  readonly content: string
}
export const json = (value: unknown): Partial<Ex> => ({ body: JSON.stringify(value) })
export const DELETE_REFUSED = 'refused:owner_planted_delete_needs_two_alike_owner_reads'

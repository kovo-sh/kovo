/**
 * Raw per-persona brokered exchange counts for the Root's `[host progress]` footer and every `finish_scan`
 * reflection (Harness Law #3: a raw host fact, never a gate, threshold or role-name heuristic). The shared run-ledger
 * send fold (`tallyLedgerSend`) counts every send per persona. This module lists every configured persona in roster
 * order, `0`s included, so the Root sees which personas it barely used, and folds out-of-roster sends into `other`.
 * It carries persona ids and counts only, never a credential value.
 */
import type { PersonaStatusCount } from './persona-auth-401-rate.ts'

/** One persona's brokered sends so far (`other` aggregates sends from personas outside the roster). */
export interface PersonaExchangeCount {
  readonly persona: string
  readonly sends: number
}

/** Configured persona roster ids, as read by this module (a structural subset of `SwarmFloorPersona`). */
interface RosterPersona {
  readonly id: string
}

/** Every configured persona's sends in roster order (`0` included) plus non-zero out-of-roster sends as `other`. */
export function personaExchangeCounts(
  byPersona: ReadonlyMap<string, PersonaStatusCount>,
  personas: readonly RosterPersona[] | undefined,
): PersonaExchangeCount[] {
  const roster = personas ?? []
  const ids = new Set(roster.map(p => p.id))
  const rows = roster.map(p => ({ persona: p.id, sends: byPersona.get(p.id)?.sends ?? 0 }))
  let other = 0
  for (const [persona, cell] of byPersona) if (!ids.has(persona)) other += cell.sends
  return other === 0 ? rows : [...rows, { persona: 'other', sends: other }]
}

/** ` persona_exchanges=<id>:<n>,...`; `''` for a single-persona roster or before any brokered send. */
export function renderPersonaExchanges(rows: readonly PersonaExchangeCount[]): string {
  const rosterSize = rows.filter(r => r.persona !== 'other').length
  const total = rows.reduce((sum, r) => sum + r.sends, 0)
  if (rosterSize < 2 || total === 0) return ''
  return ` persona_exchanges=${rows.map(r => `${r.persona}:${r.sends}`).join(',')}`
}

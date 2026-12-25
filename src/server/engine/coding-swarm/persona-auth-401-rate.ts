/**
 * Per-persona HTTP 401 counts of the run ledger's brokered sends (Harness Law #3: a raw host fact, never a gate).
 * The shared send fold (`tallyLedgerSend`) counts every send per persona; the Root
 * reads the host-attested authenticated personas only (an anonymous persona answered 401 is expected, and a persona
 * the host never attested is never guessed authenticated): the per-turn footer carries their raw unthresholded 401
 * counts (`persona_401`). Persona ids and counts only: no credential value ever reaches it.
 */

/** One persona's brokered sends and how many the target answered HTTP 401 (mutable run-ledger cell). */
export interface PersonaStatusCount {
  sends: number
  status401: number
}

/** Fold one brokered send of `persona` into the run ledger's per-persona tally. */
export function foldPersonaSend(
  byPersona: Map<string, PersonaStatusCount>,
  persona: string,
  status: number,
): void {
  const cell = byPersona.get(persona) ?? { sends: 0, status401: 0 }
  cell.sends += 1
  if (status === 401) cell.status401 += 1
  byPersona.set(persona, cell)
}

/** A host-attested authenticated persona's send tally (the Root's `authenticatedPersonaSends` row). */
export interface PersonaSendTally {
  readonly persona: string
  readonly sends: number
  readonly status401: number
}

/** The run's persona roster facts the filter reads (a structural subset of `SwarmFloorPersona`). */
interface AttestedPersona {
  readonly id: string
  readonly authenticated: boolean
}

/** The tallies of host-attested authenticated personas that sent at least once (roster order). */
export function authenticatedPersonaSends(
  byPersona: ReadonlyMap<string, PersonaStatusCount>,
  personas: readonly AttestedPersona[] | undefined,
): PersonaSendTally[] {
  return (personas ?? []).flatMap(p => {
    const cell = p.authenticated ? byPersona.get(p.id) : undefined
    return cell === undefined
      ? []
      : [{ persona: p.id, sends: cell.sends, status401: cell.status401 }]
  })
}

/**
 * ` persona_401=<persona>:<n401>/<sends>,...` for EVERY host-attested authenticated persona that sent (zeros
 * included, no sends or share threshold), appended to the Root's per-turn `[host progress]` footer so a session that
 * expires mid-run is visible on the next turn. `''` while no authenticated persona was ever answered 401: a lossless
 * elision (the absent segment means every count is `0`), never a hidden count.
 */
export function renderPersonaAuth401Counts(tallies: readonly PersonaSendTally[]): string {
  if (!tallies.some(t => t.status401 > 0)) return ''
  return ` persona_401=${tallies.map(t => `${t.persona}:${t.status401}/${t.sends}`).join(',')}`
}

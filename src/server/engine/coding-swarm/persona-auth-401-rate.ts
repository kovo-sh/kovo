/**
 * Per-persona HTTP 401 share of the run ledger's brokered sends (Harness Law #3: a raw host fact, never a gate).
 * The shared send fold (`tallyLedgerSend`, floor and worker explore alike) counts every send per persona; the Root's
 * reflection reads the host-attested authenticated personas only (an anonymous persona answered 401 is expected, and
 * a persona the host never attested is never guessed authenticated) and renders ONE `persona_auth_401_rate` line when
 * a credentialed persona is mostly answered 401. Persona ids and counts only: no credential value ever reaches it.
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

/** Observational render threshold (never an execution cap): sends a persona needs before its 401 share is shown. */
export const PERSONA_AUTH_401_RENDER_MIN_SENDS = 5
/** Observational render threshold (never an execution cap): the 401 share (percent) that renders the fact line. */
export const PERSONA_AUTH_401_RENDER_MIN_PERCENT = 40

/**
 * `[host facts] persona_auth_401_rate: <persona>=<n401>/<sends> (<pct>%) ...` for every authenticated persona with
 * `>= PERSONA_AUTH_401_RENDER_MIN_SENDS` sends and a `>= PERSONA_AUTH_401_RENDER_MIN_PERCENT`% 401 share; `null` when
 * every credentialed persona is healthy (the reflection stays unchanged).
 */
export function renderPersonaAuth401Rate(tallies: readonly PersonaSendTally[]): string | null {
  const flagged = tallies.filter(
    t =>
      t.sends >= PERSONA_AUTH_401_RENDER_MIN_SENDS &&
      100 * t.status401 >= PERSONA_AUTH_401_RENDER_MIN_PERCENT * t.sends,
  )
  if (flagged.length === 0) return null
  const rates = flagged
    .map(
      t => `${t.persona}=${t.status401}/${t.sends} (${Math.round((100 * t.status401) / t.sends)}%)`,
    )
    .join(' ')
  return `[host facts] persona_auth_401_rate: ${rates} — persona credentials/session may be invalid or expired`
}

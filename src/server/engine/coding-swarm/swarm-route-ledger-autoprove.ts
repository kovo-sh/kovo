/**
 * DJ-WIRE-REPLAY-MATRIX S2: inline host auto-prove feedback and Option C raw cross-principal `2xx` facts (`layer:
 * engine`; raw facts only, never a lead, a gate or a verdict). An explore round's settled physical-effect rows
 * (`wire-replay-matrix.ts`) render two ways:
 *
 * - a kernel-confirmed row: `[host auto-prove] CONFIRMED <METHOD> <route> receipt=<id>` on the round's host notes (the
 *   `[auto-matrix-confirmed]` row line stays; the route ledger's `foldRound` closes the operation);
 * - every cross-principal replay the wire served (`2xx`) that the untouched kernel did NOT confirm (the row's typed
 *   `leakCells`, never hint text): one validated `UnconfirmedCrossPrincipalFact` (`kernelRejectReason` checked against
 *   the closed `RejectReasonCode` registry, else `unknown`), rendered as ONE compact JSON note line and spilled
 *   run-wide in `route-coverage.json` (`unconfirmedCrossPrincipal2xx`).
 *
 * These facts are NEVER written to `verification_leads`, the live role-denial ledger, `unprovedLive2xxOps` or the root
 * progress footer: they are raw wire observations the model may read, not claims.
 */
import type {
  ExploreAutoMatrixRow,
  UnconfirmedCrossPrincipalFact,
} from '../../core/ports/explore-auto-matrix.ts'
import { isRejectReasonCode } from '../../core/ports/reject-reason-codes.ts'
import { canonicalMethod } from '../../core/http/method-semantics.ts'
import { normalizePathTemplate } from '../../core/url/path-shape.ts'

/** The host note label every auto-prove line rides on the explore round (`notes:` in text and JSON output). */
const HOST_AUTO_PROVE_NOTE = 'host.auto_prove'

/**
 * `<METHOD> <origin><template>` -> its method and normalized route template (`null`: malformed), keyed like the route
 * ledger's `routeKeyOf`: origin-less on the run's `target` origin, origin-prefixed on any other (two origins' same
 * template never collide into one fact or one confirmation).
 */
function routeOf(
  endpoint: string,
  target: string,
): { readonly method: string; readonly route: string } | null {
  const at = endpoint.indexOf(' ')
  if (at <= 0) return null
  const raw = endpoint.slice(at + 1)
  const url = URL.canParse(raw) ? new URL(raw) : null
  const path = url === null ? raw : url.pathname
  if (!path.startsWith('/')) return null
  const home = URL.canParse(target) ? new URL(target).origin : null
  const where = url === null || url.origin === home ? '' : url.origin
  return {
    method: canonicalMethod(endpoint.slice(0, at)),
    route: `${where}${normalizePathTemplate(path)}`,
  }
}

const isLive2xx = (status: number): boolean => status >= 200 && status < 300

/**
 * The validated Option C facts of an explore round's settled rows: one per rejected row's served (`2xx`) leak cell of
 * a principal other than the row owner the kernel did not confirm. `caller`: the worker session that ran the round;
 * `target`: the run's target URL (its origin's routes are origin-less, `routeOf`).
 */
export function extractUnconfirmedCrossPrincipalFacts(
  rows: readonly ExploreAutoMatrixRow[],
  caller: string,
  target: string,
): readonly UnconfirmedCrossPrincipalFact[] {
  const facts: UnconfirmedCrossPrincipalFact[] = []
  for (const row of rows) {
    const v = row.verdict
    if (v.kind !== 'rejected') continue
    const op = routeOf(row.endpoint, target)
    if (op === null) continue
    for (const cell of v.leakCells) {
      if (cell.kernelToken === 'confirmed' || !isLive2xx(cell.status)) continue
      if (cell.persona.trim().toLowerCase() === row.owner.trim().toLowerCase()) continue
      facts.push({
        method: op.method,
        route: op.route,
        caller,
        owner: row.owner,
        replayPersona: cell.persona,
        status: cell.status,
        kernelRejectReason: isRejectReasonCode(cell.reasonCode) ? cell.reasonCode : 'unknown',
        trigger: row.replay.trigger,
      })
    }
  }
  return facts
}

/**
 * The round's inline auto-prove lines: one `[host auto-prove] CONFIRMED` line per kernel-confirmed row, then (when any)
 * ONE compact JSON line of the round's Option C facts.
 */
export function formatHostAutoProveLines(
  rows: readonly ExploreAutoMatrixRow[],
  facts: readonly UnconfirmedCrossPrincipalFact[],
  target: string,
): readonly string[] {
  const lines: string[] = []
  for (const row of rows) {
    const v = row.verdict
    const op = routeOf(row.endpoint, target)
    if (v.kind !== 'confirmed' || op === null) continue
    lines.push(`[host auto-prove] CONFIRMED ${op.method} ${op.route} receipt=${v.receiptId}`)
  }
  if (facts.length > 0)
    lines.push(`[host auto-prove] ${JSON.stringify({ unconfirmedCrossPrincipal2xx: facts })}`)
  return lines
}

/** The lines as host notes (`HOST_AUTO_PROVE_NOTE`), one note per line. */
export const hostAutoProveNotesOf = (
  lines: readonly string[],
): { readonly label: string; readonly detail: string }[] =>
  lines.map(detail => ({ label: HOST_AUTO_PROVE_NOTE, detail }))

const factKeyOf = (f: UnconfirmedCrossPrincipalFact): string =>
  `${f.method} ${f.route}\u0000${f.owner}\u0000${f.replayPersona}`

/**
 * The run's Option C facts for `route-coverage.json`: the latest fact per `(METHOD route, owner, replay persona)`, and
 * none of an operation a later explore row confirmed. Bounded by the run's route surface x persona pairs; released
 * with its coordinator run.
 */
export class UnconfirmedCrossPrincipalLedger {
  readonly #facts = new Map<string, UnconfirmedCrossPrincipalFact>()
  readonly #target: string

  /** `target`: the run's target URL (the facts' route keys, `routeOf`). */
  constructor(target: string) {
    this.#target = target
  }

  /** Fold one round's settled rows and their extracted facts. */
  fold(
    rows: readonly ExploreAutoMatrixRow[],
    facts: readonly UnconfirmedCrossPrincipalFact[],
  ): void {
    for (const f of facts) this.#facts.set(factKeyOf(f), f)
    for (const row of rows) {
      const op = row.verdict.kind === 'confirmed' ? routeOf(row.endpoint, this.#target) : null
      if (op === null) continue
      for (const [key, f] of this.#facts)
        if (f.method === op.method && f.route === op.route) this.#facts.delete(key)
    }
  }

  facts(): readonly UnconfirmedCrossPrincipalFact[] {
    return [...this.#facts.values()]
  }
}

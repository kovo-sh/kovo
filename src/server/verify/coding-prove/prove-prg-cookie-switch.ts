/**
 * Post/Redirect/Get session-context switch of a recorded `kovo.prove` probe (`layer: verify`, pure over recorded facts).
 *
 * A context switch (select a workspace / org / project) is a same-origin `302` / `303` Post/Redirect/Get whose
 * body discloses no host-minted canary (empty, or a framework's redirect stub) and whose `Set-Cookie` re-scopes the actor's own jar: the read that rode the switched jar is the
 * operation that discloses (or refuses) the foreign object. A recorded probe naming the switch itself resolves to that
 * read ({@link resolvePrgSwitchProbe}) exactly when the host records:
 *
 *  - the switch: an authenticated persona's state-changing request carrying no host-minted handle (never a canary
 *    write claim), answered by the kernel's own Post/Redirect/Get (`exchangeIsPostRedirectGet`) naming one same-origin
 *    `Location`, with >= 1 `Set-Cookie` and a body holding none of the round's minted canaries (a body that discloses
 *    one is itself the evidence and stays the probe);
 *  - the read: the UNIQUE later bodiless read of the same persona on the same origin that answered `2xx`, other than
 *    the redirect's own `Location` follow (the PRG `G` belongs to the switch).
 *
 * The round jar already carries the switched cookie onto that read (one broker session per persona); this module only
 * picks the exchange id. A call marking `after` / `observe` claims the write itself, so `kovo.prove` never resolves it
 * here. A lone recorded `before` narrows the candidate reads to the ones it is the baseline of: the same request target
 * read by another persona (the owner's own read of the object). Any other `before` leaves no candidate, so the probe
 * stays the write. The untouched kernel judges the read exactly as if the script had named it. Several candidate reads
 * stay ambiguous: the probe keeps the switch (the kernel judges it) and the outcome is counted.
 */
import { isBodilessReadMethod, isReplaySafeReadMethod } from '../../core/http/method-semantics.ts'
import { headerCI } from '../../core/http/header-read.ts'
import {
  exchangeIsPostRedirectGet,
  exchangeNamesCreatedLocation,
} from '../../kernel/support/typed-outcome.ts'
import { ANONYMOUS_PERSONA } from './persona-aliases.ts'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'
import { isHttp2xx } from './prove-request-targets.ts'

/** Activation counter: a recorded PRG context-switch probe resolved to the read that rode the switched jar. */
export const PRG_SWITCH_PROBE_RESOLVED_COUNTER = 'coding_prove.prg_cookie_switch.probe_resolved'
/** A recorded PRG context-switch probe with several candidate reads (the switch stays the probe). */
export const PRG_SWITCH_PROBE_AMBIGUOUS_COUNTER = 'coding_prove.prg_cookie_switch.read_ambiguous'

/** How a recorded probe resolves (`probe`: the exchange the kernel judges). */
export type PrgSwitchProbe =
  | { readonly kind: 'not_a_switch'; readonly probe: RecordedProveExchange }
  | { readonly kind: 'no_read'; readonly probe: RecordedProveExchange }
  | { readonly kind: 'ambiguous'; readonly probe: RecordedProveExchange }
  | { readonly kind: 'resolved'; readonly probe: RecordedProveExchange }

/** The `Location` path + query of a PRG context switch (`null`: `ex` is not one; module doc). */
function prgCookieSwitchTarget(
  ex: RecordedProveExchange,
  canaries: readonly string[],
): string | null {
  if (ex.actorPersona === ANONYMOUS_PERSONA || ex.actorTenant === null) return null
  if (isReplaySafeReadMethod(ex.method) || ex.usedHandles.length > 0) return null
  if (headerCI(ex.responseHeaders, 'set-cookie') === '') return null
  if (canaries.some(c => ex.responseBody.includes(c))) return null
  if (!exchangeIsPostRedirectGet(ex)) return null
  const created = exchangeNamesCreatedLocation(ex)
  return created === null ? null : `${created.target.pathname}${created.target.search}`
}

/** Whether `before` is another persona's read of exactly what `read` requested (module doc). */
const isReadBaseline = (before: RecordedProveExchange, read: RecordedProveExchange): boolean =>
  before.actorPersona !== read.actorPersona &&
  before.method.toUpperCase() === read.method.toUpperCase() &&
  before.origin === read.origin &&
  before.pathAndQuery === read.pathAndQuery

/** Resolve a recorded probe over the round's exchanges in host order (module doc). */
export function resolvePrgSwitchProbe(
  probe: RecordedProveExchange,
  exchanges: readonly RecordedProveExchange[],
  /** Plaintexts of the round's host-minted canaries. */
  canaries: readonly string[],
  /** The recorded `before` the call marked (`null`: none). */
  before: RecordedProveExchange | null,
): PrgSwitchProbe {
  const follow = prgCookieSwitchTarget(probe, canaries)
  if (follow === null) return { kind: 'not_a_switch', probe }
  const reads = exchanges.filter(
    e =>
      e.seq > probe.seq &&
      e.actorPersona === probe.actorPersona &&
      e.origin === probe.origin &&
      isBodilessReadMethod(e.method.toUpperCase()) &&
      e.pathAndQuery !== follow &&
      isHttp2xx(e.status) &&
      (before === null || isReadBaseline(before, e)),
  )
  const [only] = reads
  if (only === undefined) return { kind: 'no_read', probe }
  if (reads.length > 1) return { kind: 'ambiguous', probe }
  return { kind: 'resolved', probe: only }
}

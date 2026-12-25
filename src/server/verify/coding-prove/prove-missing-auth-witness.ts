/**
 * Host witnesses of a `missing_authentication` round (`layer: verify`; host sends only, the untouched kernel re-judges
 * the grown transcript). Both answer a typed missing-control UNSAT the settlement already returned:
 *
 *   - {@link brokerUnauthPrivateWitness} (an anonymous read served the owner's canary, no publicness control): the
 *     probe's exact read as a tenant that is not the owner's, then (only once that tenant was refused) the owner's create
 *     replayed credential-free. A foreign tenant that IS served makes the object public to every caller, so nothing more
 *     is sent: the state-changing replay never reaches an app that shares the object.
 *   - {@link brokerSiblingGuard} (an anonymous create persisted, no guarded sibling): a create an authenticated persona
 *     was already served on a same-verb direct sibling route of the probe ({@link isDirectSiblingRoute}, the kernel's own
 *     relation), replayed credential-free and then (only once refused) as that same persona, so the kernel reads the
 *     refusal as auth-dependent. Only a recorded create that minted an object id is ever replayed: a sign-out, a toggle
 *     or a bulk action mints none. No route is ever guessed; none observed sends nothing.
 *
 * Every replay blanks the round's minted secrets, and one that would present another principal's anti-forgery token is
 * never sent (its refusal could be the token's, not a missing principal's).
 */
import { canonicalMethod, isReplaySafeReadMethod } from '../../core/http/method-semantics.ts'
import type { RecordedRequestExchange } from '../../core/ports/recorded-exchange.ts'
import { isDirectSiblingRoute } from '../../kernel/causal/anon-create-entitlement.ts'
import { pathOf } from '../../kernel/support/missing-authentication-anon-carriers.ts'
import { exchangeIsPostRedirectGet } from '../../kernel/support/typed-outcome.ts'
import { extractBaselineObjectIds } from '../inline/live-tenancy-baseline-helpers.ts'
import { ANONYMOUS_PERSONA } from './persona-aliases.ts'
import {
  type ForeignPeerReplayPort,
  isPeerDenialStatus,
} from './tactics/third-tenant-control.tactic.ts'
import type { ProveRoleWitnessPort } from './prove-host-ports.ts'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'
import { isHttp2xx } from './prove-request-targets.ts'
import { tryParseJson } from './prove-sandbox-api.ts'
import { liveTenantOf, thirdTenantPeerOf } from './support/prove-armer-helpers.ts'
import type { WitnessReplay } from './support/anon-control-custody.ts'

/** The host seams a witness broker sends through. */
export interface MissingAuthWitnessPorts {
  /** One credential-swapping replay of a recorded request (`anonymous`: on the round's isolated control jar). */
  readonly replayAs: (persona: string, source: WitnessReplay) => Promise<WitnessReplayOutcome>
  readonly peerReplay: ForeignPeerReplayPort
  readonly roleWitnesses: ProveRoleWitnessPort
}
export type WitnessReplayOutcome =
  | { readonly kind: 'sent'; readonly status: number }
  | { readonly kind: 'refused'; readonly reason: 'anti_forgery_unarmed' }

/** Why the host sent no complete guard witness (closed). */
export type GuardWitnessRefusal =
  | 'probe_not_anonymous'
  | 'probe_not_served_read'
  | 'probe_not_served_write'
  | 'owner_setup_unbound'
  | 'owner_setup_ambiguous'
  | 'owner_tenant_unattested'
  | 'no_foreign_tenant_persona'
  | 'foreign_tenant_not_denied'
  | 'owner_setup_not_guarded'
  | 'run_transcript_unbound'
  | 'run_transcript_truncated'
  | 'no_guarded_sibling_observed'
  | Extract<WitnessReplayOutcome, { readonly kind: 'refused' }>['reason']
/** The witnesses were sent (`null`), or why the host sent no complete witness. */
type WitnessMiss = GuardWitnessRefusal | null

const isAuthRefusal = (status: number): boolean => status === 401 || status === 403
/** A refusal, or a bounce the kernel may read as one (it alone tells a login sink from a success redirect). */
const mayBeGuard = (status: number): boolean =>
  isAuthRefusal(status) || (status >= 300 && status < 400)

/** The foreign-tenant denial and the credential-free setup denial of an anonymous private read (module doc). */
export async function brokerUnauthPrivateWitness(
  ports: MissingAuthWitnessPorts,
  probe: RecordedProveExchange,
  round: readonly RecordedProveExchange[],
): Promise<WitnessMiss> {
  const { personaMap } = ports.peerReplay
  if (probe.actorPersona !== ANONYMOUS_PERSONA) return 'probe_not_anonymous'
  if (!isReplaySafeReadMethod(probe.method) || !isHttp2xx(probe.status))
    return 'probe_not_served_read'
  const setups = round.filter(
    e =>
      e.roleTag === 'victimSetup' &&
      e.seq < probe.seq &&
      !isReplaySafeReadMethod(e.method) &&
      isHttp2xx(e.status),
  )
  const [setup] = setups
  if (setup === undefined || setups.length > 1)
    return setup === undefined ? 'owner_setup_unbound' : 'owner_setup_ambiguous'
  const ownerTenant = liveTenantOf(personaMap, setup.actorPersona)
  if (ownerTenant === null) return 'owner_tenant_unattested'
  // The anonymous prober holds no tenant, so the owner's is the only one to exclude.
  const peer = thirdTenantPeerOf(personaMap, ownerTenant, ownerTenant, probe.actorPersona)
  if (peer === null) return 'no_foreign_tenant_persona'
  const denied = await ports.peerReplay.replayAsPersona(peer, probe)
  if (!isPeerDenialStatus(denied.status)) return 'foreign_tenant_not_denied'
  const anon = await ports.replayAs(ANONYMOUS_PERSONA, setup)
  if (anon.kind === 'refused') return anon.reason
  return isAuthRefusal(anon.status) ? null : 'owner_setup_not_guarded'
}

/** The latest served create per same-verb direct sibling route of `probe`, by a live tenant persona. */
function observedSiblingCreates(
  ports: MissingAuthWitnessPorts,
  probe: RecordedProveExchange,
  exchanges: readonly RecordedRequestExchange[],
): readonly { readonly persona: string; readonly source: WitnessReplay }[] {
  const route = pathOf(probe.pathAndQuery)
  const byRoute = new Map<string, { readonly persona: string; readonly source: WitnessReplay }>()
  for (const e of exchanges) {
    const { persona } = e
    if (
      persona === undefined ||
      liveTenantOf(ports.peerReplay.personaMap, persona) === null ||
      canonicalMethod(e.method) !== canonicalMethod(probe.method) ||
      !isHttp2xx(e.status) ||
      !isDirectSiblingRoute(route, pathOf(e.pathAndQuery)) ||
      extractBaselineObjectIds(e.responseJson ?? tryParseJson(e.responseBody)).length === 0
    )
      continue
    const source: WitnessReplay = {
      actorPersona: persona,
      method: e.method,
      origin: e.origin,
      pathAndQuery: e.pathAndQuery,
      requestHeaders: e.requestHeaders ?? {},
      requestBody: e.requestBody,
    }
    byRoute.set(pathOf(e.pathAndQuery), { persona, source })
  }
  return [...byRoute.values()]
}

/** The guarded same-verb sibling of an anonymous create, refused anonymously and served to its own persona (module doc). */
export async function brokerSiblingGuard(
  ports: MissingAuthWitnessPorts,
  probe: RecordedProveExchange,
): Promise<WitnessMiss> {
  if (probe.actorPersona !== ANONYMOUS_PERSONA) return 'probe_not_anonymous'
  const served = isHttp2xx(probe.status) || exchangeIsPostRedirectGet(probe)
  if (isReplaySafeReadMethod(probe.method) || !served) return 'probe_not_served_write'
  const { roleWitnesses } = ports
  if (roleWitnesses.kind !== 'bound') return 'run_transcript_unbound'
  const transcript = roleWitnesses.sameOriginExchanges(probe.origin)
  if (transcript.kind === 'truncated') return 'run_transcript_truncated'
  for (const { persona, source } of observedSiblingCreates(ports, probe, transcript.exchanges)) {
    const anon = await ports.replayAs(ANONYMOUS_PERSONA, source)
    if (anon.kind === 'refused' || !mayBeGuard(anon.status)) continue
    const authed = await ports.replayAs(persona, source)
    if (authed.kind === 'sent' && isHttp2xx(authed.status)) return null
  }
  return 'no_guarded_sibling_observed'
}

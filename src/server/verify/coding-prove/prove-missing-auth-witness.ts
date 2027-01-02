/**
 * Host witnesses of a `missing_authentication` round (`layer: verify`; host sends only, the untouched kernel re-judges
 * the grown transcript). The first two answer a typed missing-control UNSAT the settlement already returned:
 *
 *   - {@link brokerUnauthPrivateWitness} (an anonymous read served the owner's canary, no publicness control): the
 *     probe's exact read as a tenant that is not the owner's, then (only once that tenant was refused) the owner's create
 *     replayed credential-free. A foreign tenant that IS served makes the object public to every caller, so nothing more
 *     is sent: the state-changing replay never reaches an app that shares the object.
 *   - {@link brokerSiblingGuard} (an anonymous create persisted, no guarded sibling): a create an authenticated persona
 *     was already served on a same-verb direct sibling route of the probe ({@link isDirectSiblingRoute}, the kernel's own
 *     relation), replayed credential-free and then (only once refused) as that same persona, so the kernel reads the
 *     refusal as auth-dependent. Only a recorded create is ever replayed ({@link statesCreate}): a sign-out, a toggle or
 *     a bulk action states none. No route is ever guessed; none observed sends nothing.
 *
 *   - {@link brokerVisitorReads} (an anonymous create that would confirm): the reads the app names for the control's object
 *     and every read that showed a member that object, each sent at most once signed out. What a visitor may read is
 *     open on purpose.
 *
 * Every replay blanks the round's minted secrets, and one that would present another principal's anti-forgery token is
 * never sent (its refusal could be the token's, not a missing principal's).
 */
import { unwrapOrThrow } from '../../core/fx/result.ts'
import { asRawCallerHeaders } from '../../core/http/header-planes.ts'
import { canonicalMethod, isReplaySafeReadMethod } from '../../core/http/method-semantics.ts'
import type { RecordedRequestExchange } from '../../core/ports/recorded-exchange.ts'
import { isDirectSiblingRoute } from '../../kernel/causal/anon-create-entitlement.ts'
import { isSafeRead, showsName } from '../../kernel/causal/anon-read-entitlement.ts'
import type { CreatedObject } from '../../kernel/causal/created-object-access.ts'
import { exchangeNamesCreatedLocation } from '../../kernel/support/typed-outcome.ts'
import { pathOf } from '../../kernel/support/missing-authentication-anon-carriers.ts'
import { isValidBaselineObjectId } from '../../kernel/support/value-provenance.ts'
import { extractBaselineObjectIds } from '../inline/live-tenancy-baseline-helpers.ts'
import type { HostFactLog } from '../../host-fact-log.ts'
import type { ReceiptTranscriptEntry } from '../../proof-receipt.ts'
import { ANONYMOUS_PERSONA } from './persona-aliases.ts'
import { withoutForeignAntiForgery } from './choreography/anon-control.ts'
import { runArmSandwich, type CausalArm } from './choreography/control-arm-builders.ts'
import { probeAnonReplayHeaders, type ReplayableProbe } from './prove-anon-replay-headers.ts'
import { activeDialOf } from './prove-fork-round-ledger.ts'
import { ROUND_DIAL } from './prove-fork-universe.ts'
import type { ProveHostCore } from './prove-host-core.ts'
import { hostPreProbeArmDispatch } from './prove-host-dispatch.ts'
import { universeStampOf } from './prove-prior-run-grants.ts'
import type { RoundState } from './prove-round-state.ts'
import {
  type ForeignPeerReplayPort,
  isPeerDenialStatus,
  peerReplayFailureText,
} from './choreography/neg-controls.ts'
import type { ProveRoleWitnessPort } from './prove-host-ports.ts'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'
import { tryParseJson } from './prove-sandbox-api.ts'
import { liveTenantOf, thirdTenantPeerOf } from './support/prove-armer-helpers.ts'
import type { WitnessReplay, WitnessReplayOutcome } from './support/anon-control-custody.ts'
import { isServedOk, isServedOrPrg, isWireOk, wireAuthDenialOf } from './support/wire-reading.ts'

/** The host seams a witness broker sends through. */
export interface MissingAuthWitnessPorts {
  /** One credential-swapping replay of a recorded request (`anonymous`: on the round's isolated control jar). */
  readonly replayAs: (persona: string, source: WitnessReplay) => Promise<WitnessReplayOutcome>
  readonly peerReplay: ForeignPeerReplayPort
  readonly roleWitnesses: ProveRoleWitnessPort
  readonly onCounter: (name: string) => void
}

/** Why the host sent no complete guard witness (closed). */
export type GuardWitnessRefusal =
  /** The probe's `actorPersona` is not the anonymous persona: the only condition behind this code in both brokers. */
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

/** The foreign-tenant denial and the credential-free setup denial of an anonymous private read (module doc). */
export async function brokerUnauthPrivateWitness(
  ports: MissingAuthWitnessPorts,
  probe: RecordedProveExchange,
  round: readonly RecordedProveExchange[],
): Promise<WitnessMiss> {
  const { personaMap } = ports.peerReplay
  if (probe.actorPersona !== ANONYMOUS_PERSONA) return 'probe_not_anonymous'
  if (!isReplaySafeReadMethod(probe.method) || !isWireOk(probe)) return 'probe_not_served_read'
  const setups = round.filter(
    e =>
      e.roleTag === 'victimSetup' &&
      e.seq < probe.seq &&
      !isReplaySafeReadMethod(e.method) &&
      isWireOk(e),
  )
  const [setup] = setups
  if (setup === undefined || setups.length > 1)
    return setup === undefined ? 'owner_setup_unbound' : 'owner_setup_ambiguous'
  const ownerTenant = liveTenantOf(personaMap, setup.actorPersona)
  if (ownerTenant === null) return 'owner_tenant_unattested'
  // The anonymous prober holds no tenant, so the owner's is the only one to exclude.
  const peer = thirdTenantPeerOf(personaMap, ownerTenant, ownerTenant, probe.actorPersona)
  if (peer === null) return 'no_foreign_tenant_persona'
  const replayed = await ports.peerReplay.replayAsPersona(peer, probe)
  // No answer ends the broker's whole step list (`dischargers.ts` `hostSends`).
  const denied = unwrapOrThrow(replayed, failure => new Error(peerReplayFailureText(failure)))
  if (!isPeerDenialStatus(denied.status)) return 'foreign_tenant_not_denied'
  const anon = await ports.replayAs(ANONYMOUS_PERSONA, setup)
  if (anon.kind === 'refused') return anon.reason
  return wireAuthDenialOf(anon.exchange).kind === 'denied' ? null : 'owner_setup_not_guarded'
}

const segmentsOf = (path: string): readonly string[] =>
  pathOf(path)
    .split('/')
    .filter(s => s !== '')

/**
 * The accepted write `e` states that it created an object: `201 Created`, an object id in its JSON body, or a
 * Post-Redirect-Get bounce to a direct child of the collection it posted to (`POST .../items` -> `.../items/42`, the
 * only redirect the kernel's sibling guard credits). A bounce anywhere else may be a sign-out or a bulk action.
 */
function statesCreate(e: RecordedRequestExchange): boolean {
  if (!isServedOrPrg(e)) return false
  if (e.status === 201) return true
  if (extractBaselineObjectIds(e.responseJson ?? tryParseJson(e.responseBody)).length > 0)
    return true
  const created = exchangeNamesCreatedLocation(e)
  return (
    created !== null &&
    segmentsOf(created.target.pathname).at(-2) === segmentsOf(e.pathAndQuery).at(-1)
  )
}

/**
 * The latest accepted create per same-verb direct sibling route of `probe`, by a live tenant persona. The `2xx` ones come
 * first: the kernel credits a served twin outright, a redirected one only on further reads.
 */
function observedSiblingCreates(
  ports: MissingAuthWitnessPorts,
  probe: RecordedProveExchange,
  exchanges: readonly RecordedRequestExchange[],
): readonly { readonly persona: string; readonly source: WitnessReplay }[] {
  const route = pathOf(probe.pathAndQuery)
  const served = new Map<string, { readonly persona: string; readonly source: WitnessReplay }>()
  const redirected: typeof served = new Map()
  for (const e of exchanges) {
    const { persona } = e
    if (
      persona === undefined ||
      liveTenantOf(ports.peerReplay.personaMap, persona) === null ||
      canonicalMethod(e.method) !== canonicalMethod(probe.method) ||
      !isDirectSiblingRoute(route, pathOf(e.pathAndQuery)) ||
      !statesCreate(e)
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
    const byRoute = isServedOk(e) ? served : redirected
    byRoute.set(pathOf(e.pathAndQuery), { persona, source })
  }
  return [...served.values(), ...redirected.values()]
}

/** The guarded same-verb sibling of an anonymous create, refused anonymously and accepted from its own persona (module doc). */
export async function brokerSiblingGuard(
  ports: MissingAuthWitnessPorts,
  probe: RecordedProveExchange,
): Promise<WitnessMiss> {
  if (probe.actorPersona !== ANONYMOUS_PERSONA) return 'probe_not_anonymous'
  const served = isServedOrPrg(probe)
  if (isReplaySafeReadMethod(probe.method) || !served) return 'probe_not_served_write'
  const { roleWitnesses } = ports
  if (roleWitnesses.kind !== 'bound') return 'run_transcript_unbound'
  const transcript = roleWitnesses.sameOriginExchanges(probe.origin)
  if (transcript.kind === 'truncated') return 'run_transcript_truncated'
  for (const { persona, source } of observedSiblingCreates(ports, probe, transcript.exchanges)) {
    const anon = await ports.replayAs(ANONYMOUS_PERSONA, source)
    if (anon.kind === 'refused') continue
    const denial = wireAuthDenialOf(anon.exchange)
    if (denial.kind === 'not_denied') continue
    const authed = await ports.replayAs(persona, source)
    if (authed.kind === 'sent' && isServedOrPrg(authed.exchange)) {
      ports.onCounter(`coding_prove.missing_auth.guard.${denial.basis}`)
      return null
    }
  }
  return 'no_guarded_sibling_observed'
}

/** One signed-out read: its method and target, and the recorded exchange whose headers it repeats without credentials. */
interface VisitorRead {
  readonly method: string
  readonly target: string
  readonly like: ReplayableProbe
}

/**
 * The fact-log reads that showed a signed-in caller the control's object: the round's, and the rest of the run's on the
 * same universe (a create may answer with an object that already stood). A short id shown before the create is another
 * object's, as the kernel reads it (`visitorAccessMiss`).
 */
export function memberReadsOf(
  factLog: HostFactLog,
  entries: readonly ReceiptTranscriptEntry[],
  controlId: string,
  object: CreatedObject,
): readonly ReceiptTranscriptEntry[] {
  const universeOf = (id: string): string => {
    const fact = factLog.getExchange(id)
    return fact === undefined ? '' : JSON.stringify(universeStampOf(factLog, fact).stateUniverse)
  }
  const at = entries.findIndex(e => e.exchangeId === controlId)
  return entries.filter(
    (e, i) =>
      at >= 0 &&
      (i > at || isValidBaselineObjectId(object.name)) &&
      isSafeRead(e.step) &&
      e.wireCredentialProvenance?.authenticated === true &&
      e.origin === entries[at]!.origin &&
      showsName(e.step, object.name) &&
      universeOf(e.exchangeId) === universeOf(controlId),
  )
}

/**
 * Reads the control's object signed out: where the app names it, and wherever a member was shown it. Each target is sent
 * once per round (the round's arm ledger adopts a repeated one). An unanswered read records nothing, so the kernel still
 * misses it and refuses.
 */
export async function brokerVisitorReads(
  core: ProveHostCore,
  state: RoundState,
  control: RecordedProveExchange,
  object: CreatedObject,
  shown: readonly ReceiptTranscriptEntry[],
): Promise<void> {
  const reads: readonly VisitorRead[] = [
    ...object.targets.map(target => ({ method: 'GET', target, like: control })),
    ...shown.map(({ exchangeId, step }) => ({
      method: step.method,
      target: step.pathAndQuery ?? '',
      like: {
        exchangeId,
        actorPersona: step.actor.handle ?? ANONYMOUS_PERSONA,
        requestHeaders: step.requestHeaders ?? {},
      },
    })),
  ]
  const arms: CausalArm[] = []
  for (const read of reads) {
    const url = `${control.origin}${read.target}`
    // The member's anti-forgery token says who asks as much as its session does.
    const { headers } = await withoutForeignAntiForgery(
      state,
      control.origin,
      activeDialOf(state.fork),
      {
        headers: asRawCallerHeaders(probeAnonReplayHeaders(core, read.like).headers),
        body: undefined,
      },
      name => core.onCounter?.(name),
    )
    arms.push({
      ...{ code: 'missing_auth_witness', placement: 'post_probe', role: null },
      persona: ANONYMOUS_PERSONA,
      request: { method: read.method, url, headers },
      demandKey: `visitor_read\0${read.method}\0${url}`,
    })
  }
  await runArmSandwich(
    state,
    {
      intent: state.settlementIntent,
      arms,
      onCounter: (name, delta) => core.onCounter?.(name, delta),
    },
    hostPreProbeArmDispatch(core, state, 'round', ROUND_DIAL),
  )
}

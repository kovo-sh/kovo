/**
 * RSR-W0 P1 #6 (`layer: verify`): the host-persona attribution of a run fact-log exchange.
 *
 * A host-signed-in persona (`user.loginAs`) rides the transport as another principal: the anonymous principal on its own
 * broker jar (`anonymous_jar` / `carrier_isolated`) or the base vault persona on its generation's upstream-login session
 * (`vault_persona`). The live egress therefore records the fact under that transport actor (`null` / the vault persona),
 * never the host persona id. The host send router (`hostPersonaSessionSend`) is the one place that knows which host
 * persona incarnation a hop rode, so it stamps that attribution beside the fact it just recorded (write-once, keyed on
 * the frozen fact object like `fact-credential-custody.ts`). `priorRunGrants` read it, so an ended round's host sign-in
 * traffic resolves to its tombstoned incarnation (tenant / role / fingerprint / creationSeq), never `actor: null`.
 *
 * Fail closed: a fact is attributed only when the transport returned its host fact-log id, the fact matches the sent
 * request's origin + method, it landed after the incarnation registered, and no attribution was stamped before.
 */
import { EXCHANGE_ID_HEADER } from '../../boundary/egress/gateway-headers.ts'
import type { RuntimeHttpRequest, RuntimeHttpResponse } from '../../core/ports/kovo-scan-runtime.ts'
import type { HostExchangeFact } from '../../host-fact-log.ts'
import type { ProveEvidenceBinding } from './prove-host-ports.ts'
import { evidenceFactLog } from './prove-host-ports.ts'
import { headerOf } from './prove-wire-diff.ts'
import type { HostPersonaIncarnation } from './prove-host-persona-sessions.ts'

/** The host persona id a hop rode as and the incarnation (sign-in) of that id it rode. */
export interface HostPersonaAttribution {
  readonly persona: string
  readonly incarnation: HostPersonaIncarnation
}

const FACT_HOST_PERSONA = new WeakMap<Readonly<HostExchangeFact>, HostPersonaAttribution>()

/** Live counters: a host-persona hop attributed on its fact, or left unattributed (no matching fact). */
export const HOST_PERSONA_FACT_ATTRIBUTED_COUNTER = 'coding_prove.host_persona.fact_attributed'
export const HOST_PERSONA_FACT_UNATTRIBUTED_COUNTER = 'coding_prove.host_persona.fact_unattributed'

/** The host persona attribution stamped on `fact` when it landed, `null` when none was. */
export function factHostPersonaOf(fact: Readonly<HostExchangeFact>): HostPersonaAttribution | null {
  return FACT_HOST_PERSONA.get(fact) ?? null
}

/**
 * Stamp the fact a host-persona hop just recorded (module doc); returns whether it was attributed. A transport with no
 * run fact log (`unbound` evidence) has no fact to attribute and reports `false`.
 */
export function attributeHostPersonaHop(
  evidence: ProveEvidenceBinding,
  sent: Pick<RuntimeHttpRequest, 'method' | 'url'>,
  res: RuntimeHttpResponse,
  attribution: HostPersonaAttribution,
): boolean {
  // Host-stamped by the recording transport over the target's own headers (never a target-authored id).
  const id = headerOf(res.headers, EXCHANGE_ID_HEADER)
  return attributeHostPersonaFact(evidence, sent, id, attribution)
}

/** {@link attributeHostPersonaHop} by the fact's own host id (a `kovo.ws` conversation's is minted before its send). */
export function attributeHostPersonaFact(
  evidence: ProveEvidenceBinding,
  sent: Pick<RuntimeHttpRequest, 'method' | 'url'>,
  id: string | undefined,
  attribution: HostPersonaAttribution,
): boolean {
  const factLog = evidenceFactLog(evidence)
  const fact = factLog === undefined || id === undefined ? undefined : factLog.getExchange(id)
  if (fact === undefined || FACT_HOST_PERSONA.has(fact)) return false
  const sentOrigin = URL.canParse(sent.url) ? new URL(sent.url).origin : null
  const matches =
    sentOrigin !== null &&
    URL.canParse(fact.origin) &&
    new URL(fact.origin).origin === sentOrigin &&
    fact.method.toUpperCase() === sent.method.toUpperCase() &&
    fact.seq > attribution.incarnation.creationSeq
  if (!matches) return false
  FACT_HOST_PERSONA.set(fact, Object.freeze({ ...attribution }))
  return true
}

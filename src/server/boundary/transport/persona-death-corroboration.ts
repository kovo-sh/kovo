/**
 * Persona liveness template and death corroboration (split from `persona-auth-custody.ts`): how an exchange is recorded
 * as a liveness template, when a known-`2xx` GET that now answers dead becomes the persona's liveness template, and
 * whether another known-good GET confirms a dead verdict. Each function takes only the custody stores it uses.
 */
import type { CustodyExchange } from './persona-auth-custody-types.ts'
import { wireCarrierSignature } from './persona-auth-lifecycle.ts'
import { personaCredentialCarrier } from './persona-credential-carrier.ts'
import type { CustodyHost, LivenessTemplate } from './persona-custody-host.ts'
import type { PersonaDeathAttribution } from './persona-death-attribution.ts'
import type { PersonaLivenessGate } from './persona-liveness-gate.ts'
import { livenessKey, sameLivenessRequest } from './persona-liveness-request.ts'

/** A `2xx` GET template with the wire credential carrier it rode. */
export type CarriedLivenessTemplate = LivenessTemplate & { readonly carrier: string }

export const livenessOf = (x: CustodyExchange): LivenessTemplate => ({
  origin: x.origin,
  pathAndQuery: x.pathAndQuery,
  template: x.template,
})
/** The exchange's wire credential-carrier signature (death-witness carrier parity). */
export const carrierOf = (x: CustodyExchange) =>
  wireCarrierSignature(personaCredentialCarrier(x.persona), x.wireCookies)

/** The custody's stores a promotion re-points (`livenessKey` keys for `demotedLiveness`). */
interface LivenessPromotionStores {
  readonly liveness: Pick<Map<string, LivenessTemplate>, 'get' | 'set'>
  readonly demotedLiveness: Pick<Set<string>, 'add'>
}

/** A previously-`2xx` GET now answering 401 / 419 / 440 becomes the persona's liveness template. */
export function promoteLiveness(
  s: LivenessPromotionStores,
  x: CustodyExchange,
  host: Pick<CustodyHost, 'event'>,
): void {
  const prev = s.liveness.get(x.personaKey)
  if (sameLivenessRequest(prev, x)) return
  if (prev) s.demotedLiveness.add(livenessKey(x.personaKey, prev))
  s.liveness.set(x.personaKey, livenessOf(x))
  host.event(
    'broker.persona_liveness_template_promoted',
    `Persona "${x.handle}" liveness template promoted to ${x.template}.`,
    { persona: x.handle, template: x.template, previous: prev?.template ?? null },
  )
}

/** The custody's stores a corroboration reads, plus the alive-probe clock it advances. */
interface DeathCorroborationStores {
  readonly okGets: ReadonlyMap<string, CarriedLivenessTemplate>
  readonly demotedLiveness: Pick<ReadonlySet<string>, 'has'>
  readonly lastAliveProbeAt: Pick<Map<string, number>, 'set'>
  readonly gate: Pick<PersonaLivenessGate, 'firstGated' | 'probe'>
  readonly attribution: Pick<PersonaDeathAttribution, 'noteWitnessMissing'>
}

/**
 * Structural death corroboration before a permanent death: the dead liveness verdict stands only when the persona's
 * newest OTHER anonymously-gated `2xx` GET (when one exists; never a superseded liveness template or public route)
 * answers dead too. Any other answer keeps the session (one restricted endpoint never bricks the persona). Another
 * query of the refused endpoint is asked only when no other endpoint is gated: it may share the refusal, yet it is
 * the only witness of an app that serves every page from one script. Carrier
 * parity: the witness's `2xx` rode the SAME wire credential carrier as the failed exchange, so a revoked API
 * bearer is never kept alive by an HTML route a jar cookie session authenticates.
 */
export async function corroborateDeath(
  s: DeathCorroborationStores,
  x: CustodyExchange,
  liveness: LivenessTemplate,
  host: CustodyHost,
): Promise<boolean> {
  const pk = x.personaKey
  const carrier = carrierOf(x)
  const newestFirst = [...s.okGets]
    .filter(
      ([key, t]) =>
        key.startsWith(`${pk}\0`) &&
        !sameLivenessRequest(t, liveness) &&
        !sameLivenessRequest(t, x) &&
        t.carrier === carrier &&
        !s.demotedLiveness.has(key),
    )
    .map(([, t]) => t)
    .reverse()
  const refusedEndpoint = (t: LivenessTemplate) =>
    t.template === liveness.template || t.template === x.template
  const candidates = [
    ...newestFirst.filter(t => !refusedEndpoint(t)),
    ...newestFirst.filter(refusedEndpoint),
  ]
  const witness = await s.gate.firstGated(x, candidates, host)
  if (!witness) return (s.attribution.noteWitnessMissing(x, liveness, host), true)
  const verdict = await s.gate.probe(x, witness, null, host)
  if (verdict === 'dead') return true
  if (verdict === 'alive') s.lastAliveProbeAt.set(pk, host.now())
  host.event(
    'broker.persona_auth.death_uncorroborated',
    `Persona "${x.handle}" liveness ${liveness.template} answered dead but ${witness.template} answered ${verdict}.`,
    { persona: x.handle, template: liveness.template, corroboration: witness.template, verdict },
  )
  return false
}

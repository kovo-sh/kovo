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

/**
 * A previously-`2xx` GET now answering 401 / 419 / 440 becomes the persona's liveness template (the caller has already
 * dropped it from `okGets`). The superseded one
 * was not refused: it stays a death-corroboration witness and is restored when it still answers `2xx`.
 */
export function promoteLiveness(
  templates: Pick<Map<string, LivenessTemplate>, 'get' | 'set'>,
  x: CustodyExchange,
  host: Pick<CustodyHost, 'event'>,
): void {
  const prev = templates.get(x.personaKey)
  if (sameLivenessRequest(prev, x)) return
  templates.set(x.personaKey, livenessOf(x))
  host.event(
    'broker.persona_liveness_template_promoted',
    `Persona "${x.handle}" liveness template promoted to ${x.template}.`,
    { persona: x.handle, template: x.template, previous: prev?.template ?? null },
  )
}

/** The custody's stores a corroboration reads, plus the template and alive-probe clock an alive witness re-points. */
interface DeathCorroborationStores {
  readonly liveness: Pick<Map<string, LivenessTemplate>, 'set'>
  /** Only GETs whose latest known answer is `2xx`: one that answers dead is deleted here, a new `2xx` re-admits it. */
  readonly okGets: Map<string, CarriedLivenessTemplate>
  readonly demotedLiveness: Pick<ReadonlySet<string>, 'has'>
  readonly lastAliveProbeAt: Pick<Map<string, number>, 'set'>
  readonly gate: Pick<PersonaLivenessGate, 'firstGated' | 'probe'>
  readonly attribution: Pick<PersonaDeathAttribution, 'noteWitnessMissing'>
}

/**
 * Structural death corroboration before a permanent death: the dead liveness verdict stands only when the persona's
 * newest OTHER anonymously-gated `2xx` GET (when one exists; never a public route)
 * answers dead too. Any other answer keeps the session (one restricted endpoint never bricks the persona), and a
 * witness still answering `2xx` becomes the liveness template in place of the refused one. Another
 * query of the refused endpoint is asked only when no other endpoint is gated: it may share the refusal, yet it is
 * the only witness of an app that serves every page from one script. Carrier
 * parity: the witness's `2xx` rode the SAME wire credential carrier as the failed exchange, so a revoked API
 * bearer is never kept alive by an HTML route a jar cookie session authenticates. The dead `liveness` and a witness
 * that answers dead both leave `okGets`, so neither can confirm a later death.
 */
export async function corroborateDeath(
  s: DeathCorroborationStores,
  x: CustodyExchange,
  liveness: LivenessTemplate,
  host: CustodyHost,
): Promise<boolean> {
  const pk = x.personaKey
  const carrier = carrierOf(x)
  s.okGets.delete(livenessKey(pk, liveness))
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
  const others = newestFirst.filter(t => !refusedEndpoint(t))
  const witness =
    (await s.gate.firstGated(x, others, host)) ??
    (await s.gate.firstGated(x, newestFirst.filter(refusedEndpoint), host))
  if (!witness) return (s.attribution.noteWitnessMissing(x, liveness, host), true)
  const verdict = await s.gate.probe(x, witness, null, host)
  if (verdict === 'dead') {
    s.okGets.delete(livenessKey(pk, witness))
    return true
  }
  if (verdict === 'alive') {
    s.lastAliveProbeAt.set(pk, host.now())
    const { origin, pathAndQuery, template } = witness
    s.liveness.set(pk, { origin, pathAndQuery, template })
  }
  host.event(
    'broker.persona_auth.death_uncorroborated',
    `Persona "${x.handle}" liveness ${liveness.template} answered dead but ${witness.template} answered ${verdict}.`,
    { persona: x.handle, template: liveness.template, corroboration: witness.template, verdict },
  )
  return false
}

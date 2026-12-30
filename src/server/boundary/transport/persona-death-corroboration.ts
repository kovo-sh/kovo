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

/** The persona's known-good GETs by latest known answer (`livenessKey` keys; one key is in at most one store). */
export interface KnownGetStores {
  /** GETs whose latest known answer is `2xx`. */
  readonly okGets: Map<string, CarriedLivenessTemplate>
  /**
   * GETs that answered `2xx` before and dead since. Whether the page or the whole session was refused is unknown (an
   * outage heals), so they are kept as last-resort death witnesses until they answer `2xx` again.
   */
  readonly refusedGets: Map<string, CarriedLivenessTemplate>
}

/** A known-good GET answered dead: it leaves `okGets` for `refusedGets`. `false` = it was not known good. */
export function retireOkGet(s: KnownGetStores, key: string): boolean {
  const known = s.okGets.get(key)
  if (known === undefined) return false
  s.okGets.delete(key)
  s.refusedGets.set(key, known)
  return true
}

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
 * retired it from `okGets`). The superseded one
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
interface DeathCorroborationStores extends KnownGetStores {
  readonly liveness: Pick<Map<string, LivenessTemplate>, 'set'>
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
 * that answers dead are retired from `okGets`: a refused page never confirms a death while a page last answered `2xx`
 * is gated. With no such page left, every refused one is asked again before the death stands: one refused by an
 * outage that healed since still proves the session, and another dead answer from a refused page proves nothing.
 */
export async function corroborateDeath(
  s: DeathCorroborationStores,
  x: CustodyExchange,
  liveness: LivenessTemplate,
  host: CustodyHost,
): Promise<boolean> {
  const pk = x.personaKey
  const carrier = carrierOf(x)
  const refusedEndpoint = (t: LivenessTemplate) =>
    t.template === liveness.template || t.template === x.template
  retireOkGet(s, livenessKey(pk, liveness))
  const stillRefused = new Set<string>()
  const witnessIn = async (store: ReadonlyMap<string, CarriedLivenessTemplate>) => {
    const newestFirst = [...store]
      .filter(
        ([key, t]) =>
          key.startsWith(`${pk}\0`) &&
          !sameLivenessRequest(t, liveness) &&
          !sameLivenessRequest(t, x) &&
          t.carrier === carrier &&
          !s.demotedLiveness.has(key) &&
          !stillRefused.has(key),
      )
      .map(([, t]) => t)
      .reverse()
    const others = newestFirst.filter(t => !refusedEndpoint(t))
    return (
      (await s.gate.firstGated(x, others, host)) ??
      (await s.gate.firstGated(x, newestFirst.filter(refusedEndpoint), host))
    )
  }
  let witness = await witnessIn(s.okGets)
  let verdict = witness && (await s.gate.probe(x, witness, null, host))
  if (witness && verdict === 'dead') {
    retireOkGet(s, livenessKey(pk, witness))
    return true
  }
  while (!witness || verdict === 'dead') {
    if (witness) stillRefused.add(livenessKey(pk, witness))
    witness = await witnessIn(s.refusedGets)
    if (!witness) return (s.attribution.noteWitnessMissing(x, liveness, host), true)
    verdict = await s.gate.probe(x, witness, null, host)
  }
  if (verdict === 'alive') {
    const witnessKey = livenessKey(pk, witness)
    if (s.refusedGets.delete(witnessKey)) s.okGets.set(witnessKey, witness)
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

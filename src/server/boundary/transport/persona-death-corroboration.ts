/**
 * Persona liveness template and death corroboration (split from `persona-auth-custody.ts`): how an exchange is recorded
 * as a liveness template, when a known-`2xx` GET that now answers dead becomes the persona's liveness template, and
 * whether the persona's other witnessed GETs confirm a dead verdict. Each function takes only the custody stores it uses.
 */
import type { CustodyExchange } from './persona-auth-custody-types.ts'
import { wireCarrierSignature } from './persona-auth-lifecycle.ts'
import { personaCredentialCarrier } from './persona-credential-carrier.ts'
import type { CustodyHost, LivenessTemplate } from './persona-custody-host.ts'
import type { PersonaDeathAttribution } from './persona-death-attribution.ts'
import { type PersonaLivenessGate, routeFair } from './persona-liveness-gate.ts'
import { livenessKey, sameLivenessRequest } from './persona-liveness-request.ts'
import type { PersonaWitnessStore, WitnessedGetStatus } from './persona-ok-gets.ts'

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
 * marked it refused, and calls this only when it was `ok` until now). The superseded one was not refused: it stays a
 * death-corroboration witness and is restored when it still answers `2xx`.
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
  readonly witnesses: Pick<PersonaWitnessStore, 'candidatesFor' | 'markOk' | 'markRefused'>
  readonly lastAliveProbeAt: Pick<Map<string, number>, 'set'>
  readonly gate: Pick<PersonaLivenessGate, 'gated' | 'orderByVerdict' | 'probe'>
  readonly attribution: Pick<PersonaDeathAttribution, 'noteWitnessMissing'>
}

/**
 * Structural death corroboration before a permanent death. One page that does not answer dead proves the session
 * alive; only every page answering dead proves it ended. So each other witnessed GET of the persona is asked in turn,
 * and the first answer other than dead keeps the session: several pages refused at once never brick it. A witness
 * answering `2xx` becomes the liveness template in place of the refused one.
 *
 * Order: pages last answered `2xx` before refused ones (an outage that healed since may have refused those), and in
 * each, other routes before other queries of the refused route (they may share its refusal, yet are the only witnesses
 * of an app that serves every page from one script). Public pages are never asked. Carrier parity: a witness's `2xx`
 * rode the SAME wire credential carrier as the failed exchange, so a revoked API bearer is never kept alive by an HTML
 * route a jar cookie session authenticates.
 */
export async function corroborateDeath(
  s: DeathCorroborationStores,
  x: CustodyExchange,
  liveness: LivenessTemplate,
  host: CustodyHost,
): Promise<boolean> {
  const pk = x.personaKey
  const carrier = carrierOf(x)
  s.witnesses.markRefused(livenessKey(pk, liveness))
  const eligible = s.witnesses
    .candidatesFor(pk)
    .filter(
      w =>
        w.carrier === carrier &&
        !sameLivenessRequest(w.template, liveness) &&
        !sameLivenessRequest(w.template, x),
    )
  const refusedRoute = (t: LivenessTemplate) =>
    t.template === liveness.template || t.template === x.template
  const tier = (status: WitnessedGetStatus, sameRoute: boolean) =>
    eligible
      .filter(w => w.status === status && refusedRoute(w.template) === sameRoute)
      .map(w => w.template)
  const tiers = [tier('ok', false), tier('ok', true), tier('refused', false), tier('refused', true)]
  let probedDead = 0
  for (const candidates of tiers)
    for (const witness of s.gate.orderByVerdict(pk, routeFair(candidates))) {
      if (!(await s.gate.gated(x, witness, host))) continue
      const verdict = await s.gate.probe(x, witness, null, host)
      const witnessKey = livenessKey(pk, witness)
      if (verdict === 'dead') {
        s.witnesses.markRefused(witnessKey)
        probedDead += 1
        continue
      }
      if (verdict === 'alive') {
        s.witnesses.markOk(witnessKey)
        s.lastAliveProbeAt.set(pk, host.now())
        s.liveness.set(pk, witness)
      }
      host.event(
        'broker.persona_auth.death_uncorroborated',
        `Persona "${x.handle}" liveness ${liveness.template} answered dead but ${witness.template} answered ${verdict}.`,
        {
          persona: x.handle,
          template: liveness.template,
          corroboration: witness.template,
          verdict,
        },
      )
      return false
    }
  if (probedDead === 0) s.attribution.noteWitnessMissing(x, liveness, host)
  return true
}

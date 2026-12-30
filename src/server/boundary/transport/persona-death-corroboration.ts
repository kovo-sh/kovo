/**
 * Persona liveness template and death corroboration (split from `persona-auth-custody.ts`): how an exchange is recorded
 * as a liveness template, when a known-`2xx` GET that now answers dead becomes the persona's liveness template, and
 * whether the persona's other witnessed GETs confirm a dead verdict. Each function takes only the custody stores it uses.
 */
import { PERSONA_SESSION_KEEPER_LIMITS } from '../../core/budgets/run-safety-budgets-auth.ts'
import type { CustodyExchange } from './persona-auth-custody-types.ts'
import { wireCarrierSignature } from './persona-auth-lifecycle.ts'
import { personaCredentialCarrier } from './persona-credential-carrier.ts'
import type { CustodyHost, LivenessProbeOutcome, LivenessTemplate } from './persona-custody-host.ts'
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
  readonly liveness: Pick<Map<string, LivenessTemplate>, 'get' | 'set'>
  readonly witnesses: Pick<PersonaWitnessStore, 'candidatesFor' | 'markOk' | 'markRefused'>
  readonly lastAliveProbeAt: Pick<Map<string, number>, 'set'>
  readonly gate: Pick<PersonaLivenessGate, 'gated' | 'orderByVerdict' | 'probe'>
  readonly attribution: Pick<PersonaDeathAttribution, 'noteWitnessMissing'>
}

/** The liveness template's own answer that opens a death decision; any other answer keeps the session. */
export interface SuspectedDeath {
  readonly liveness: LivenessTemplate
  readonly verdict: Extract<LivenessProbeOutcome, 'dead' | 'as_signed_out'>
}

/**
 * How many pages must answer dead: `one_page` for a persona that can re-mint (a wrong death costs one login),
 * `every_page` for one about to die permanently.
 */
export type DeathQuorum = 'one_page' | 'every_page'

/**
 * `dead`: confirmed, `liveness` = a page that answered dead (the persona's template from now on). `kept`: a page answered
 * otherwise, or the caller gave up. `no_say`: no asked page can tell a dead session from a live one, as if the persona
 * had no liveness template.
 */
export type DeathDecision =
  | { readonly kind: 'dead'; readonly liveness: LivenessTemplate }
  | { readonly kind: 'kept' }
  | { readonly kind: 'no_say' }

interface WitnessAnswer {
  readonly witness: LivenessTemplate
  readonly verdict: LivenessProbeOutcome
}

/**
 * `ordered` in waves that each ask as many witnesses as were asked before (1, 1, 2, 4, 8, ...): a live session is asked
 * no page beyond the first two when one of them answers, a dead one costs few round trips.
 */
function* doublingWaves<T>(ordered: readonly T[]): Generator<readonly T[]> {
  for (let asked = 0; asked < ordered.length;) {
    const width = Math.min(Math.max(1, asked), PERSONA_SESSION_KEEPER_LIMITS.corroborationWaveWidth)
    yield ordered.slice(asked, asked + width)
    asked += width
  }
}

/**
 * The ONE decision whether a refused persona's session is dead, whatever its liveness template answered. A `dead` template
 * settles a `one_page` quorum alone. Otherwise the other witnessed GETs of the persona are asked in
 * {@link doublingWaves}, and the first answer other than dead (in order, whichever arrives first) keeps the session:
 * several pages refused at once never brick it. A witness answering `2xx` becomes the liveness template in place of the
 * refused one. A page answering `as_signed_out` has no say, the template included, so the others decide; when one had no
 * say and none answered dead beside the refused exchange itself, the decision is `no_say`.
 *
 * A caller that gives up mid-walk leaves the death undecided (`kept`, reported): its cut-off probes are no live
 * witness, and the pages not asked yet may still answer. The pages that answered dead are refused from then on and the
 * controls are kept, so the next refusal starts with the pages not asked yet.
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
  suspected: SuspectedDeath,
  quorum: DeathQuorum,
  host: CustodyHost,
): Promise<DeathDecision> {
  const { liveness } = suspected
  const templateDead = suspected.verdict === 'dead'
  if (templateDead && quorum === 'one_page') return { kind: 'dead', liveness }
  const pk = x.personaKey
  const carrier = carrierOf(x)
  if (templateDead) s.witnesses.markRefused(livenessKey(pk, liveness))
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
  let firstDead = templateDead ? liveness : undefined
  let noSay: WitnessAnswer | undefined = templateDead
    ? undefined
    : { witness: liveness, verdict: suspected.verdict }
  for (const candidates of tiers)
    for (const wave of doublingWaves(s.gate.orderByVerdict(pk, routeFair(candidates)))) {
      // Every control of the wave settles first, so its persona probes go out in priority order.
      const gated = await Promise.all(wave.map(w => s.gate.gated(x, w, host)))
      const answers = await Promise.all(
        wave
          .filter((_, i) => gated[i])
          .map(async witness => ({ witness, verdict: await s.gate.probe(x, witness, null, host) })),
      )
      const aborted = host.callerAborted()
      let live: WitnessAnswer | undefined
      for (const { witness, verdict } of answers) {
        if (verdict === 'dead') {
          s.witnesses.markRefused(livenessKey(pk, witness))
          probedDead += 1
          firstDead ??= witness
        } else if (verdict === 'as_signed_out') noSay ??= { witness, verdict }
        else if (!aborted || verdict !== 'inconclusive') live ??= { witness, verdict }
      }
      if (live) {
        keepAlive(s, x, suspected, live, host)
        return { kind: 'kept' }
      }
      if (aborted) {
        host.event(
          'broker.persona_auth.death_corroboration_aborted',
          `Persona "${x.handle}" death on ${liveness.template} is undecided: the caller gave up during its corroboration.`,
          {
            ...{ persona: x.handle, template: liveness.template },
            ...{ probedDead, witnesses: eligible.length },
          },
        )
        return { kind: 'kept' }
      }
      if (firstDead && quorum === 'one_page') return confirmed(s, x, firstDead, host)
    }
  // The refused exchange is no second page: only a template asked beside it confirms the death without a witness.
  const templateAsked = templateDead && !sameLivenessRequest(liveness, x)
  if (!firstDead || (noSay && probedDead === 0 && !templateAsked)) {
    if (noSay) reportUnconfirmed(x, suspected, noSay, host)
    return { kind: 'no_say' }
  }
  if (probedDead === 0) s.attribution.noteWitnessMissing(x, liveness, host)
  return confirmed(s, x, firstDead, host)
}

/** The death is confirmed on `dead`: a page that answered so replaces a template that has no say. */
function confirmed(
  s: Pick<DeathCorroborationStores, 'liveness'>,
  x: CustodyExchange,
  dead: LivenessTemplate,
  host: CustodyHost,
): DeathDecision {
  promoteLiveness(s.liveness, { ...x, ...dead }, host)
  return { kind: 'dead', liveness: dead }
}

/** A witness that did not confirm the death keeps the session; one answering `2xx` becomes the liveness template. */
function keepAlive(
  s: DeathCorroborationStores,
  x: CustodyExchange,
  suspected: SuspectedDeath,
  answer: WitnessAnswer,
  host: CustodyHost,
): void {
  const { witness, verdict } = answer
  const pk = x.personaKey
  if (verdict === 'alive') {
    s.witnesses.markOk(livenessKey(pk, witness))
    s.lastAliveProbeAt.set(pk, host.now())
    s.liveness.set(pk, witness)
  }
  reportUnconfirmed(x, suspected, answer, host)
}

function reportUnconfirmed(
  x: CustodyExchange,
  { liveness, verdict: answered }: SuspectedDeath,
  { witness, verdict }: WitnessAnswer,
  host: CustodyHost,
): void {
  host.event(
    'broker.persona_auth.death_uncorroborated',
    `Persona "${x.handle}" death is unconfirmed: liveness ${liveness.template} answered ${answered}, ${witness.template} ${verdict}.`,
    {
      persona: x.handle,
      template: liveness.template,
      corroboration: witness.template,
      verdict,
    },
  )
}

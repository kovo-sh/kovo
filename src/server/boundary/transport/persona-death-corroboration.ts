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
import type { PersonaWitnessStore, WalkOutcome, WitnessedGetStatus } from './persona-ok-gets.ts'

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
  readonly witnesses: Pick<
    PersonaWitnessStore,
    'candidatesFor' | 'markOk' | 'markRefused' | 'recordWalkOutcome' | 'walkOutcomeOf' | 'clearWalk'
  >
  readonly lastAliveProbeAt: Pick<Map<string, number>, 'set'>
  readonly gate: Pick<PersonaLivenessGate, 'controlKind' | 'orderByVerdict' | 'probe'>
  readonly attribution: Pick<PersonaDeathAttribution, 'noteWitnessMissing'>
}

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
 * Structural death corroboration before a permanent death. One page that does not answer dead proves the session
 * alive; only pages answering dead, and none alive, prove it ended. So the other witnessed GETs of the persona are asked in
 * {@link doublingWaves}, and the first answer that is neither dead nor `as_signed_out` (in order, whichever arrives
 * first) keeps the session: several pages refused at once never brick it. A witness answering `2xx` becomes the liveness
 * template in place of the refused one.
 *
 * A page answering `as_signed_out` (gone or down for everyone, or hidden from signed-out callers) counts for neither
 * side. Neither does a page whose signed-out control got no usable answer (server busy or down, probe failed): the
 * persona is not sent there, which would only double the load, and a resumed walk asks it again. When no page answered
 * dead and some counted for neither side, the death stays undecided (`false`).
 *
 * A caller that gives up mid-walk leaves the death undecided (`false`, reported): its cut-off probes are no live
 * witness, and the pages not asked yet may still answer. The answers and the controls it did get are kept, so the next
 * refusal asks only the pages still open and a long walk ends however often it is cut short.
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
  let probedDead = 0
  let uninformative = 0
  let noSay: WitnessAnswer | undefined
  const count = (witness: LivenessTemplate, verdict: WalkOutcome) => {
    if (verdict === 'dead') probedDead += 1
    else {
      uninformative += 1
      noSay ??= { witness, verdict }
    }
  }
  const open = eligible.filter(w => {
    const known = s.witnesses.walkOutcomeOf(pk, livenessKey(pk, w.template))
    if (known !== undefined) count(w.template, known)
    return known === undefined
  })
  const tier = (status: WitnessedGetStatus, sameRoute: boolean) =>
    open
      .filter(w => w.status === status && refusedRoute(w.template) === sameRoute)
      .map(w => w.template)
  const tiers = [tier('ok', false), tier('ok', true), tier('refused', false), tier('refused', true)]
  for (const candidates of tiers)
    for (const wave of doublingWaves(s.gate.orderByVerdict(pk, routeFair(candidates)))) {
      // Every control of the wave settles first, so its persona probes go out in priority order.
      const controls = await Promise.all(wave.map(w => s.gate.controlKind(x, w, host)))
      uninformative += controls.filter(kind => kind === 'transient' || kind === 'failed').length
      const answers = await Promise.all(
        wave
          .filter((_, i) => controls[i] === 'gated')
          .map(async witness => ({ witness, verdict: await s.gate.probe(x, witness, null, host) })),
      )
      const aborted = host.callerAborted()
      let live: WitnessAnswer | undefined
      for (const { witness, verdict } of answers) {
        if (verdict === 'dead' || verdict === 'as_signed_out') {
          const key = livenessKey(pk, witness)
          s.witnesses.markRefused(key)
          s.witnesses.recordWalkOutcome(pk, key, verdict)
          count(witness, verdict)
        } else if (!aborted || verdict !== 'inconclusive') live ??= { witness, verdict }
      }
      if (live) {
        s.witnesses.clearWalk(pk)
        keepAlive(s, x, liveness, live, host)
        return false
      }
      if (aborted) {
        host.event(
          'broker.persona_auth.death_corroboration_aborted',
          `Persona "${x.handle}" death on ${liveness.template} is undecided: the caller gave up during its corroboration.`,
          {
            ...{ persona: x.handle, template: liveness.template },
            ...{ probedDead, uninformative, witnesses: eligible.length },
          },
        )
        return false
      }
    }
  s.witnesses.clearWalk(pk)
  if (probedDead === 0 && uninformative > 0) {
    if (noSay) keepAlive(s, x, liveness, noSay, host)
    return false
  }
  if (probedDead === 0) s.attribution.noteWitnessMissing(x, liveness, host)
  return true
}

/** A witness that did not confirm the death keeps the session; one answering `2xx` becomes the liveness template. */
function keepAlive(
  s: DeathCorroborationStores,
  x: CustodyExchange,
  liveness: LivenessTemplate,
  { witness, verdict }: WitnessAnswer,
  host: CustodyHost,
): void {
  const pk = x.personaKey
  if (verdict === 'alive') {
    s.witnesses.markOk(livenessKey(pk, witness))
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
}

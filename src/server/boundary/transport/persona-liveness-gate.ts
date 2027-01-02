/**
 * Anonymous-control gate of persona liveness witnesses (C-LIVENESS-PUBLIC): a persona `2xx` GET is trusted as a
 * liveness / session-concurrency / death-corroboration witness only once ONE credential-free GET of the exact same
 * request (no persona, no redirect following) answered non-`2xx` (401 / 403 / login redirect / ...) or a `2xx` that
 * immediately refreshes to another page (a redirect in HTML). A route that answers any other `2xx` anonymously (a public landing page or status endpoint) can never tell a dead session from a live one,
 * so it is recorded public for the run and never trusted. A failed anonymous probe, or one the server was too busy or
 * down to answer (429 / 502 / 503 / 504), proves nothing (not memoized).
 * Every persona liveness probe runs through {@link PersonaLivenessGate.probe}: the same first-hop GET as its control,
 * judged against it (a persona login redirect identical to the control's = a dead session).
 */
import type {
  CustodyHost,
  LivenessFirstHop,
  LivenessProbeOutcome,
  LivenessTemplate,
} from './persona-custody-host.ts'
import { livenessKey } from './persona-liveness-request.ts'
import type { PersonaWitnessStore, WitnessedGetStatus } from './persona-ok-gets.ts'

/** What asking a page signed out proved: `transient` (server busy or down) and `failed` (no answer) prove nothing. */
type ControlAnswer =
  | { readonly kind: 'public' }
  | { readonly kind: 'gated'; readonly control: LivenessFirstHop }
  | { readonly kind: 'transient' }
  | { readonly kind: 'failed' }
/** The answers that hold for the run. */
type GateVerdict = Extract<ControlAnswer, { readonly kind: 'public' | 'gated' }>
type GatePersona = { readonly personaKey: string; readonly handle: string }

/** The custody's liveness stores the gate reads and re-points. */
export interface LivenessStores {
  readonly liveness: Map<string, LivenessTemplate>
  readonly witnesses: Pick<PersonaWitnessStore, 'candidatesFor'>
}

/** The server was rate limiting or down when it answered: whether the page needs a sign-in stays unknown. */
const isTransientAnswer = ({ status, redirect }: LivenessFirstHop): boolean =>
  redirect === null && (status === 429 || status === 502 || status === 503 || status === 504)

/** One query of every route before a second query of any; `candidates` order within a rank. */
export function routeFair<T extends Pick<LivenessTemplate, 'template'>>(
  candidates: readonly T[],
): T[] {
  return [...Map.groupBy(candidates, t => t.template).values()]
    .flatMap(queries => queries.map((t, rank) => ({ t, rank })))
    .sort((a, b) => a.rank - b.rank)
    .map(({ t }) => t)
}

/** Run-scoped memo `livenessKey -> gated (with its anonymous first hop) | public` of liveness controls. */
export class PersonaLivenessGate {
  private readonly verdicts = new Map<string, GateVerdict>()

  /** The exact request was proven to answer `2xx` anonymously (never a witness for this persona in this run). */
  isPublic(personaKey: string, t: Pick<LivenessTemplate, 'template' | 'pathAndQuery'>): boolean {
    return this.verdicts.get(livenessKey(personaKey, t))?.kind === 'public'
  }

  /** `true` once an anonymous GET of `t` proved it gated; issues that probe at most once per verdict. */
  async gated(x: GatePersona, t: LivenessTemplate, host: CustodyHost): Promise<boolean> {
    return (await this.controlKind(x, t, host)) === 'gated'
  }

  /** What the anonymous GET of `t` proved; only `gated` and `public` are memoized. */
  async controlKind(
    x: GatePersona,
    t: LivenessTemplate,
    host: CustodyHost,
  ): Promise<ControlAnswer['kind']> {
    return (await this.control(x, t, host)).kind
  }

  /**
   * Persona liveness probe of an anonymously-gated template (`headers` = candidate persona headers, `null` = current
   * ones), judged against the template's anonymous first hop; a public or unproven template is `inconclusive`.
   */
  async probe(
    x: GatePersona,
    t: LivenessTemplate,
    headers: Record<string, string> | null,
    host: CustodyHost,
  ): Promise<LivenessProbeOutcome> {
    const answer = await this.control(x, t, host)
    return answer.kind === 'gated' ? host.probe(t, headers, answer.control) : 'inconclusive'
  }

  /** The anonymous control of `t`, with its first hop when gated; one probe per memoized verdict. */
  private async control(
    x: GatePersona,
    t: LivenessTemplate,
    host: CustodyHost,
  ): Promise<ControlAnswer> {
    const key = livenessKey(x.personaKey, t)
    const known = this.verdicts.get(key)
    if (known) return known
    const control = await host.probeAnonymous(t)
    if (control === null) return { kind: 'failed' }
    if (isTransientAnswer(control)) return { kind: 'transient' }
    const { status } = control
    const verdict: GateVerdict =
      status >= 200 && status < 300 && control.redirect === null
        ? { kind: 'public' }
        : { kind: 'gated', control }
    this.verdicts.set(key, verdict)
    if (verdict.kind === 'public')
      host.event(
        'broker.persona_liveness_public_rejected',
        `Persona "${x.handle}" witness ${t.template} answers ${status} anonymously; never a liveness witness.`,
        { persona: x.handle, template: t.template, anonymousStatus: status },
      )
    return verdict
  }

  /** `candidates` already proven gated (no new control), then the ones not asked yet; public ones are left out. */
  orderByVerdict<T extends LivenessTemplate>(personaKey: string, candidates: readonly T[]): T[] {
    const kindOf = (t: T) => this.verdicts.get(livenessKey(personaKey, t))?.kind
    return [
      ...candidates.filter(t => kindOf(t) === 'gated'),
      ...candidates.filter(t => kindOf(t) === undefined),
    ]
  }

  /**
   * An anonymously-gated template of `candidates`, or `undefined`: one already proven gated (no probe), else the first
   * a new control proves, asked fairly between routes ({@link routeFair}), so a public list page never stands between
   * the persona and another route's witness. Every candidate is asked before `undefined`: a sampled walk would lose the
   * persona's only witness. The cost is bounded by the witness store, and each verdict is memoized for the run.
   */
  async firstGated<T extends LivenessTemplate>(
    x: GatePersona,
    candidates: readonly T[],
    host: CustodyHost,
  ): Promise<T | undefined> {
    for (const t of this.orderByVerdict(x.personaKey, routeFair(candidates)))
      if (await this.gated(x, t, host)) return t
    return undefined
  }

  /**
   * The persona's liveness template once anonymously gated (`undefined` while unproven or none is gated): a template
   * proven public is replaced by the newest gated witnessed GET, one still answering `2xx` before a refused one.
   */
  async liveness(
    x: GatePersona,
    s: LivenessStores,
    host: CustodyHost,
  ): Promise<LivenessTemplate | undefined> {
    const pk = x.personaKey
    const current = s.liveness.get(pk)
    if (!current || (await this.gated(x, current, host))) return current
    if (!this.isPublic(pk, current)) return undefined
    s.liveness.delete(pk)
    const witnessed = s.witnesses.candidatesFor(pk)
    const last = (status: WitnessedGetStatus) =>
      witnessed.filter(w => w.status === status).map(w => w.template)
    const next =
      (await this.firstGated(x, last('ok'), host)) ??
      (await this.firstGated(x, last('refused'), host))
    if (!next) return undefined
    s.liveness.set(pk, next)
    host.event(
      'broker.persona_liveness_template_promoted',
      `Persona "${x.handle}" liveness template promoted to ${next.template} (public ${current.template}).`,
      { persona: x.handle, template: next.template, previous: current.template },
    )
    return next
  }

  disposeRun(runKey: string): void {
    const prefix = `${runKey}\0`
    for (const key of [...this.verdicts.keys()])
      if (key.startsWith(prefix)) this.verdicts.delete(key)
  }
}

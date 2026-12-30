/**
 * Anonymous-control gate of persona liveness witnesses (C-LIVENESS-PUBLIC): a persona `2xx` GET is trusted as a
 * liveness / session-concurrency / death-corroboration witness only once ONE credential-free GET of the exact same
 * request (no persona, no redirect following) answered non-`2xx` (401 / 403 / login redirect / ...) or a `2xx` that
 * immediately refreshes to another page (a redirect in HTML). A route that answers any other `2xx` anonymously (a public landing page or status endpoint) can never tell a dead session from a live one,
 * so it is recorded public for the run and never trusted. A failed anonymous probe proves nothing (not memoized).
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

type GateVerdict =
  | { readonly kind: 'public' }
  | { readonly kind: 'gated'; readonly control: LivenessFirstHop }
type GatePersona = { readonly personaKey: string; readonly handle: string }

/** The custody's liveness stores the gate reads and re-points ({@link livenessKey} keys for the GET stores). */
export interface LivenessStores {
  readonly liveness: Map<string, LivenessTemplate>
  /** Liveness templates proven public (never witnesses). */
  readonly demoted: Set<string>
  /** Every persona `2xx` GET in insertion order (oldest first). */
  readonly okGets: ReadonlyMap<string, LivenessTemplate>
}

/** Run-scoped memo `livenessKey -> gated (with its anonymous first hop) | public` of liveness controls. */
export class PersonaLivenessGate {
  private readonly verdicts = new Map<string, GateVerdict>()

  /** The exact request was proven to answer `2xx` anonymously (never a witness for this persona in this run). */
  isPublic(personaKey: string, t: Pick<LivenessTemplate, 'template' | 'pathAndQuery'>): boolean {
    return this.verdicts.get(livenessKey(personaKey, t))?.kind === 'public'
  }

  /** `true` once an anonymous GET of `t` answered non-`2xx`; issues that probe at most once per verdict. */
  async gated(x: GatePersona, t: LivenessTemplate, host: CustodyHost): Promise<boolean> {
    return (await this.control(x, t, host)) !== undefined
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
    const control = await this.control(x, t, host)
    return control ? host.probe(t, headers, control) : 'inconclusive'
  }

  /** The anonymous first hop of a gated `t` (`undefined` = public or unproven); one probe per memoized verdict. */
  private async control(
    x: GatePersona,
    t: LivenessTemplate,
    host: CustodyHost,
  ): Promise<LivenessFirstHop | undefined> {
    const key = livenessKey(x.personaKey, t)
    const known = this.verdicts.get(key)
    if (known) return known.kind === 'gated' ? known.control : undefined
    const control = await host.probeAnonymous(t)
    if (control === null) return undefined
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
    return verdict.kind === 'gated' ? control : undefined
  }

  /**
   * An anonymously-gated template of `candidates`, or `undefined`: the first already proven gated (no probe), else the
   * first a new control proves. One query of every route is asked before a second query of any, so a public list page
   * never stands between the persona and another route's witness. Every candidate is asked before `undefined`, which
   * the caller reads as "no witness exists" and lets a permanent death stand: a sampled walk would kill a live persona.
   * The cost is bounded by the custody's candidate store, and each verdict is memoized for the run.
   */
  async firstGated<T extends LivenessTemplate>(
    x: GatePersona,
    candidates: readonly T[],
    host: CustodyHost,
  ): Promise<T | undefined> {
    const verdictOf = (t: T) => this.verdicts.get(livenessKey(x.personaKey, t))
    const proven = candidates.find(t => verdictOf(t)?.kind === 'gated')
    if (proven) return proven
    const unasked = candidates.filter(t => verdictOf(t) === undefined)
    const fair = [...Map.groupBy(unasked, t => t.template).values()]
      .flatMap(queries => queries.map((t, rank) => ({ t, rank })))
      .sort((a, b) => a.rank - b.rank)
    for (const { t } of fair) if (await this.gated(x, t, host)) return t
    return undefined
  }

  /**
   * The persona's liveness template once anonymously gated (`undefined` while unproven or none is gated): a template
   * proven public is demoted and replaced by the newest gated, non-demoted `2xx` GET of the persona.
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
    s.demoted.add(livenessKey(pk, current))
    const candidates = [...s.okGets]
      .filter(([key]) => key.startsWith(`${pk}\0`) && !s.demoted.has(key))
      .map(([, t]) => t)
      .reverse()
    const next = await this.firstGated(x, candidates, host)
    if (!next) return undefined
    const t = { origin: next.origin, pathAndQuery: next.pathAndQuery, template: next.template }
    s.liveness.set(pk, t)
    host.event(
      'broker.persona_liveness_template_promoted',
      `Persona "${x.handle}" liveness template promoted to ${t.template} (public ${current.template}).`,
      { persona: x.handle, template: t.template, previous: current.template },
    )
    return t
  }

  disposeRun(runKey: string): void {
    const prefix = `${runKey}\0`
    for (const key of [...this.verdicts.keys()])
      if (key.startsWith(prefix)) this.verdicts.delete(key)
  }
}

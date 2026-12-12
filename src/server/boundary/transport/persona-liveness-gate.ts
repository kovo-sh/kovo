/**
 * Anonymous-control gate of persona liveness witnesses (C-LIVENESS-PUBLIC): a persona `2xx` GET is trusted as a
 * liveness / session-concurrency / death-corroboration witness only once ONE credential-free GET of the exact same
 * request (no persona, no redirect following) answered non-`2xx` (401 / 403 / login redirect / ...). A route that
 * answers `2xx` anonymously (a public landing page or status endpoint) can never tell a dead session from a live one,
 * so it is recorded public for the run and never trusted. A failed anonymous probe proves nothing (not memoized).
 */
import type { CustodyHost, LivenessTemplate } from './persona-custody-host.ts'

type GateVerdict = 'gated' | 'public'
type GatePersona = { readonly personaKey: string; readonly handle: string }

/** The custody's liveness stores the gate reads and re-points (`personaKey\0template` keys for the GET stores). */
export interface LivenessStores {
  readonly liveness: Map<string, LivenessTemplate>
  /** Superseded liveness templates (never witnesses); a template proven public joins it. */
  readonly demoted: Set<string>
  /** Every persona `2xx` GET in insertion order (oldest first). */
  readonly okGets: ReadonlyMap<string, LivenessTemplate>
}

/** Run-scoped memo `personaKey\0template -> gated | public` of anonymous liveness-witness controls. */
export class PersonaLivenessGate {
  private readonly verdicts = new Map<string, GateVerdict>()

  /** The template was proven to answer `2xx` anonymously (never a witness for this persona in this run). */
  isPublic(personaKey: string, template: string): boolean {
    return this.verdicts.get(`${personaKey}\0${template}`) === 'public'
  }

  /** `true` once an anonymous GET of `t` answered non-`2xx`; issues that probe at most once per verdict. */
  async gated(x: GatePersona, t: LivenessTemplate, host: CustodyHost): Promise<boolean> {
    const key = `${x.personaKey}\0${t.template}`
    const known = this.verdicts.get(key)
    if (known) return known === 'gated'
    const status = await host.probeAnonymous(t)
    if (status === null) return false
    const verdict: GateVerdict = status >= 200 && status < 300 ? 'public' : 'gated'
    this.verdicts.set(key, verdict)
    if (verdict === 'public')
      host.event(
        'broker.persona_liveness_public_rejected',
        `Persona "${x.handle}" witness ${t.template} answers ${status} anonymously; never a liveness witness.`,
        { persona: x.handle, template: t.template, anonymousStatus: status },
      )
    return verdict === 'gated'
  }

  /** The first anonymously-gated template of `candidates` (caller order), or `undefined`. */
  async firstGated<T extends LivenessTemplate>(
    x: GatePersona,
    candidates: readonly T[],
    host: CustodyHost,
  ): Promise<T | undefined> {
    for (const t of candidates) if (await this.gated(x, t, host)) return t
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
    if (!this.isPublic(pk, current.template)) return undefined
    s.liveness.delete(pk)
    s.demoted.add(`${pk}\0${current.template}`)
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

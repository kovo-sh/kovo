/**
 * The run's ordinals (`layer: verify`; `ProveHostCore.runLedger`): one ledger per prove host, released with it. Every
 * ordinal is fresh on each call and never reused, so two rounds never share a session key and two sign-ins of one
 * persona never share a generation.
 */
export class RunLedger {
  #sessionSeq = 0
  /** Persona -> its next sign-in generation: bounded by the run's login calls. */
  readonly #generations = new Map<string, number>()

  /** The next round session number, shared by proof and explore rounds. */
  nextSessionSeq(): number {
    this.#sessionSeq += 1
    return this.#sessionSeq
  }

  /** The next `persona_login` generation ordinal of `persona` (`<persona>#g<n>`). */
  nextHandshakeGenerationOrdinal(persona: string): number {
    const ordinal = this.#generations.get(persona) ?? 0
    this.#generations.set(persona, ordinal + 1)
    return ordinal
  }
}

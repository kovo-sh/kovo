/**
 * Which persona owns each server session one run presents (`layer: boundary`): the first presenter keeps a session, and a
 * second persona presenting it is refused before the wire (`sessionShareRefusal`).
 *
 * A login drawn on a clone of a VM template is kept per clone: sibling clones replay one pre-snapshot seed, so two of
 * them may hand two personas equal session ids that name two different sessions ({@link onSiblingClones}). Every other
 * pair of presentations is compared: one clone's own logins, two templates', and whatever a clone's hop did not draw
 * there (the run's own credential, an independent boot's login), which all stay on the run's one ledger.
 */
import { onSiblingClones, type CloneLineage } from '../auth/fork-session-contracts.ts'
import {
  forgetPersonaCookieJars,
  notePersonaCookieJar,
  readPersonaSessionShare,
  type PersonaCookieLedger,
  type PersonaCookiePresentation,
  type SessionShareReading,
} from '../identity/cookie-ablation.ts'

interface SessionScope {
  /** The clone whose own logins the ledger holds (`null`: every other presentation of the run). */
  readonly clone: CloneLineage | null
  readonly ledger: PersonaCookieLedger
}

export class PersonaSessionOwners {
  /** By clone fork id; `null` holds the run's one ledger. */
  readonly #scopes = new Map<string | null, SessionScope>()

  /** Note one presentation, registered only when no comparable one is another persona's. */
  note(presented: PersonaCookiePresentation, clone: CloneLineage | null): SessionShareReading {
    const key = clone?.forkId ?? null
    for (const [other, scope] of this.#scopes) {
      if (other === key) continue
      if (clone !== null && scope.clone !== null && onSiblingClones(clone, scope.clone)) continue
      const reading = readPersonaSessionShare(scope.ledger, presented)
      if (reading.kind !== 'distinct') return reading
    }
    const own = this.#scopes.get(key) ?? { clone, ledger: new Map() }
    const reading = notePersonaCookieJar(own.ledger, presented)
    if (reading.kind === 'distinct') this.#scopes.set(key, own)
    return reading
  }

  /** Drop every session of `persona` (re-mint / eviction). */
  forget(persona: string): void {
    for (const [key, { ledger }] of this.#scopes) {
      forgetPersonaCookieJars(ledger, persona)
      if (ledger.size === 0) this.#scopes.delete(key)
    }
  }

  /** Scopes that hold a session. */
  get size(): number {
    return this.#scopes.size
  }
}

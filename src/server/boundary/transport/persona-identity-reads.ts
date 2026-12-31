/**
 * Run-scoped record of what the app answers when a persona asks who it is, kept to tell whose session a cookie of
 * unknown standing is (`broker-renewal-proof.ts`). `PersonaSelfPrincipalLedger` shields accounts from their own writes and
 * may over-learn; a proof may not, so this record is narrower:
 *
 * - Only a `2xx` JSON `GET` on a session the broker had already attested teaches a persona's id. An id the request
 *   itself names is the requested record, never the caller. A persona once answered with two ids has none there.
 * - The path must answer by caller: a peer persona was given another id AFTER this one. A page about something shared
 *   that changed in between (the newest record) looks the same until then.
 * - A visitor asked too, and was not given that id.
 */
import { PERSONA_SESSION_KEEPER_LIMITS } from '../../core/budgets/run-safety-budgets-auth.ts'
import type { CustodyHost } from './persona-custody-host.ts'
import { namedValues, readRecord } from './persona-self-principal.ts'

type IdentityRecord = NonNullable<ReturnType<typeof readRecord>>

/** One `GET` answer, before redaction. */
export interface IdentityAnswer {
  readonly status: number
  readonly body: string
  readonly mediaType: string
}

/** Who sent the read. */
export type IdentityReader =
  | { readonly kind: 'persona'; readonly handle: string }
  | { readonly kind: 'visitor' }

interface PersonaAnswers {
  readonly record: IdentityRecord
  readonly firstAt: number
  lastAt: number
  /** Non-`id` keys that held one value on every one of at least two reads. */
  steady: ReadonlySet<string>
  /** The app gave this persona two different ids. */
  contradicted: boolean
}

interface IdentityPath {
  readonly pathAndQuery: string
  readonly personas: Map<string, PersonaAnswers>
  readonly visitorIds: Set<string>
  visitorAsked: boolean
}

/** An identity read of one persona. `visitorAsked`: false until some visitor was answered there. */
export interface IdentityRead {
  readonly pathAndQuery: string
  readonly visitorAsked: boolean
  /** Whether `answer` names the persona: its exact id, and each steady value only this persona is given. */
  readonly names: (answer: IdentityAnswer) => boolean
}

const isOk = (status: number): boolean => status >= 200 && status < 300
/** The server answered the visitor, rather than being too busy or down to. */
const isSettled = (status: number): boolean => status < 500 && status !== 429

export class PersonaIdentityReads {
  /** Run -> `[origin, pathAndQuery]` -> what each reader was answered. */
  readonly #runs = new Map<string, Map<string, IdentityPath>>()
  #clock = 0
  #omitted = 0

  note(
    x: { readonly runKey: string; readonly origin: string; readonly pathAndQuery: string },
    reader: IdentityReader,
    answer: IdentityAnswer,
    host: Pick<CustodyHost, 'event'>,
  ): void {
    const record = isOk(answer.status) ? readRecord(answer.body, answer.mediaType) : null
    const paths = this.#runs.get(x.runKey) ?? new Map<string, IdentityPath>()
    const key = JSON.stringify([x.origin, x.pathAndQuery])
    const known = paths.get(key)
    if (reader.kind === 'visitor') {
      if (known === undefined) return
      known.visitorAsked ||= isSettled(answer.status)
      if (record !== null) known.visitorIds.add(record.id)
      return
    }
    if (record === null || namedValues(x.pathAndQuery).has(record.id)) return
    if (known === undefined && paths.size >= PERSONA_SESSION_KEEPER_LIMITS.maxTemplates) {
      this.#omitted += 1
      host.event('broker.persona_identity_reads_truncated', 'Identity read budget reached.', {
        maxTemplates: PERSONA_SESSION_KEEPER_LIMITS.maxTemplates,
        omitted: this.#omitted,
      })
      return
    }
    const path: IdentityPath = known ?? {
      pathAndQuery: x.pathAndQuery,
      personas: new Map(),
      visitorIds: new Set(),
      visitorAsked: false,
    }
    paths.set(key, path)
    this.#runs.set(x.runKey, paths)
    const at = (this.#clock += 1)
    const prior = path.personas.get(reader.handle)
    if (prior === undefined) {
      const fresh = { record, firstAt: at, lastAt: at, steady: new Set<string>() }
      path.personas.set(reader.handle, { ...fresh, contradicted: false })
      return
    }
    const isFirstRepeat = prior.lastAt === prior.firstAt
    const candidates = isFirstRepeat ? [...prior.record.scalars.keys()] : [...prior.steady]
    prior.steady = new Set(
      candidates.filter(
        k => k !== 'id' && record.scalars.get(k) === prior.record.scalars.get(k),
      ),
    )
    prior.contradicted ||= record.id !== prior.record.id
    prior.lastAt = at
  }

  /** A path that tells `handle` from every other caller; `null`: the run has shown none on `origin`. */
  readOf(runKey: string, origin: string, handle: string): IdentityRead | null {
    for (const [key, path] of this.#runs.get(runKey) ?? []) {
      if ((JSON.parse(key) as readonly string[])[0] !== origin) continue
      const own = path.personas.get(handle)
      if (own === undefined || own.contradicted || path.visitorIds.has(own.record.id)) continue
      const peers = [...path.personas].filter(([h]) => h !== handle).map(([, p]) => p)
      if (peers.some(p => p.record.id === own.record.id)) continue
      if (!peers.some(p => !p.contradicted && p.lastAt > own.firstAt)) continue
      const telling = [...own.steady].filter(k => {
        const value = own.record.scalars.get(k)
        return peers.every(p => p.record.scalars.get(k) !== value)
      })
      return {
        pathAndQuery: path.pathAndQuery,
        visitorAsked: path.visitorAsked,
        names: answer => {
          const seen = isOk(answer.status) ? readRecord(answer.body, answer.mediaType) : null
          if (seen === null || seen.id !== own.record.id || path.visitorIds.has(seen.id))
            return false
          return telling.every(k => seen.scalars.get(k) === own.record.scalars.get(k))
        },
      }
    }
    return null
  }

  disposeRun(runKey: string): void {
    this.#runs.delete(runKey)
  }
}

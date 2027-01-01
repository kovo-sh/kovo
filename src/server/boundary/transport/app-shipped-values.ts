/**
 * Which declared persona header values the app itself hands to everyone: a public app key (`apikey`) that only one persona
 * declares looks like that persona's own key, and nothing in the vault tells them apart. The wire does: the app ships the
 * public one inside its JavaScript, to a visitor who sent no credential.
 *
 * Fail closed: the value counts only as one whole string literal of a script (`2xx`, a JavaScript media type) that answered
 * a `GET` of nobody, which carried no credential and no persona vault secret. A JSON or HTML answer never counts, since one
 * that shows a stranger somebody's own key is a leak, not a publication. A value served on a lab fork is public there alone;
 * one the live target serves is public on its forks too, which are copies of it.
 */
import { createHash } from 'node:crypto'
import { isHttp2xxStatus } from '../../core/http/next-flight.ts'
import type { ResolvedPersona } from '../custody/vault.ts'
import { MIN_PERSONA_SECRET_NEEDLE_LENGTH } from '../custody/vault-secret-needles.ts'
import type { RedeemedForkScope } from './broker-redeemed-tokens.ts'
import { authorizationCredentialOf } from './request-admission-headers.ts'

/** The media types a browser runs as a script, the ones servers still send. */
// @syntactic-regex: wire-grammar WHATWG MIME Sniffing 4.6 JavaScript MIME type essences
const SCRIPT_MEDIA: ReadonlySet<string> = new Set([
  'text/javascript',
  'application/javascript',
  'application/x-javascript',
])

const digestOf = (value: string): string => createHash('sha256').update(value, 'utf8').digest('hex')

/** Whether `script` spells `value` as one whole string literal; a short value may be there by chance. */
const spellsLiteral = (script: string, value: string): boolean =>
  value.length >= MIN_PERSONA_SECRET_NEEDLE_LENGTH &&
  (script.includes(`"${value}"`) ||
    script.includes(`'${value}'`) ||
    script.includes('`' + value + '`'))

/** One answer as the broker received it, before redaction. */
export interface ScriptAnswer {
  readonly method: string
  readonly status: number
  readonly mediaType: string
  readonly body: string
  /** The request was nobody's: no persona, no credential on the wire, and no vault secret on any carrier. */
  readonly isCredentialFree: boolean
}

export class AppShippedValues {
  /** run key -> fork id (`null`: the live target) -> digests. Holds declared persona header values only. */
  readonly #byRun = new Map<string, Map<string | null, Set<string>>>()

  /** Note which declared extra-header values of `personas` the answer ships. */
  observe(
    runKey: string,
    scope: RedeemedForkScope,
    answer: ScriptAnswer,
    personas: Iterable<ResolvedPersona>,
  ): void {
    if (!answer.isCredentialFree || answer.method !== 'GET' || !isHttp2xxStatus(answer.status))
      return
    if (!SCRIPT_MEDIA.has(answer.mediaType.split(';')[0]!.trim().toLowerCase())) return
    for (const { extraHeaders } of personas)
      for (const value of Object.values(extraHeaders ?? {})) {
        // `Bearer <key>` is as public as the key alone, which is how a script spells it.
        const spelled = [value, authorizationCredentialOf(value)?.token ?? value]
        if (spelled.some(form => spellsLiteral(answer.body, form))) this.#note(runKey, scope, value)
      }
  }

  #note(runKey: string, scope: RedeemedForkScope, value: string): void {
    const run = this.#byRun.get(runKey) ?? new Map<string | null, Set<string>>()
    this.#byRun.set(runKey, run)
    const copy = scope.kind === 'fork' ? scope.forkId : null
    const digests = run.get(copy) ?? new Set<string>()
    run.set(copy, digests)
    digests.add(digestOf(value))
  }

  /** Whether the app shipped `value` to everyone, on the live target or on the copy `scope` names. */
  has(runKey: string, scope: RedeemedForkScope, value: string): boolean {
    const run = this.#byRun.get(runKey)
    if (run === undefined) return false
    const digest = digestOf(value)
    if (run.get(null)?.has(digest) === true) return true
    return scope.kind === 'fork' && run.get(scope.forkId)?.has(digest) === true
  }

  disposeRun(runKey: string): void {
    this.#byRun.delete(runKey)
  }

  clear(): void {
    this.#byRun.clear()
  }
}

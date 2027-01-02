/**
 * The paths each run saw answer as GraphQL (H-3): the one fact that lets request admission take a read-only GraphQL `POST`
 * for a read. Only the host writes it, from a whole `2xx` answer that carries what its request asked for
 * (`attestedGraphqlExecution`); a path's name, or a request that merely looks like GraphQL, never does.
 *
 * An answer of a lab fork counts like the live target's: a fork serves the same app at the same paths, and which protocol a
 * path speaks is the app's code, not its data.
 */
import type { HeaderBag } from '../../core/http/header-read.ts'
import { attestedGraphqlExecution } from '../../protocol/graphql-execution-attestation.ts'
import { readCompleteBrokerBody } from './broker-response-custody.ts'

/** One hop as it went out, and its answer. */
export interface AnsweredGraphqlHop {
  readonly url: URL
  readonly method: string
  readonly headers: NonNullable<HeaderBag>
  /** `Buffer`: compressed or binary bytes, never read as GraphQL. */
  readonly body: string | Buffer | undefined
  readonly response: { readonly status: number } & Parameters<typeof readCompleteBrokerBody>[0]
}

export class ConfirmedGraphqlEndpoints {
  /** Run key -> `origin + pathname`; bounded by the distinct paths the target answered as GraphQL. */
  private readonly byRun = new Map<string, ReadonlySet<string>>()

  note(runKey: string, { url, method, headers, body, response }: AnsweredGraphqlHop): void {
    if (response.status < 200 || response.status >= 300 || Buffer.isBuffer(body)) return
    const endpoint = `${url.origin}${url.pathname}`
    const known = this.byRun.get(runKey)
    if (known?.has(endpoint)) return
    const answer = readCompleteBrokerBody(response)
    if (answer.kind === 'truncated') return
    const request = { origin: url.origin, method, path: `${url.pathname}${url.search}`, headers }
    const sent = body === undefined ? request : { ...request, body }
    if (attestedGraphqlExecution(sent, answer.text) === null) return
    this.byRun.set(runKey, new Set([...(known ?? []), endpoint]))
  }

  of(runKey: string): readonly string[] {
    return [...(this.byRun.get(runKey) ?? [])]
  }

  disposeRun(runKey: string): void {
    this.byRun.delete(runKey)
  }
}

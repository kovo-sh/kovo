/**
 * The host's reactive GraphQL introspection: a path the live target answered as GraphQL is asked for its schema once, so a
 * code-first API (no schema document in the repo) still puts its operations on the run's surface. Only an observed answer
 * triggers it, at the exact path that gave it: no path is ever guessed. Discovery only: it confirms nothing.
 *
 * The query goes out signed out first. Only an authentication refusal (HTTP `401` / `403`, or a typed GraphQL error code)
 * is followed by one send as the persona whose request showed the path. Every other answer is final.
 */
import { ANONYMOUS_PERSONA, canonicalPersonaId } from '../../core/auth/unauthenticated-persona.ts'
import type { CanonicalOrigin } from '../../core/ports/floor-and-load.ts'
import { parseGraphqlIntrospectionOperations } from '../../discovery/route-ir/graphql-introspection.ts'
import { classifyErrorCode, isRecord } from '../../protocol/wire-error.ts'
import type {
  HostIntrospectHttpResult,
  HostPassiveIntrospectAuth,
  HostPassiveIntrospectBinding,
} from '../index.ts'
import { assertNever } from './seam-contracts.ts'

/** How one endpoint's introspection ended; each endpoint counts exactly one (`graphql_introspection.<outcome>`). */
export type IntrospectionOutcome =
  | 'folded'
  | 'disabled'
  | 'auth_refused'
  | 'policy_denied'
  | 'truncated'
  | 'unparsable'
  | 'transport_error'

/** A schema answer, and the exact path that gave it. */
export interface IntrospectionAnswer {
  readonly origin: CanonicalOrigin
  readonly path: string
  readonly text: string
}

export interface GraphqlIntrospectionProbeDeps {
  readonly binding: HostPassiveIntrospectBinding
  /** Records the answer's operations; returns how many (`0`: the path cannot be spelled as a route). */
  readonly fold: (answer: IntrospectionAnswer) => number
  readonly counter: (name: string, delta?: number) => void
}

/** Run-scoped; bounded by the distinct paths the target answered as GraphQL. */
export interface GraphqlIntrospectionProbe {
  /** Note a path the live target answered as GraphQL. The first persona seen there is the one a refusal falls back to. */
  observe(origin: CanonicalOrigin, concretePath: string, persona: string): void
  /** An agent already read this path's schema: never ask for it again. */
  markIntrospected(origin: CanonicalOrigin, concretePath: string): void
  /** Ask every noted path that was not asked yet. */
  drain(): Promise<void>
}

interface Endpoint {
  readonly origin: CanonicalOrigin
  readonly path: string
  readonly persona: string
}

type Sender = Extract<HostPassiveIntrospectBinding, { readonly kind: 'bound' }>['sendIntrospection']

const NAMED_TYPE = 'kind name'
/** `[[T!]!]!` and deeper: the `ofType` levels of the reference introspection query. */
const TYPE_REF = Array.from({ length: 7 }).reduce<string>(
  inner => `${NAMED_TYPE} ofType { ${inner} }`,
  NAMED_TYPE,
)
const INTROSPECTION_QUERY = `query IntrospectionQuery {
  __schema {
    queryType { name }
    mutationType { name }
    subscriptionType { name }
    types {
      kind
      name
      fields(includeDeprecated: true) { name args { name type { ${TYPE_REF} } } }
      inputFields { name type { ${TYPE_REF} } }
    }
  }
}`

/** Whether a GraphQL answer without a schema refuses it by a typed authorization code (its message text is never read). */
function refusesByCode(json: unknown): boolean {
  if (!isRecord(json) || !Array.isArray(json.errors)) return false
  if (isRecord(json.data) && (json.data['__schema'] ?? null) !== null) return false
  return json.errors.some(
    (err: unknown) =>
      isRecord(err) &&
      isRecord(err.extensions) &&
      classifyErrorCode(err.extensions['code']) === 'denied',
  )
}

function outcomeOf(
  res: HostIntrospectHttpResult,
  { origin, path }: Endpoint,
  fold: GraphqlIntrospectionProbeDeps['fold'],
): IntrospectionOutcome {
  switch (res.kind) {
    case 'denied':
      return 'policy_denied'
    case 'truncated':
      return 'truncated'
    case 'transport_error':
      return 'transport_error'
    case 'complete': {
      const { status, text } = res
      if (status === 401 || status === 403) return 'auth_refused'
      if (status < 200 || status >= 300) return 'disabled'
      let json: unknown
      try {
        json = JSON.parse(text)
      } catch {
        return 'unparsable'
      }
      if (parseGraphqlIntrospectionOperations(json).length > 0)
        return fold({ origin, path, text }) > 0 ? 'folded' : 'unparsable'
      return refusesByCode(json) ? 'auth_refused' : 'disabled'
    }
    default:
      return assertNever(res, 'HostIntrospectHttpResult')
  }
}

export function createGraphqlIntrospectionProbe(
  deps: GraphqlIntrospectionProbeDeps,
): GraphqlIntrospectionProbe {
  const { binding, fold, counter } = deps
  const claimed = new Set<string>()
  const waiting = new Map<string, Endpoint>()
  const keyOf = (origin: CanonicalOrigin, path: string): string => `${origin} ${path}`

  const ask = async (send: Sender, at: Endpoint): Promise<IntrospectionOutcome> => {
    const as = async (auth: HostPassiveIntrospectAuth): Promise<IntrospectionOutcome> => {
      const { origin, path: concretePath } = at
      return outcomeOf(
        await send({ origin, concretePath, auth, query: INTROSPECTION_QUERY }),
        at,
        fold,
      )
    }
    const signedOut = await as({ kind: 'anonymous' })
    if (signedOut !== 'auth_refused' || canonicalPersonaId(at.persona) === ANONYMOUS_PERSONA)
      return signedOut
    return as({ kind: 'frozen_persona', persona: at.persona })
  }

  return {
    observe(origin, path, persona) {
      const key = keyOf(origin, path)
      if (binding.kind === 'unavailable' || claimed.has(key)) return
      claimed.add(key)
      waiting.set(key, { origin, path, persona })
    },
    markIntrospected(origin, path) {
      const key = keyOf(origin, path)
      claimed.add(key)
      waiting.delete(key)
    },
    async drain() {
      if (binding.kind === 'unavailable') return
      // Taken before the send, so drains of rounds that end together never ask one path twice.
      for (const [key, endpoint] of waiting) {
        waiting.delete(key)
        counter(`graphql_introspection.${await ask(binding.sendIntrospection, endpoint)}`)
      }
    },
  }
}

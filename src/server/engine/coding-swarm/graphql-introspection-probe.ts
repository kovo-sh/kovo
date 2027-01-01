/**
 * The host's reactive GraphQL introspection: a path the live target answered as GraphQL is asked for its schema once, so a
 * code-first API (no schema document in the repo) still puts its operations on the run's surface. Only an observed answer
 * triggers it, at the exact path that gave it. Discovery only: it confirms nothing.
 *
 * The query goes out signed out first. A refusal (HTTP `401` / `403`, or GraphQL errors without a schema, whatever their
 * code: many servers refuse a signed-out caller in words alone) is followed by one send as the run's highest-ranked
 * signed-in persona. Two more answers are followed by one send each:
 *   - a schema past the response ceiling: the root operations alone are asked for, as the same caller;
 *   - a redirect, `404` or `405` no GraphQL server wrote: a router may take the `POST` only at the path's other
 *     trailing-slash spelling (it answered a `GET` here), so that one spelling is asked.
 * Every other answer is final.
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
  /** The whole schema is past the response ceiling: its root operations were recorded, without their nested input fields. */
  | 'folded_roots'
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
  /** Note a path the live target answered as GraphQL. `persona`: who a refusal is asked again as. */
  observe(origin: CanonicalOrigin, concretePath: string, persona: string): void
  /** An agent already read this path's schema, every argument and its type included: never ask for it again. */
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

const ROOT_FIELDS = '{ name fields(includeDeprecated: true) { name args { name } } }'
/** The operations and their argument names, without the types that make a schema large. */
const ROOT_OPERATIONS_QUERY = `query IntrospectionQuery {
  __schema { queryType ${ROOT_FIELDS} mutationType ${ROOT_FIELDS} subscriptionType ${ROOT_FIELDS} }
}`

/** The path's other trailing-slash spelling (`null`: the root has none). */
function slashTwinOf(path: string): string | null {
  if (path === '/') return null
  return path.endsWith('/') ? path.slice(0, -1) : `${path}/`
}

/** Whether a status says that the path itself does not take the `POST`. */
const refusesPath = (status: number): boolean =>
  (status >= 300 && status < 400) || status === 404 || status === 405

/** The errors of a GraphQL answer that carries no schema (`[]`: it has none, or it is no such answer). */
function schemalessErrorsOf(json: unknown): readonly unknown[] {
  if (!isRecord(json) || !Array.isArray(json.errors)) return []
  return isRecord(json.data) && (json.data['__schema'] ?? null) !== null ? [] : json.errors
}

/** Whether one of the errors is a typed authorization code (its message text is never read). */
const refusesByCode = (errors: readonly unknown[]): boolean =>
  errors.some(
    err =>
      isRecord(err) &&
      isRecord(err.extensions) &&
      classifyErrorCode(err.extensions['code']) === 'denied',
  )

interface Answered {
  readonly outcome: IntrospectionOutcome
  /** Who or where may still show the schema: a signed-in caller, or the path's other trailing-slash spelling. */
  readonly retry: 'none' | 'signed_in' | 'slash_twin'
}

const final = (outcome: IntrospectionOutcome): Answered => ({ outcome, retry: 'none' })

function outcomeOf(
  res: HostIntrospectHttpResult,
  { origin, path }: Endpoint,
  fold: GraphqlIntrospectionProbeDeps['fold'],
): Answered {
  switch (res.kind) {
    case 'denied':
      return final('policy_denied')
    case 'truncated':
      return final('truncated')
    case 'transport_error':
      return final('transport_error')
    case 'complete': {
      const { status, text } = res
      if (status === 401 || status === 403) return { outcome: 'auth_refused', retry: 'signed_in' }
      const isOk = status >= 200 && status < 300
      let json: unknown
      try {
        json = JSON.parse(text)
      } catch {
        if (refusesPath(status)) return { outcome: 'disabled', retry: 'slash_twin' }
        return final(isOk ? 'unparsable' : 'disabled')
      }
      if (isOk && parseGraphqlIntrospectionOperations(json).length > 0)
        return final(fold({ origin, path, text }) > 0 ? 'folded' : 'unparsable')
      const errors = schemalessErrorsOf(json)
      const outcome = isOk && refusesByCode(errors) ? 'auth_refused' : 'disabled'
      if (errors.length > 0) return { outcome, retry: 'signed_in' }
      return { outcome, retry: refusesPath(status) ? 'slash_twin' : 'none' }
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

  const askAt = async (send: Sender, at: Endpoint): Promise<Answered> => {
    const { origin, path: concretePath } = at
    const as = async (auth: HostPassiveIntrospectAuth): Promise<Answered> => {
      const asked = async (query: string): Promise<Answered> =>
        outcomeOf(await send({ origin, concretePath, auth, query }), at, fold)
      const whole = await asked(INTROSPECTION_QUERY)
      if (whole.outcome !== 'truncated') return whole
      const roots = await asked(ROOT_OPERATIONS_QUERY)
      return roots.outcome === 'folded' ? final('folded_roots') : whole
    }
    const signedOut = await as({ kind: 'anonymous' })
    if (signedOut.retry !== 'signed_in' || canonicalPersonaId(at.persona) === ANONYMOUS_PERSONA)
      return signedOut
    return as({ kind: 'frozen_persona', persona: at.persona })
  }

  const ask = async (send: Sender, at: Endpoint): Promise<IntrospectionOutcome> => {
    const answered = await askAt(send, at)
    const twin = answered.retry === 'slash_twin' ? slashTwinOf(at.path) : null
    // A spelling the target answered itself is asked for itself.
    if (twin === null || claimed.has(keyOf(at.origin, twin))) return answered.outcome
    claimed.add(keyOf(at.origin, twin))
    return (await askAt(send, { ...at, path: twin })).outcome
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

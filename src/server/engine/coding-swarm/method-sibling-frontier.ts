/**
 * The run's method siblings as three raw reads of the surface ledger, spec or no spec: the state-changing operations no
 * request reached, the paths `GET` was sent to and no state-changing method was, and the methods a `405` / `OPTIONS`
 * answer's `Allow` header declared that no request used.
 * Passive (Harness Law 3): the host only reads answers the run already drew and never sends a request to learn a method.
 * Nothing is clipped or gated; the unsent writes on a path that already served a persona not declared admin come first. Declarations are this session's only: a resumed run hears them again.
 */
import { ADMIN_RANK } from '../../core/auth/declared-role-rank.ts'
import type { TypedPersonaPrivilege } from '../../core/auth/persona-rank.ts'
import type { OperationIdentity } from '../../core/coverage/operation-identity.ts'
import type {
  ObservedMountFact,
  SurfaceOperationRecord,
} from '../../core/coverage/surface-ledger-types.ts'
import { headerCI, type HeaderBag } from '../../core/http/header-read.ts'
import { canonicalMethod, isStateChangingMethod } from '../../core/http/method-semantics.ts'
import type { CanonicalOrigin } from '../../core/ports/floor-and-load.ts'
import { isHttpMethod } from '../../core/url/exact-operation.ts'
import { declaredPersonaRank } from '../../verify/coding-prove/prove-persona-privilege.ts'
import { mountedSpellingsOf } from './mounted-source-spelling.ts'

/** One path template on its origin, spelled as the `operations` rows spell it. */
interface SurfacePath {
  readonly path: string
  readonly origin: CanonicalOrigin
}

/**
 * A state-changing operation something named and no request reached, spelled as its `operations` row spells it, or under
 * the mount the app serves that path at (`mountedSpellingsOf`).
 */
export interface UnsentMutatingRow {
  readonly op: string
  readonly origin: CanonicalOrigin
  /** Personas not declared admin that another operation on the same path answered `2xx`, first-seen order. */
  readonly sibling2xxPersonas: readonly string[]
}

/** One roster persona; without a declared role it counts as not declared admin. */
export interface SiblingPersona extends Partial<TypedPersonaPrivilege> {
  readonly id: string
  readonly authenticated: boolean
}

/** A path `GET` reached and no state-changing method did. */
export interface GetOnlyPathRow extends SurfacePath {
  /** Each distinct status `GET` drew there, first-seen order. */
  readonly statuses: readonly number[]
}

/** A path whose server declared methods no request used there yet. */
export interface UnsentAllowedRow extends SurfacePath {
  readonly methods: readonly string[]
  /** The first exchange whose `Allow` header the path's declaration rests on. */
  readonly exchangeId: string
}

/** The three lists, each in first-seen order; `unsentMutating` lists the rows with a `sibling2xxPersonas` first. */
export interface MethodSiblings {
  readonly unsentMutating: readonly UnsentMutatingRow[]
  readonly getOnlyPaths: readonly GetOnlyPathRow[]
  readonly unsentAllowed: readonly UnsentAllowedRow[]
}

interface AllowDeclaration extends SurfacePath {
  readonly methods: Set<string>
  readonly exchangeId: string
}

/** Whether a request reached the operation. */
export const wasSent = (o: SurfaceOperationRecord): boolean =>
  o.answers.length > 0 || o.proofs.length > 0

/**
 * The HTTP methods a `405` or an `OPTIONS` answer's `Allow` header names (RFC 9110 §10.2.1), in header order; `[]` for
 * any other answer or without the header. Only real method tokens pass, so no other header text reaches the ledger.
 */
export function allowedMethodsOf(
  sentMethod: string,
  status: number,
  headers: HeaderBag,
): readonly string[] {
  if (status !== 405 && canonicalMethod(sentMethod) !== 'OPTIONS') return []
  const named = headerCI(headers, 'allow').split(',').map(canonicalMethod).filter(isHttpMethod)
  return [...new Set(named)]
}

type OperationPlace = Pick<OperationIdentity, 'origin' | 'operation'>

const placeOf = ({ origin, operation }: OperationPlace): string =>
  `${origin} ${operation.template}`

/** Run-scoped: owned by the run's one `RunSurfaceAdapter`. */
export class MethodSiblingFrontier {
  private readonly declared = new Map<string, AllowDeclaration>()
  /** Personas the host's typed privilege ladder ranks admin or above. */
  private readonly admins: ReadonlySet<string>

  constructor(personas: readonly SiblingPersona[]) {
    const isAdmin = (p: SiblingPersona): boolean =>
      (declaredPersonaRank({ ...p, role: p.role ?? null }) ?? -1) >= ADMIN_RANK
    this.admins = new Set(personas.filter(isAdmin).map(p => p.id))
  }

  /** Keep the methods an answer on `at` declared (`[]`: it declared none). */
  observe(at: OperationIdentity, methods: readonly string[], exchangeId: string): void {
    if (methods.length === 0) return
    const place = placeOf(at)
    const known = this.declared.get(place)
    if (known !== undefined) {
      for (const m of methods) known.methods.add(m)
      return
    }
    const { origin, operation } = at
    this.declared.set(place, {
      path: operation.template,
      origin,
      methods: new Set(methods),
      exchangeId,
    })
  }

  /** The three lists over the ledger's operations; the operations multiplexed on one path count as that path. */
  read(
    operations: readonly SurfaceOperationRecord[],
    mounts: readonly ObservedMountFact[],
  ): MethodSiblings {
    const mountedSpellingOf = mountedSpellingsOf(operations, mounts)
    const sent = new Map<string, Set<string>>()
    const gets = new Map<string, SurfacePath & { readonly statuses: Set<number> }>()
    const served = new Map<string, Set<string>>()
    const unsent = new Map<string, OperationPlace>()
    for (const o of operations) {
      const { origin, operation } = o.identity
      if (!wasSent(o)) {
        if (!isStateChangingMethod(operation.method)) continue
        const mounted = mountedSpellingOf(o)
        if (mounted !== null && mounted.record !== null && wasSent(mounted.record)) continue
        const at = mounted?.operation ?? operation
        unsent.set(`${origin} ${at.key}`, { origin, operation: at })
        continue
      }
      const place = placeOf(o.identity)
      sent.set(place, (sent.get(place) ?? new Set()).add(operation.method))
      for (const { persona, status, phase } of o.answers)
        if (phase !== 'prior_run' && status >= 200 && status < 300 && !this.admins.has(persona))
          served.set(place, (served.get(place) ?? new Set()).add(persona))
      if (operation.method !== 'GET') continue
      const row = gets.get(place) ?? { path: operation.template, origin, statuses: new Set() }
      for (const { status } of o.answers) row.statuses.add(status)
      gets.set(place, row)
    }
    const rows = [...unsent.values()].map((at): UnsentMutatingRow => ({
      op: at.operation.key,
      origin: at.origin,
      sibling2xxPersonas: [...(served.get(placeOf(at)) ?? [])],
    }))
    const unsentMutating = [
      ...rows.filter(r => r.sibling2xxPersonas.length > 0),
      ...rows.filter(r => r.sibling2xxPersonas.length === 0),
    ]
    const getOnlyPaths = [...gets].flatMap(([place, { statuses, ...at }]) =>
      [...(sent.get(place) ?? [])].some(isStateChangingMethod)
        ? []
        : [{ ...at, statuses: [...statuses] }],
    )
    const unsentAllowed = [...this.declared].flatMap(([place, { methods, ...at }]) => {
      const untried = [...methods].filter(m => sent.get(place)?.has(m) !== true)
      return untried.length === 0 ? [] : [{ ...at, methods: untried }]
    })
    return { unsentMutating, getOnlyPaths, unsentAllowed }
  }
}

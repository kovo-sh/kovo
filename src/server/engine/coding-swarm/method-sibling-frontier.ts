/**
 * The run's method siblings as four raw reads of the surface ledger, spec or no spec: the state-changing operations no
 * request reached, the paths `GET` was sent to and no state-changing method was, the methods a `405` / `OPTIONS`
 * answer's `Allow` header declared that no request used, and the operations an answered page's `<form>`s submit to that
 * no request reached.
 * Passive (Harness Law 3): the host only reads answers the run already drew and never sends a request to learn a method.
 * Nothing is clipped or gated; the unsent writes the source spells come first, and each half
 * takes turns between resource families (`interleaveFamilies`), a family's own writes by `unsentRankOf`. Declarations are this session's only: a resumed run hears them again.
 */
import { ADMIN_RANK } from '../../core/auth/declared-role-rank.ts'
import type { TypedPersonaPrivilege } from '../../core/auth/persona-rank.ts'
import type {
  OperationIdentity,
  OperationIdentityResult,
  OperationSpelling,
} from '../../core/coverage/operation-identity.ts'
import type {
  ObservedMountFact,
  SurfaceOperationRecord,
} from '../../core/coverage/surface-ledger-types.ts'
import { headerCI, type HeaderBag } from '../../core/http/header-read.ts'
import { canonicalMethod, isStateChangingMethod } from '../../core/http/method-semantics.ts'
import type { CanonicalOrigin } from '../../core/ports/floor-and-load.ts'
import { isHttpMethod } from '../../core/url/exact-operation.ts'
import type { CanonicalOperationKey } from '../../core/url/lead-operation-key.ts'
import { declaredPersonaRank } from '../../verify/coding-prove/prove-persona-privilege.ts'
import {
  mountedSpellingsOf,
  NAMED_MOUNTS_ONLY,
  type MountSpellingOptions,
} from './mounted-source-spelling.ts'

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

/** An operation a page's `<form>` submits to that no request reached. */
export interface UnsentFormRow {
  readonly op: CanonicalOperationKey
  readonly origin: CanonicalOrigin
  /** The first exchange whose page rendered the form. */
  readonly exchangeId: string
}

/** The four lists, each in first-seen order; `unsentMutating` source-spelled first, then family by family in turns. */
export interface MethodSiblings {
  readonly unsentMutating: readonly UnsentMutatingRow[]
  readonly getOnlyPaths: readonly GetOnlyPathRow[]
  readonly unsentAllowed: readonly UnsentAllowedRow[]
  readonly unsentForms: readonly UnsentFormRow[]
}

/** What one answered hop declares (`RouteHop`; `[]`: nothing). */
interface AnswerDeclarations {
  readonly allowedMethods: readonly string[]
  readonly formActions: readonly OperationSpelling[]
  readonly exchangeId: string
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

const placeOf = ({ origin, operation }: OperationPlace): string => `${origin} ${operation.template}`

/** The personas another operation on the same origin and path template answered `2xx`, first-seen order. */
export type Sibling2xxReader = (at: OperationPlace) => readonly string[]

/** One unsent write and what ranks it. */
interface UnsentWrite extends OperationPlace {
  /** The host read the route's words in the source file a worker anchored it at (`spelledInSource`). */
  readonly spelled: boolean
}

/**
 * Source-spelled writes before every other, then writes on one object (a parameter in the path) before collection writes,
 * then the ones on a path that already served a persona not declared admin; `0` leads.
 */
const unsentRankOf = ({ spelled, operation }: UnsentWrite, isServed: boolean): number =>
  (spelled ? 0 : 4) + (operation.template.split('/').includes(':id') ? 0 : 2) + (isServed ? 0 : 1)

/** Origin, then each path segment: the tree {@link interleaveFamilies} reads resource families off. */
const familyPathOf = ({ origin, operation }: OperationPlace): readonly string[] => [
  origin,
  ...operation.template.split('/'),
]

/** The first of each lane, then the second of each: every lane keeps its own order and nothing is dropped. */
export function takeTurns<T>(lanes: readonly (readonly T[])[]): T[] {
  const rounds = lanes.reduce((longest, lane) => Math.max(longest, lane.length), 0)
  return Array.from({ length: rounds }, (_, i) =>
    lanes.flatMap(lane => lane.slice(i, i + 1)),
  ).flat()
}

/**
 * `writes` taking turns between the branches of their path tree, at every level: the first write of each branch, then the
 * second of each. A shared prefix (`/api/v1`) is no branch, so no prefix is ever named. Branches go in the order given, a
 * branch's writes too, and none is dropped: many writes under one path never push another path's behind them.
 */
function interleaveFamilies(writes: readonly UnsentWrite[], depth = 0): UnsentWrite[] {
  const branches = new Map<string | undefined, UnsentWrite[]>()
  for (const write of writes) {
    const segment = familyPathOf(write)[depth]
    const branch = branches.get(segment)
    if (branch === undefined) branches.set(segment, [write])
    else branch.push(write)
  }
  const turns = [...branches].map(([segment, branch]) =>
    segment === undefined || branch.length === 1 ? branch : interleaveFamilies(branch, depth + 1),
  )
  return takeTurns(turns)
}

/** Run-scoped: owned by the run's one `RunSurfaceAdapter`. */
export class MethodSiblingFrontier {
  private readonly declared = new Map<string, AllowDeclaration>()
  /** The first page that rendered a form of each operation. */
  private readonly forms = new Map<
    string,
    { readonly at: OperationIdentity; readonly exchangeId: string }
  >()
  /** Personas the host's typed privilege ladder ranks admin or above. */
  private readonly admins: ReadonlySet<string>

  constructor(personas: readonly SiblingPersona[]) {
    const isAdmin = (p: SiblingPersona): boolean =>
      (declaredPersonaRank({ ...p, role: p.role ?? null }) ?? -1) >= ADMIN_RANK
    this.admins = new Set(personas.filter(isAdmin).map(p => p.id))
  }

  /** Keep what an answer on `at` declared; `identityOf` keys a form's action as the ledger keys a request sent there. */
  observe(
    at: OperationIdentity,
    answer: AnswerDeclarations,
    identityOf: (action: OperationSpelling) => OperationIdentityResult,
  ): void {
    this.observeMethods(at, answer.allowedMethods, answer.exchangeId)
    for (const action of answer.formActions) {
      const named = identityOf(action)
      if (named.kind === 'rejected') continue
      const { identity } = named
      if (!this.forms.has(identity.key))
        this.forms.set(identity.key, { at: identity, exchangeId: answer.exchangeId })
    }
  }

  private observeMethods(
    at: OperationIdentity,
    methods: readonly string[],
    exchangeId: string,
  ): void {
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

  /**
   * Who another operation on a path answered `2xx` this run, for any operation on it: unsent, refused or served itself.
   * Personas declared admin are left out, and so is what the operation asked about answered.
   */
  sibling2xxOf(operations: readonly SurfaceOperationRecord[]): Sibling2xxReader {
    const served = new Map<string, { readonly key: string; readonly persona: string }[]>()
    for (const { identity, answers } of operations)
      for (const { persona, status, phase } of answers) {
        if (phase === 'prior_run' || status < 200 || status >= 300 || this.admins.has(persona))
          continue
        const sighting = { key: identity.operation.key, persona }
        const known = served.get(placeOf(identity))
        if (known === undefined) served.set(placeOf(identity), [sighting])
        else known.push(sighting)
      }
    return at => {
      const siblings = (served.get(placeOf(at)) ?? []).filter(s => s.key !== at.operation.key)
      return [...new Set(siblings.map(s => s.persona))]
    }
  }

  /**
   * The four lists over the ledger's operations; the operations multiplexed on one path count as that path. Only the
   * frontier's order passes `spelling`.
   */
  read(
    operations: readonly SurfaceOperationRecord[],
    mounts: readonly ObservedMountFact[],
    spelling: MountSpellingOptions = NAMED_MOUNTS_ONLY,
  ): MethodSiblings {
    const mountedSpellingOf = mountedSpellingsOf(operations, mounts, spelling)
    const sent = new Map<string, Set<string>>()
    const gets = new Map<string, SurfacePath & { readonly statuses: Set<number> }>()
    const sibling2xxOf = this.sibling2xxOf(operations)
    const unsent = new Map<string, UnsentWrite>()
    for (const o of operations) {
      const { origin, operation } = o.identity
      if (!wasSent(o)) {
        if (!isStateChangingMethod(operation.method)) continue
        const mounted = mountedSpellingOf(o)
        if (mounted !== null && mounted.record !== null && wasSent(mounted.record)) continue
        const at = mounted?.operation ?? operation
        const key = `${origin} ${at.key}`
        const spelled = o.spelledInSource || unsent.get(key)?.spelled === true
        unsent.set(key, { origin, operation: at, spelled })
        continue
      }
      const place = placeOf(o.identity)
      sent.set(place, (sent.get(place) ?? new Set()).add(operation.method))
      if (operation.method !== 'GET') continue
      const row = gets.get(place) ?? { path: operation.template, origin, statuses: new Set() }
      for (const { status } of o.answers) row.statuses.add(status)
      gets.set(place, row)
    }
    const rankOf = (at: UnsentWrite): number => unsentRankOf(at, sibling2xxOf(at).length > 0)
    const ranked = [...unsent.values()].sort((a, b) => rankOf(a) - rankOf(b))
    const unsentMutating = [ranked.filter(w => w.spelled), ranked.filter(w => !w.spelled)]
      .flatMap(half => interleaveFamilies(half))
      .map((at): UnsentMutatingRow => ({
        op: at.operation.key,
        origin: at.origin,
        sibling2xxPersonas: sibling2xxOf(at),
      }))
    const getOnlyPaths = [...gets].flatMap(([place, { statuses, ...at }]) =>
      [...(sent.get(place) ?? [])].some(isStateChangingMethod)
        ? []
        : [{ ...at, statuses: [...statuses] }],
    )
    const unsentAllowed = [...this.declared].flatMap(([place, { methods, ...at }]) => {
      const untried = [...methods].filter(m => sent.get(place)?.has(m) !== true)
      return untried.length === 0 ? [] : [{ ...at, methods: untried }]
    })
    const sentKeys = new Set(operations.filter(wasSent).map(o => o.identity.key))
    const unsentForms = [...this.forms.values()].flatMap(({ at, exchangeId }): UnsentFormRow[] => {
      const { origin, operation } = at
      // A bare form is reached by any variant of its path; one that names a dispatch only by that very operation.
      const isSent =
        operation.dispatch === ''
          ? sent.get(placeOf(at))?.has(operation.method) === true
          : sentKeys.has(at.key)
      return isSent ? [] : [{ op: operation.key, origin, exchangeId }]
    })
    return { unsentMutating, getOnlyPaths, unsentAllowed, unsentForms }
  }
}

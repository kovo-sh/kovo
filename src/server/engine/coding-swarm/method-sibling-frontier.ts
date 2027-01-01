/**
 * The run's method siblings as five raw reads of the surface ledger, spec or no spec: the state-changing operations no
 * request reached, the other operations no request reached, the paths `GET` was sent to and no state-changing method was, the methods a `405` / `OPTIONS`
 * answer's `Allow` header declared that no request used, and the operations an answered page's `<form>`s submit to that
 * no request reached.
 * Passive (Harness Law 3): the host only reads answers the run already drew and never sends a request to learn a method.
 * Nothing is ranked, clipped or gated: every list is in first-seen order. An unsent catch-all route is left out once a
 * concrete path beneath it showed a route (`catchAllProjectionOf`). Declarations are this session's only: a resumed
 * run hears them again.
 */
import type { TypedPersonaPrivilege } from '../../core/auth/persona-rank.ts'
import type {
  OperationIdentity,
  OperationIdentityResult,
  OperationSpelling,
} from '../../core/coverage/operation-identity.ts'
import {
  isServedAnswer,
  type ObservedMountFact,
  type SurfaceOperationRecord,
} from '../../core/coverage/surface-ledger-types.ts'
import { headerCI, type HeaderBag } from '../../core/http/header-read.ts'
import { canonicalMethod, isStateChangingMethod } from '../../core/http/method-semantics.ts'
import { signInMountsOf } from '../../core/http/prg-write-redirect.ts'
import type { CanonicalOrigin } from '../../core/ports/floor-and-load.ts'
import { isHttpMethod } from '../../core/url/exact-operation.ts'
import type { CanonicalOperationKey } from '../../core/url/lead-operation-key.ts'
import { catchAllProjectionOf } from './catch-all-projection.ts'
import {
  mountedSpellingsOf,
  standsAsSpelled,
  type MountedSpelling,
} from './mounted-source-spelling.ts'
import { assertNever } from './seam-contracts.ts'
import { hasActed } from './unproved-operations.ts'

/** One path template on its origin, spelled as the `operations` rows spell it. */
interface SurfacePath {
  readonly path: string
  readonly origin: CanonicalOrigin
}

/**
 * A state-changing operation something named and no request reached, spelled as its `operations` row spells it, or under
 * a mount the app serves that path at (`mountedSpellingsOf`), one row per mount it was not sent under
 * (`standsAsSpelled`: one row in all).
 */
export interface UnsentMutatingRow {
  readonly op: string
  readonly origin: CanonicalOrigin
  /** Personas that another operation on the same path answered `2xx`, first-seen order. */
  readonly sibling2xxPersonas: readonly string[]
}

/** The same for an operation that changes no state: something named it and no request reached it. */
export type UnsentReadRow = Pick<UnsentMutatingRow, 'op' | 'origin'>

/** One roster persona. */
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

/** The five lists, each in first-seen order. */
export interface MethodSiblings {
  readonly unsentMutating: readonly UnsentMutatingRow[]
  readonly unsentSourceReads: readonly UnsentReadRow[]
  readonly getOnlyPaths: readonly GetOnlyPathRow[]
  readonly unsentAllowed: readonly UnsentAllowedRow[]
  readonly unsentForms: readonly UnsentFormRow[]
}

/** A form's action, and the literal pairs its body sends (`FormAction`). */
type DeclaredFormAction = OperationSpelling & { readonly formPairs: readonly string[] }

/** What one answered hop declares (`RouteHop`; `[]`: nothing). */
interface AnswerDeclarations {
  readonly allowedMethods: readonly string[]
  readonly formActions: readonly DeclaredFormAction[]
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
 * How far the run got on an operation:
 * - `unsent`: no request reached it.
 * - `probed_unserved`: requests reached it and the app acted on none (`4xx`, `5xx`, a GraphQL refusal, a redirect that
 *   shows no effect).
 * - `acted`: the app acted on a request (`hasActed`), or a proof round witnessed its effect.
 */
export type OperationReachState = 'unsent' | 'probed_unserved' | 'acted'

/** Reads each operation's {@link OperationReachState}; `mounts`: every mount the run observed. */
export function operationReachOf(
  mounts: readonly ObservedMountFact[],
): (o: SurfaceOperationRecord) => OperationReachState {
  const mountsOn = signInMountsOf(mounts)
  return o => {
    if (!wasSent(o)) return 'unsent'
    const { origin, operation } = o.identity
    const isActed =
      o.answers.some(a => hasActed(a, operation, mountsOn(origin))) ||
      o.proofs.some(({ verdict: { kind } }) => kind === 'confirmed' || kind === 'policy_sealed')
    return isActed ? 'acted' : 'probed_unserved'
  }
}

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

/** Run-scoped: owned by the run's one `RunSurfaceAdapter`. */
export class MethodSiblingFrontier {
  private readonly declared = new Map<string, AllowDeclaration>()
  /** The first page that rendered a form of each operation. */
  private readonly forms = new Map<
    string,
    { readonly at: OperationIdentity; readonly exchangeId: string }
  >()

  /** Keep what an answer on `at` declared; `identityOf` keys a form's action as the ledger keys a request sent there. */
  observe(
    at: OperationIdentity,
    answer: AnswerDeclarations,
    identityOf: (action: DeclaredFormAction) => OperationIdentityResult,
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
   * An admin counts: its `2xx` shows the path is live. What the operation asked about answered is left out.
   */
  sibling2xxOf(operations: readonly SurfaceOperationRecord[]): Sibling2xxReader {
    const served = new Map<string, { readonly key: string; readonly persona: string }[]>()
    for (const { identity, answers } of operations)
      for (const answer of answers) {
        if (answer.phase === 'prior_run' || !isServedAnswer(answer)) continue
        const sighting = { key: identity.operation.key, persona: answer.persona }
        const known = served.get(placeOf(identity))
        if (known === undefined) served.set(placeOf(identity), [sighting])
        else known.push(sighting)
      }
    return at => {
      const siblings = (served.get(placeOf(at)) ?? []).filter(s => s.key !== at.operation.key)
      return [...new Set(siblings.map(s => s.persona))]
    }
  }

  /** The five lists over the ledger's operations; the operations multiplexed on one path count as that path. */
  read(
    operations: readonly SurfaceOperationRecord[],
    mounts: readonly ObservedMountFact[],
  ): MethodSiblings {
    const spellingsOf = mountedSpellingsOf(operations, mounts)
    const catchAlls = catchAllProjectionOf(operations)
    const sent = new Map<string, Set<string>>()
    const gets = new Map<string, SurfacePath & { readonly statuses: Set<number> }>()
    const sibling2xxOf = this.sibling2xxOf(operations)
    const unsent = new Map<string, OperationPlace>()
    const listUnsent = (origin: CanonicalOrigin, spellings: readonly MountedSpelling[]): void => {
      for (const { operation, record } of spellings)
        if (record === null || !wasSent(record))
          unsent.set(`${origin} ${operation.key}`, { origin, operation })
    }
    const reachOf = operationReachOf(mounts)
    for (const o of operations) {
      const { origin, operation } = o.identity
      const reach = reachOf(o)
      switch (reach) {
        case 'unsent': {
          const mounted = spellingsOf(o)
          if (!standsAsSpelled(mounted)) listUnsent(origin, mounted)
          else if (!catchAlls.hides(o)) listUnsent(origin, [{ operation, record: o }])
          continue
        }
        case 'probed_unserved': {
          // Not served as the source spells it: each mount the app serves that path under is still to be sent.
          const mounted = spellingsOf(o)
          if (!standsAsSpelled(mounted)) listUnsent(origin, mounted)
          break
        }
        case 'acted':
          break
        default:
          assertNever(reach, 'OperationReachState')
      }
      const place = placeOf(o.identity)
      sent.set(place, (sent.get(place) ?? new Set()).add(operation.method))
      if (operation.method !== 'GET') continue
      const row = gets.get(place) ?? { path: operation.template, origin, statuses: new Set() }
      for (const { status } of o.answers) row.statuses.add(status)
      gets.set(place, row)
    }
    const [unsentMutating, unsentSourceReads]: [UnsentMutatingRow[], UnsentReadRow[]] = [[], []]
    for (const at of unsent.values()) {
      const row = { op: at.operation.key, origin: at.origin }
      if (isStateChangingMethod(at.operation.method))
        unsentMutating.push({ ...row, sibling2xxPersonas: sibling2xxOf(at) })
      else unsentSourceReads.push(row)
    }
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
    return { unsentMutating, unsentSourceReads, getOnlyPaths, unsentAllowed, unsentForms }
  }
}

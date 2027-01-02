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
  isOwnFact,
  type ObservedMountFact,
  type SurfaceOperationRecord,
} from '../../core/coverage/surface-ledger-types.ts'
import { headerCI, type HeaderBag } from '../../core/http/header-read.ts'
import { canonicalMethod, isStateChangingMethod } from '../../core/http/method-semantics.ts'
import { signInMountsOf } from '../../core/http/prg-write-redirect.ts'
import type { CanonicalOrigin } from '../../core/ports/floor-and-load.ts'
import { isHttpMethod } from '../../core/url/exact-operation.ts'
import type { CanonicalOperationKey, SurfaceOperation } from '../../core/url/lead-operation-key.ts'
import { catchAllProjectionOf } from './catch-all-projection.ts'
import {
  mountedSpellingsOf,
  placeOf,
  sharesHandlerFile,
  standsAsSpelled,
  type MountedSpelling,
} from './mounted-source-spelling.ts'
import { assertNever } from './seam-contracts.ts'
import { hasActed } from './acted-basis.ts'
import { distinctPairs, type ProberOwnerPair } from './unproved-operations.ts'

/** One path template on its origin, spelled as the `operations` rows spell it. */
interface SurfacePath {
  readonly path: string
  readonly origin: CanonicalOrigin
}

/**
 * An operation something named and no request reached, spelled as its `operations` row spells it, or under
 * a mount the app serves that path at (`mountedSpellingsOf`), one row per mount it was not sent under
 * (`standsAsSpelled`: one row in all).
 */
export interface UnsentOperationRow {
  readonly op: string
  readonly origin: CanonicalOrigin
  /** What workers wrote on its guards when they registered its source route (`[]`: nothing). */
  readonly guardNotes: readonly string[]
  /** Whom the app acted for (`hasActed`) on another operation of the same path, first-seen order. */
  readonly siblingActedPersonas: readonly string[]
  /** Whose object a read on the same path served each persona ({@link PathSiblings.readOwners}). */
  readonly siblingReadOwners: readonly ProberOwnerPair[]
  /**
   * The other operations of its origin that a handler file of its own registers and the app acted on, as the app serves
   * them, first-seen order (`[]`: none, or no handler file is known). It ranks and gates nothing.
   */
  readonly handlerFileSiblingsActed: readonly CanonicalOperationKey[]
}

/** One roster persona. */
export interface SiblingPersona extends Partial<TypedPersonaPrivilege> {
  readonly id: string
  readonly authenticated: boolean
  /** Host-attested tenant of its principal; `null` or absent: none attested, so it shares one with nobody. */
  readonly tenant?: string | null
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

/** The lists that name work no operation row does, each in first-seen order. */
interface FrontierSiblings {
  readonly getOnlyPaths: readonly GetOnlyPathRow[]
  readonly unsentAllowed: readonly UnsentAllowedRow[]
  readonly unsentForms: readonly UnsentFormRow[]
}

/** The five lists, each in first-seen order. */
export interface MethodSiblings extends FrontierSiblings {
  readonly unsentMutating: readonly UnsentOperationRow[]
  readonly unsentSourceReads: readonly UnsentOperationRow[]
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

/** Whether a request of this run reached the operation: a run it resumed says nothing of what this one sent. */
export const wasSent = ({
  answers,
  proofs,
}: Pick<SurfaceOperationRecord, 'answers' | 'proofs'>): boolean =>
  answers.some(isOwnFact) || proofs.some(isOwnFact)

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
      o.answers.some(a => isOwnFact(a) && hasActed(a, operation, mountsOn(origin))) ||
      o.proofs.some(
        p =>
          isOwnFact(p) && (p.verdict.kind === 'confirmed' || p.verdict.kind === 'policy_sealed'),
      )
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

const pathOf = ({ origin, operation }: OperationPlace): string =>
  placeOf(origin, operation.template)

/** What the app did on the other operations of an operation's origin and path template this run, first-seen order. */
interface PathSiblings {
  readonly actedPersonas: readonly string[]
  /** Each persona a read there served, and each roster persona whose canary that answer's body showed. */
  readonly readOwners: readonly ProberOwnerPair[]
}

/**
 * Reads the {@link PathSiblings} of any operation on a path: unsent, refused or served itself. An answer counts once it
 * shows the app acted (`hasActed`: a write's Post/Redirect/Get too, a sign-in bounce never), an admin's included: it shows
 * the path is live. What the operation asked about answered is left out.
 */
export function pathSiblingsOf(
  operations: readonly SurfaceOperationRecord[],
  mounts: readonly ObservedMountFact[],
): (at: OperationPlace) => PathSiblings {
  const mountsOn = signInMountsOf(mounts)
  const acted = operations.flatMap(({ identity, answers }) => {
    const onOrigin = mountsOn(identity.origin)
    const live = answers.filter(
      a => isOwnFact(a) && hasActed(a, identity.operation, onOrigin),
    )
    return live.length === 0 ? [] : [{ identity, live }]
  })
  const actedAt = Map.groupBy(acted, ({ identity }) => pathOf(identity))
  return at => {
    const siblings = (actedAt.get(pathOf(at)) ?? []).filter(
      s => s.identity.operation.key !== at.operation.key,
    )
    const pairs = siblings
      .filter(s => !isStateChangingMethod(s.identity.operation.method))
      .flatMap(s => s.live)
      .flatMap(({ persona: prober, attestedOwners }) =>
        attestedOwners.map(attestedOwner => ({ prober, attestedOwner })),
      )
    return {
      actedPersonas: [...new Set(siblings.flatMap(s => s.live.map(a => a.persona)))],
      readOwners: distinctPairs(pairs),
    }
  }
}

/**
 * Reads {@link UnsentOperationRow.handlerFileSiblingsActed} of a source route: a route the source registers counts as acted
 * where it is spelled or under a mount (`spellingsOf`).
 */
function actedInFileReader(
  operations: readonly SurfaceOperationRecord[],
  spellingsOf: (o: SurfaceOperationRecord) => readonly MountedSpelling[],
  reachOf: (o: SurfaceOperationRecord) => OperationReachState,
): (o: SurfaceOperationRecord) => readonly CanonicalOperationKey[] {
  const acted = operations
    .filter(o => o.handlers.length > 0)
    .flatMap(source => {
      const spelled = [source, ...spellingsOf(source).flatMap(({ record }) => record ?? [])]
      const keys = spelled.filter(o => reachOf(o) === 'acted').map(o => o.identity.operation.key)
      return keys.length === 0 ? [] : [{ source, keys }]
    })
  return o => {
    // Without a handler file of its own, `sharesHandlerFile` tells it from no route.
    if (o.handlers.length === 0) return []
    const beside = acted.filter(
      ({ source }) =>
        source !== o &&
        source.identity.origin === o.identity.origin &&
        sharesHandlerFile(o, source),
    )
    return [...new Set(beside.flatMap(({ keys }) => keys))]
  }
}

/** An {@link UnsentOperationRow} without what the run drew on its path, and its operation. */
interface UnsentOperation extends Omit<
  UnsentOperationRow,
  'siblingActedPersonas' | 'siblingReadOwners'
> {
  readonly operation: SurfaceOperation
}

/** Every operation the unsent lists name, whatever its method, first-seen order. */
export function unsentOperationsOf(
  operations: readonly SurfaceOperationRecord[],
  mounts: readonly ObservedMountFact[],
): readonly UnsentOperation[] {
  const spellingsOf = mountedSpellingsOf(operations, mounts)
  const catchAlls = catchAllProjectionOf(operations)
  const reachOf = operationReachOf(mounts)
  const actedInFileOf = actedInFileReader(operations, spellingsOf, reachOf)
  const unsent = new Map<string, UnsentOperation>()
  const list = (source: SurfaceOperationRecord, spellings: readonly MountedSpelling[]): void => {
    const { origin } = source.identity
    for (const { operation, record } of spellings) {
      if (record !== null && wasSent(record)) continue
      const key = placeOf(origin, operation.key)
      const held = unsent.get(key)?.guardNotes ?? []
      const notes = new Set([...held, ...source.guardNotes, ...(record?.guardNotes ?? [])])
      const handlerFileSiblingsActed = actedInFileOf(source)
      const facts = { guardNotes: [...notes], handlerFileSiblingsActed }
      unsent.set(key, { op: operation.key, origin, operation, ...facts })
    }
  }
  for (const o of operations) {
    const reach = reachOf(o)
    switch (reach) {
      case 'unsent': {
        // Only a run this one resumed reached it and nothing names it: the open list leaves it out too.
        if (o.sources.length === 0 && o.answers.length + o.proofs.length > 0) break
        const mounted = spellingsOf(o)
        if (!standsAsSpelled(mounted)) list(o, mounted)
        else if (!catchAlls.hides(o)) list(o, [{ operation: o.identity.operation, record: o }])
        break
      }
      case 'probed_unserved': {
        // Not served as the source spells it: each mount the app serves that path under is still to be sent.
        const mounted = spellingsOf(o)
        if (!standsAsSpelled(mounted)) list(o, mounted)
        break
      }
      case 'acted':
        break
      default:
        assertNever(reach, 'OperationReachState')
    }
  }
  return [...unsent.values()]
}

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
    const place = pathOf(at)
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

  /** The five lists over the ledger's operations; the operations multiplexed on one path count as that path. */
  read(
    operations: readonly SurfaceOperationRecord[],
    mounts: readonly ObservedMountFact[],
  ): MethodSiblings {
    const siblingsOn = pathSiblingsOf(operations, mounts)
    const unsent = unsentOperationsOf(operations, mounts)
    const rowOf = ({ operation, ...row }: UnsentOperation): UnsentOperationRow => {
      const { actedPersonas, readOwners } = siblingsOn({ origin: row.origin, operation })
      return { ...row, siblingActedPersonas: actedPersonas, siblingReadOwners: readOwners }
    }
    const isWrite = ({ operation }: UnsentOperation): boolean =>
      isStateChangingMethod(operation.method)
    return {
      unsentMutating: unsent.filter(isWrite).map(rowOf),
      unsentSourceReads: unsent.filter(u => !isWrite(u)).map(rowOf),
      ...this.frontierSiblings(operations),
    }
  }

  /** The three lists that name work no operation row does: read off what was sent, never off the unsent routes. */
  frontierSiblings(operations: readonly SurfaceOperationRecord[]): FrontierSiblings {
    const reached = operations.filter(wasSent)
    const sent = new Map<string, Set<string>>()
    const gets = new Map<string, SurfacePath & { readonly statuses: Set<number> }>()
    for (const { identity, answers } of reached) {
      const { origin, operation } = identity
      const place = pathOf(identity)
      sent.set(place, (sent.get(place) ?? new Set()).add(operation.method))
      if (operation.method !== 'GET') continue
      const row = gets.get(place) ?? { path: operation.template, origin, statuses: new Set() }
      for (const { status } of answers.filter(isOwnFact)) row.statuses.add(status)
      gets.set(place, row)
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
    const sentKeys = new Set(reached.map(o => o.identity.key))
    const unsentForms = [...this.forms.values()].flatMap(({ at, exchangeId }): UnsentFormRow[] => {
      const { origin, operation } = at
      // A bare form is reached by any variant of its path; one that names a dispatch only by that very operation.
      const isSent =
        operation.dispatch === ''
          ? sent.get(pathOf(at))?.has(operation.method) === true
          : sentKeys.has(at.key)
      return isSent ? [] : [{ op: operation.key, origin, exchangeId }]
    })
    return { getOnlyPaths, unsentAllowed, unsentForms }
  }
}

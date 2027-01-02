/**
 * The Root's open work, on `[host facts]` lines of their own under each `[host progress]` line: which operations the app
 * acted on still owe a verdict, where a stored marker was shown, how much of each route file was read, and what no
 * request or anchor reached yet.
 * This is the one place these lists are rendered. Facts, never a reason to hold a `finish_scan` (Harness Law 3), so
 * nothing is ranked or clipped; a list is stated whole once per session and by changed row afterwards. The one that
 * grows with an app's whole schema is stated by count and by the `route-coverage.json` field that holds every row.
 * The proves run so far, by oracle class, stand above the lists on every turn: the footer states them only when they change.
 */
import { ANONYMOUS_PERSONA, canonicalPersonaId } from '../../core/auth/unauthenticated-persona.ts'
import { isStateChangingMethod } from '../../core/http/method-semantics.ts'
import { carrierNamesOf } from '../../core/coverage/surface-ledger-types.ts'
import type { CanonicalOrigin } from '../../core/ports/floor-and-load.ts'
import type { CarrierAnswer } from './anonymous-carrier-split.ts'
import { paramCells, type TracedSink } from './board-frontier.ts'
import type { ActiveWorkClaim } from './board-lead-lifecycle.ts'
import type { RootOpenWorkKey } from './host-facts.ts'
import { inertText } from './inert-line-text.ts'
import type { UnsentOperationRow } from './method-sibling-frontier.ts'
import { is2xx } from './catch-all-projection.ts'
import {
  renderProvesByClass,
  ROUTE_COVERAGE_FILE,
  type OracleClassSplit,
} from './root-finish-telemetry.ts'
import { assertNever } from './seam-contracts.ts'
import {
  accessOpenCells,
  answeredOf,
  handlerFileActedCells,
  isAskedBare,
  isGraphqlRefusal,
  ownerCellsOf,
  siblingReadOwnerCells,
  type OpenWorkRow,
} from './open-work-rows.ts'
import type { ConfirmedCapsule } from './shared-plane-receipts.ts'
import { rangesText } from './source-read-ranges.ts'
import type { RouteFileRow, RouteLedgerTally, SurfaceCoverage } from './surface-rows.ts'
import {
  namedOpenRowsOf,
  opNamesOf,
  openActedOf,
  openActedWritesOf,
} from './unproved-operations.ts'

/** One proof whose live effect is sealed for policy review: a base a second step may build on, never a confirmation. */
export interface PolicySealedFootholdRow {
  /** `<worker>:p<N>`. */
  readonly roundId: string
  readonly workerId: string
  readonly operation: string
  /** The declared parameters it tested (`null`: the host's record names none). */
  readonly mutation: string | null
  /** `PolicySealedEscalation.bindingLeafPaths`. */
  readonly bindingLeafPaths: readonly string[]
}

// `ex_1#/items/3/id` as `/items/*/id`: a list answer states each leaf once, whatever its length.
const leafShapeOf = (path: string): string =>
  path
    .slice(path.indexOf('#') + 1)
    .split('/')
    .map(token => (String(Number.parseInt(token, 10)) === token ? '*' : token))
    .join('/')

// Of the characters `inertText` spells out, the ones no cell of `kovo-board open` spells by itself.
// @syntactic-regex: lexer `inputCells` — line, separator and list delimiters of the host's own line
const LINE_BREAKING = /[\p{C}\p{Z}\\[\]]/gu

/** `policy_sealed_footholds=N [<round> <operation> (mutation=<names> leaves=<pointers>); ...]`, every row (`null`: none). */
export function formatPolicySealedFootholdsLine(
  rows: readonly PolicySealedFootholdRow[],
): string | null {
  if (rows.length === 0) return null
  const named = rows.map(({ roundId, operation, mutation, bindingLeafPaths }) => {
    const leaves = [...new Set(bindingLeafPaths.map(path => inertText(leafShapeOf(path), '')))]
    const facts = [
      ...(mutation === null ? [] : [`mutation=${inertText(mutation, ',')}`]),
      ...(leaves.length === 0 ? [] : [`leaves=${leaves.join(',')}`]),
    ]
    return `${roundId} ${inertText(operation, ' ')}${facts.length === 0 ? '' : ` (${facts.join(' ')})`}`
  })
  return `policy_sealed_footholds=${rows.length} [${named.join('; ')}]`
}

/** One kernel confirmation on the board, as its `confirmed` event states it. */
export interface ConfirmedFootholdRow {
  readonly workerId: string
  readonly oracle: string
  /** `null`: the proof names no method-exact operation. */
  readonly operationKey: string | null
  readonly receiptId: string
  readonly capsule: ConfirmedCapsule
}

/**
 * `confirmed_footholds=N [<receiptId> <worker> <operation> (<oracle>); ...]`: every confirmation, in board
 * order (`null`: none). Each is counted in `confirmed` already; a policy-sealed proof is never one of these rows.
 */
export function formatConfirmedFootholdsLine(rows: readonly ConfirmedFootholdRow[]): string | null {
  const named = rows.map(({ receiptId, workerId, operationKey, oracle }) =>
    [receiptId, workerId, ...(operationKey === null ? [] : [inertText(operationKey, ' ')])]
      .concat(`(${inertText(oracle, '')})`)
      .join(' '),
  )
  return named.length === 0 ? null : `confirmed_footholds=${named.length} [${named.join('; ')}]`
}

/** One list: each row's name and its facts, as the line spells them (`''`: the name says it all). */
type NamedRows = ReadonlyMap<string, string>

/** Every list as of one moment, or as a session was last shown it, and the host's prove tally then. */
export interface RootOpenWork extends Readonly<Record<RootOpenWorkKey, NamedRows>> {
  /** `RootSurfaceHost.provesRun`. */
  readonly provesByClass: OracleClassSplit
}

/** A fresh session has been shown nothing. */
export const FRESH_OPEN_WORK: RootOpenWork = {
  provesByClass: { authz: 0, nonAuthz: 0 },
  unproved_served_claims: new Map(),
  active_claims: new Map(),
  traced_sinks: new Map(),
  route_files: new Map(),
  unsent_mutating_ops: new Map(),
  probed_unserved_ops: new Map(),
  unvisited_source_dirs: new Map(),
  unsent_source_reads: new Map(),
  unplaced_graphql_ops: new Map(),
}

/** How a list is stated. */
type OpenWorkSpelling =
  | { readonly kind: 'named' }
  /** By count: `field` of `route-coverage.json` holds its rows. */
  | { readonly kind: 'counted'; readonly field: keyof SurfaceCoverage }

/** Every list's spelling, in line order. */
const OPEN_WORK_SPELLING: Readonly<Record<RootOpenWorkKey, OpenWorkSpelling>> = {
  unproved_served_claims: { kind: 'named' },
  active_claims: { kind: 'named' },
  traced_sinks: { kind: 'named' },
  route_files: { kind: 'named' },
  unsent_mutating_ops: { kind: 'named' },
  probed_unserved_ops: { kind: 'named' },
  unvisited_source_dirs: { kind: 'named' },
  unsent_source_reads: { kind: 'named' },
  unplaced_graphql_ops: { kind: 'counted', field: 'unplaced_graphql_operations' },
}

/** The names of operations no request reached: none has shown a served-id parameter. */
export const unsentNamesOf = (
  rows: readonly { readonly op: string; readonly origin: CanonicalOrigin }[],
): string[] =>
  opNamesOf(rows.map(({ op, origin }) => ({ op, origin, wireObservedServedIdParams: [] })))

/** `[guard: <note>]`: what a worker wrote on the route's guards when it registered it (`''`: nothing). */
const guardTagOf = (note: string | null): string =>
  note === null ? '' : `[guard: ${inertText(note, ' ')}]`

/** Every guard note of an operation as one (`null`: none). */
export const guardNoteOf = (notes: readonly string[]): string | null =>
  notes.length === 0 ? null : notes.join(' | ')

/** An operation no request reached, with its guard note: `PATCH /a/:id [guard: requireOwner]`. */
export function formatUnsentOpWithGuard(operation: string, guardNote: string | null): string {
  return [inertText(operation, ' '), guardTagOf(guardNote)].filter(Boolean).join(' ')
}

const bareRows = (names: readonly string[]): NamedRows => new Map(names.map(name => [name, '']))

const listOf = (personas: readonly string[]): string => personas.join(',') || 'none'

/**
 * `untested=anonymous,bob`: who has drawn no answer on the row (`none`: everyone has). The signed-out persona comes first,
 * on a roster that leaves it out too, until a bare request was answered, whatever it drew.
 */
const untestedOf = (row: OpenWorkRow): string => {
  const signedIn = row.untestedPersonas.filter(p => canonicalPersonaId(p) !== ANONYMOUS_PERSONA)
  return `untested=${listOf([...(isAskedBare(row) ? [] : [ANONYMOUS_PERSONA]), ...signedIn])}`
}

/** `bare:401`, `x-service-token:200`: what a signed-out request presented, and the status it drew. */
const carrierAnswerText = ({ carriers, status }: CarrierAnswer): string =>
  `${
    carrierNamesOf(carriers)
      .map(name => inertText(name, ''))
      .join('+') || 'bare'
  }:${status}`

/** `anon_split=(bare:401,x-service-token:200)`: each refusal a further carrier turned into a serve (`[]`: none). */
const anonymousSplitCells = ({ anonymousSplits }: OpenWorkRow): string[] =>
  anonymousSplits.length === 0
    ? []
    : [
        `anon_split=${anonymousSplits
          .map(s => `(${carrierAnswerText(s.refused)},${carrierAnswerText(s.served)})`)
          .join(',')}`,
      ]

/**
 * `coverage=single_persona_2xx served=ada untested=anonymous,bob proves=0`: the row's raw coverage, zeros included, and its
 * signed-out splits when it has any.
 */
function coverageFactsOf(row: OpenWorkRow): string {
  const served = Object.entries(row.answeringPersonas).flatMap(([persona, statuses]) =>
    statuses.some(s => is2xx(s) && !isGraphqlRefusal(row, persona, s)) ? [persona] : [],
  )
  return [
    `coverage=${row.personaCoverage}`,
    `served=${listOf(served)}`,
    untestedOf(row),
    `proves=${row.proveAttempts}`,
    ...anonymousSplitCells(row),
  ].join(' ')
}

/** `redirectsTo=/sign-in,/orders/:id`: the distinct routes the row's redirects pointed at (`[]`: none). */
const redirectCells = ({ redirectLocations }: OpenWorkRow): string[] =>
  redirectLocations.length === 0
    ? []
    : [`redirectsTo=${redirectLocations.map(to => inertText(to, '')).join(',')}`]

/** `answered=ada:302/404 untested=anonymous,bob redirectsTo=/sign-in`, by the name of each operation sent to and never served. */
export function probedUnservedOf(rows: RouteLedgerTally['probedUnserved']): NamedRows {
  const factsOf = (r: OpenWorkRow): string =>
    [
      `answered=${answeredOf(r, Object.keys(r.answeringPersonas))}`,
      untestedOf(r),
      ...redirectCells(r),
    ].join(' ')
  return new Map(opNamesOf(namedOpenRowsOf(rows)).map((name, i) => [name, factsOf(rows[i]!)]))
}

/**
 * `unsentParams=body:q explored_only=query:sort testedBy=query_differential(query:id)`: the declared inputs of a row, as
 * `kovo-board open` prints them. The names are the target's own text. Where nothing declares any,
 * `params=undeclared(sent=2)` counts the distinct names sent there (`[]`: none was). `triedInputOracles=xss_stored`: each
 * input oracle a verdict settled there that no `testedBy` names, its input being undeclared or unknown to the host.
 */
const inputCells = ({ params }: OpenWorkRow): string[] => {
  const named = new Set(params.kind === 'declared' ? params.tested.flatMap(p => p.testedBy) : [])
  const unnamed = params.triedInputOracles.filter(oracle => !named.has(oracle))
  const tried = unnamed.length === 0 ? [] : [`triedInputOracles=${unnamed.join(',')}`]
  if (params.kind === 'undeclared')
    return [
      ...(params.sentCount > 0 ? [`params=undeclared(sent=${params.sentCount})`] : []),
      ...tried,
    ]
  const cells = paramCells(params).map(cell =>
    cell.replace(LINE_BREAKING, found => inertText(found, '')),
  )
  return [...cells, ...tried]
}

/** `at=src/a.ts:12,src/b.ts:4`: where the operation's handlers were registered (`[]`: nobody registered one). */
const handlerCells = ({ handlers }: OpenWorkRow): string[] =>
  handlers.length === 0 ? [] : [`at=${handlers.map(at => inertText(at, '')).join(',')}`]

/** `guard=<notes>`, last on its row because a note holds spaces (`[]`: nobody wrote one). */
const guardCells = ({ guardNotes }: OpenWorkRow): string[] => {
  const note = guardNoteOf(guardNotes)
  return note === null ? [] : [`guard=${inertText(note, ' ')}`]
}

/**
 * Every acted write, then every acted read, whoever was served it. A row is one operation with the served-id parameters it
 * was sent with, and shows all its claim classes still open (a verdict on one hides no other), whose objects the host saw
 * served on its path (the cells `kovo-board open` prints), its raw coverage ({@link coverageFactsOf}), whose access is left
 * open once somebody's was judged, the declared inputs still untested, and its handlers and their guard notes.
 */
function unprovedServedClaimsOf(open: RouteLedgerTally['open']): NamedRows {
  const reads = openActedOf(open).filter(r => !isStateChangingMethod(r.method))
  const rows = namedOpenRowsOf([...openActedWritesOf(open), ...reads])
  const factsOf = (r: OpenWorkRow): string =>
    [
      `(${r.outstandingProofFamilies.join(',')})`,
      ...ownerCellsOf(r),
      coverageFactsOf(r),
      ...accessOpenCells(r),
      ...inputCells(r),
      ...handlerCells(r),
      ...guardCells(r),
    ].join(' ')
  return new Map(opNamesOf(rows).map((name, i) => [name, factsOf(rows[i]!)]))
}

/** `#7 GET /a/:id (bola) by=w2`, `PATCH /b/:id @<origin> by=w3`: each lead and open row a session is on, and who. */
function activeClaimRowsOf(claims: readonly ActiveWorkClaim[]): NamedRows {
  const nameOf = (claim: ActiveWorkClaim): string => {
    switch (claim.kind) {
      case 'lead': {
        const { seq, route, oracle } = claim.lead
        return [
          `#${seq}`,
          ...(route === null ? [] : [inertText(route, ' ')]),
          ...(oracle === null ? [] : [`(${inertText(oracle, '')})`]),
        ].join(' ')
      }
      case 'frontier_row':
        return inertText(claim.name, ' ')
      default:
        return assertNever(claim, 'ActiveWorkClaim')
    }
  }
  return new Map(claims.map(claim => [nameOf(claim), `by=${claim.workerId}`]))
}

/** `PATCH /api/me(ada)->GET /team(bob)`: each write whose marker a later read showed, whatever is proved on either. */
function tracedSinkRowsOf(tracedSinks: readonly TracedSink[]): NamedRows {
  const ends = tracedSinks.flatMap(({ write, sink }) => [write, sink])
  // Named together, so a pair across origins spells both.
  const names = opNamesOf(ends.map(({ route, ...end }) => ({ op: route, ...end }))).map(
    (name, i) => `${name}(${ends[i]!.persona})`,
  )
  return bareRows(tracedSinks.map((_, i) => `${names[2 * i]}->${names[2 * i + 1]}`))
}

function readOf({ read }: RouteFileRow): string {
  if (read === null) return 'none'
  return `${rangesText(read.ranges)}/${read.totalLines}`
}

/**
 * Each unsent operation, with its guard note, whom the app acted for on another one of its path, whose objects a read there
 * served, and the operations of its handler file the app acted on.
 */
function unsentRowsOf(rows: readonly UnsentOperationRow[]): NamedRows {
  const factsOf = (r: UnsentOperationRow): string =>
    [
      ...(r.guardNotes.length === 0 ? [] : [guardTagOf(guardNoteOf(r.guardNotes))]),
      ...(r.siblingActedPersonas.length === 0
        ? []
        : [`(sibling_acted=${r.siblingActedPersonas.join(',')})`]),
      ...siblingReadOwnerCells(r.siblingReadOwners),
      ...handlerFileActedCells(r.handlerFileSiblingsActed),
    ].join(' ')
  return new Map(unsentNamesOf(rows).map((name, i) => [name, factsOf(rows[i]!)]))
}

/**
 * `unvisitedDirs`: `unvisitedSourceDirsOf` (`null`, no file in the checkout, names no directory). `claims`:
 * `BoardLeadLifecycle.activeClaims`. `provesByClass`: `RootSurfaceHost.provesRun`.
 */
export const rootOpenWorkOf = (
  {
    open,
    probedUnserved,
    routeFiles,
    siblings,
    tracedSinks,
    unplacedGraphql,
  }: Pick<
    RouteLedgerTally,
    'open' | 'probedUnserved' | 'routeFiles' | 'siblings' | 'tracedSinks' | 'unplacedGraphql'
  >,
  unvisitedDirs: readonly string[] | null,
  claims: readonly ActiveWorkClaim[],
  provesByClass: OracleClassSplit,
): RootOpenWork => ({
  provesByClass,
  unproved_served_claims: unprovedServedClaimsOf(open),
  active_claims: activeClaimRowsOf(claims),
  traced_sinks: tracedSinkRowsOf(tracedSinks),
  route_files: new Map(
    routeFiles.map(f => [f.path, `ops=${f.registeredOperations} read=${readOf(f)}`]),
  ),
  unsent_mutating_ops: unsentRowsOf(siblings.unsentMutating),
  probed_unserved_ops: probedUnservedOf(probedUnserved),
  unvisited_source_dirs: bareRows(unvisitedDirs ?? []),
  unsent_source_reads: unsentRowsOf(siblings.unsentSourceReads),
  unplaced_graphql_ops: bareRows(
    unplacedGraphql.map(
      ({ opType, field, declaringFile, line }) => `${opType} ${field} (${declaringFile}:${line})`,
    ),
  ),
})

const rowTextsOf = (rows: Iterable<readonly [string, string]>): string =>
  [...rows].map(([name, facts]) => (facts === '' ? name : `${name} ${facts}`)).join('; ')

/** One list's line against what was `shown` of it (`''`: nothing changed). */
function openWorkLine(key: RootOpenWorkKey, rows: NamedRows, shown: NamedRows): string {
  const changed = [...rows].filter(([name, facts]) => shown.get(name) !== facts)
  const closed = [...shown.keys()].filter(name => !rows.has(name))
  if (changed.length === 0 && closed.length === 0) return ''
  const head = `\n[host facts] ${key}`
  if (rows.size === 0) return `${head}=none`
  const spelling = OPEN_WORK_SPELLING[key]
  switch (spelling.kind) {
    case 'named':
      return `${head}=${rows.size}${namedChange(rows, shown, changed, closed)}`
    case 'counted':
      return shown.size === 0
        ? `${head}=${rows.size} (rows: .${spelling.field} in ${ROUTE_COVERAGE_FILE})`
        : `${head}=${rows.size} +${changed.length} -${closed.length}`
    default:
      return assertNever(spelling, 'OpenWorkSpelling')
  }
}

/** The rows of a named list: all of them the first time, then the changed and the closed ones. */
function namedChange(
  rows: NamedRows,
  shown: NamedRows,
  changed: readonly (readonly [string, string])[],
  closed: readonly string[],
): string {
  if (shown.size === 0) return ` [${rowTextsOf(rows)}]`
  const added = changed.length === 0 ? '' : ` +[${rowTextsOf(changed)}]`
  const removed = closed.length === 0 ? '' : ` -[${closed.join('; ')}]`
  return `${added}${removed}`
}

/** The prove tally, changed or not, then the lines that take a session from `shown` to `now`, each on a line of its own. */
export const renderRootOpenWork = (now: RootOpenWork, shown: RootOpenWork): string =>
  `\n[host facts] ${renderProvesByClass(now.provesByClass)}` +
  (Object.keys(OPEN_WORK_SPELLING) as RootOpenWorkKey[])
    .map(key => openWorkLine(key, now[key], shown[key]))
    .join('')

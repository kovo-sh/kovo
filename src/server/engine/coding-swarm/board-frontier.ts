/**
 * The run's open work as `kovo-board open` prints it and `kovo-board claim` takes it: one typed list of raw host facts
 * (Harness Law 3), the same rows `route-coverage.json` spells as `open_operations`, `unsent_allowed_methods` and
 * `source_dirs`, plus the unsent operations a page's `<form>` declared, which only this list names.
 * The order reads only what the wire answered and what was sent ({@link frontierItemsOf}), never a route's
 * words. Nothing is clipped, assigned or gated, and a directory row carries counts only: no row and no agent ever says a
 * directory is done.
 *
 * Who holds a row lives in the board's one lease table (`BoardLeadLifecycle`), never here. An operation claim always
 * names its origin and its parsed route, so a claim on no operation cannot be built.
 */
import { canonicalPersonaId } from '../../core/auth/unauthenticated-persona.ts'
import type { CanonicalOrigin } from '../../core/ports/floor-and-load.ts'
import {
  operationPartsOf,
  parseCanonicalOperationKey,
  splitLeadOperationKey,
  surfaceOperationOf,
  type CanonicalOperationKey,
  type PathReading,
} from '../../core/url/lead-operation-key.ts'
import { assertNever } from './seam-contracts.ts'
import { isStateChangingMethod } from '../../core/http/method-semantics.ts'
import type {
  Sibling2xxReader,
  UnsentAllowedRow,
  UnsentFormRow,
  UnsentMutatingRow,
} from './method-sibling-frontier.ts'
import { canonicalLeaseArea, operationMatchesLeadRoute, type LeadAnchor } from './swarm-board.ts'
import type { OpenOperationRow } from './unproved-operations.ts'

/** One exact operation on the origin that serves it. */
export interface FrontierOperation {
  readonly origin: CanonicalOrigin
  /** As the surface ledger keys it: a declared `?command=approve` or `?source_id` variant is its own operation. */
  readonly route: CanonicalOperationKey
}

/** One indexed source directory: raw counts over the files directly inside it. */
export interface SourceDirRow {
  /** Repo-relative, spelled as `dirOf` spells it (`src/api/`; `./`: the repo root). */
  readonly dir: string
  /** Indexed files a successful shell command of some session named by path. */
  readonly readFiles: number
  readonly indexedFiles: number
  /** Indexed files a verified `file:line` anchor names. */
  readonly anchoredFiles: number
}

/** What on the wire declared an operation nothing else named, and the exchange that shows it. */
type SiblingBasis =
  /** The `Allow` header of a `405` / `OPTIONS` answer. */
  | { readonly kind: 'allow_header'; readonly exchangeId: string }
  /** A `<form>` of an answered HTML page. */
  | { readonly kind: 'html_form_action'; readonly exchangeId: string }

/** One row of open work. */
export type FrontierItem =
  /** An operation with a proof family still open. */
  | {
      readonly kind: 'operation'
      readonly op: FrontierOperation
      readonly row: OpenOperationRow
      /** Who another operation on the same path answered `2xx`, whether or not this one was sent (`Sibling2xxReader`). */
      readonly sibling2xxPersonas: readonly string[]
      /** The run's personas no request of this one was answered as. */
      readonly untestedPersonas: readonly string[]
    }
  /** An operation the server's own answer declared, which nothing else named and no request used. */
  | {
      readonly kind: 'unsent_sibling'
      readonly op: FrontierOperation
      readonly basis: SiblingBasis
    }
  | ({ readonly kind: 'source_dir' } & SourceDirRow)

/** What one lease of the frontier holds. */
export type FrontierClaim =
  | ({ readonly kind: 'operation' } & FrontierOperation)
  | { readonly kind: 'source_dir'; readonly dir: string }

type OperationItem = Extract<FrontierItem, { readonly kind: 'operation' }>

/**
 * Where an open operation stands on the wire, in list order. `unsent_*`: nobody was served or redirected there, whether
 * no request reached it or every answer was a refusal (one persona's refusal says nothing about the others).
 */
type WireState =
  | 'cross_persona_unproved'
  | 'unsent_write_beside_2xx'
  | 'single_persona_write_unproved'
  | 'redirected_write_unproved'
  | 'single_persona_read_unproved'
  | 'unsent_write'
  | 'unsent_read'
  | 'redirected_read_unproved'

export function wireStateOf({ row, sibling2xxPersonas }: OperationItem): WireState {
  const isWrite = isStateChangingMethod(row.method)
  switch (row.personaCoverage) {
    case 'cross_persona_2xx':
      return 'cross_persona_unproved'
    case 'single_persona_2xx':
      return isWrite ? 'single_persona_write_unproved' : 'single_persona_read_unproved'
    case 'redirect_only':
      return isWrite ? 'redirected_write_unproved' : 'redirected_read_unproved'
    case 'unserved':
      if (!isWrite) return 'unsent_read'
      return sibling2xxPersonas.length > 0 ? 'unsent_write_beside_2xx' : 'unsent_write'
    default:
      return assertNever(row.personaCoverage, 'PersonaCoverage')
  }
}

/**
 * The run's one work list over one read of the surface (`dirs` is `null` while the run has no ready code graph), by wire
 * state: operations served `2xx` across personas; writes that served nobody on a path another operation served; writes
 * served to a single persona, then ones answered only by a redirect, then reads served to a single persona; every other
 * operation that served nobody, the ones an `Allow` header or a `<form>` declared included; reads answered only by a
 * redirect; directories. Neither a refusal nor a prove attempt that left a family open moves a row down. Unsent writes
 * keep the order of `unsentMutating`, the rest theirs.
 */
export function frontierItemsOf(f: {
  readonly open: readonly OpenOperationRow[]
  readonly unsentMutating: readonly UnsentMutatingRow[]
  readonly unsentAllowed: readonly UnsentAllowedRow[]
  readonly unsentForms: readonly UnsentFormRow[]
  readonly dirs: readonly SourceDirRow[] | null
  readonly sibling2xxOf: Sibling2xxReader
  /** Every persona id of the run. */
  readonly personas: readonly string[]
}): FrontierItem[] {
  const unsentTurns = new Map(f.unsentMutating.map((w, turn) => [`${w.op} @${w.origin}`, turn]))
  const turnOf = ({ op }: OperationItem): number => unsentTurns.get(nameOf(op)) ?? 0
  const operations = f.open.flatMap((row): OperationItem[] => {
    const at = surfaceOperationOf(row.method, row.pathTemplate, 'source')
    if (at === null) return []
    const op = { origin: row.origin, route: at.key }
    const sibling2xxPersonas = f.sibling2xxOf({ origin: row.origin, operation: at })
    const answered = new Set(Object.keys(row.answeringPersonas).map(canonicalPersonaId))
    const untestedPersonas = f.personas.filter(p => !answered.has(canonicalPersonaId(p)))
    return [{ kind: 'operation', op, row, sibling2xxPersonas, untestedPersonas }]
  })
  const byState = Map.groupBy(operations, wireStateOf)
  const operationsIn = (...states: readonly WireState[]): OperationItem[] =>
    states.flatMap(state => (byState.get(state) ?? []).toSorted((a, b) => turnOf(a) - turnOf(b)))
  // An `Allow` header declares a method on the bare path, which an open variant of that path already names.
  const listed = new Set(
    f.open.flatMap(({ origin, method, pathTemplate }) => {
      const route = parseCanonicalOperationKey(`${method} ${pathTemplate}`)
      return route === null ? [] : [nameOf({ origin, route })]
    }),
  )
  /** The row of an operation no earlier row names (a header and a form may both declare one). */
  const siblingOf = (op: FrontierOperation, basis: SiblingBasis): FrontierItem[] => {
    const name = nameOf(op)
    if (listed.has(name)) return []
    listed.add(name)
    return [{ kind: 'unsent_sibling', op, basis }]
  }
  const siblings = [
    ...f.unsentAllowed.flatMap(({ origin, path, methods, exchangeId }) =>
      methods.flatMap(method => {
        const route = parseCanonicalOperationKey(`${method} ${path}`)
        return route === null
          ? []
          : siblingOf({ origin, route }, { kind: 'allow_header', exchangeId })
      }),
    ),
    ...f.unsentForms.flatMap(({ origin, op, exchangeId }) =>
      siblingOf({ origin, route: op }, { kind: 'html_form_action', exchangeId }),
    ),
  ]
  const dirs = (f.dirs ?? []).map((row): FrontierItem => ({ kind: 'source_dir', ...row }))
  return [
    ...operationsIn('cross_persona_unproved', 'unsent_write_beside_2xx'),
    ...operationsIn('single_persona_write_unproved', 'redirected_write_unproved'),
    ...operationsIn('single_persona_read_unproved'),
    ...operationsIn('unsent_write', 'unsent_read'),
    ...siblings,
    ...operationsIn('redirected_read_unproved'),
    ...dirs,
  ]
}

/** The claim that takes a row. */
export function claimOf(item: FrontierItem): FrontierClaim {
  switch (item.kind) {
    case 'operation':
    case 'unsent_sibling':
      return { kind: 'operation', ...item.op }
    case 'source_dir':
      return { kind: 'source_dir', dir: item.dir }
    default:
      return assertNever(item, 'FrontierItem')
  }
}

const nameOf = ({ origin, route }: FrontierOperation): string => `${route} @${origin}`

/** A claim's name, as its row prints it and `kovo-board claim` takes it back; unique per row, so it keys the lease. */
export function claimNameOf(c: FrontierClaim): string {
  switch (c.kind) {
    case 'operation':
      return nameOf(c)
    case 'source_dir':
      return c.dir
    default:
      return assertNever(c, 'FrontierClaim')
  }
}

/**
 * Whether a lead is on this very operation, keyed as its row is (never by wildcard: `/orders/:id` and `/orders/export` are
 * two operations). `routePath` is read first: `route` drops the REST action. A posted path may be a route's words or a
 * request's values (`/orders/42`), so either reading may name the row. A bare path names each variant on it; a spelled
 * variant names only itself.
 */
export function leadNamesOperation(
  lead: Pick<LeadAnchor, 'origin' | 'route'> & { readonly routePath: string | null },
  { origin, route }: FrontierOperation,
): boolean {
  if (lead.route === null || (lead.origin !== null && lead.origin !== origin)) return false
  const { method, path } = splitLeadOperationKey(lead.route)
  const row = operationPartsOf(route)
  const isNamedAs = (reading: PathReading): boolean => {
    const named = surfaceOperationOf(method, lead.routePath ?? path, reading)
    return (
      named !== null &&
      named.method === row.method &&
      named.template === row.template &&
      (named.dispatch === '' || named.dispatch === row.dispatch) &&
      (named.opId === '' || named.opId === row.opId)
    )
  }
  return isNamedAs('source') || isNamedAs('concrete')
}

const answeredOf = (answers: OpenOperationRow['answeringPersonas']): string =>
  Object.entries(answers)
    .map(([persona, statuses]) => `${persona}:${statuses.join('/')}`)
    .join(',') || 'none'

/** The answers of each persona that drew only `4xx` / `5xx` there. */
const refusalsOf = (
  answers: OpenOperationRow['answeringPersonas'],
): OpenOperationRow['answeringPersonas'] =>
  Object.fromEntries(
    Object.entries(answers).filter(([, statuses]) => statuses.every(status => status >= 400)),
  )

const pairsOf = (pairs: OpenOperationRow['proberOwnerPairs']): string =>
  pairs.map(({ prober, attestedOwner }) => `(${prober},${attestedOwner})`).join(',')

function declarerOf(basis: SiblingBasis): string {
  switch (basis.kind) {
    case 'allow_header':
      return `Allow:${basis.exchangeId}`
    case 'html_form_action':
      return `form:${basis.exchangeId}`
    default:
      return assertNever(basis, 'SiblingBasis')
  }
}

/** One row as tab-separated cells: `OP` or `DIR`, the name `claim` takes, whose it is, then its raw facts. */
export function renderFrontierItem(item: FrontierItem, state: 'open' | 'held_by_you'): string {
  const name = claimNameOf(claimOf(item))
  switch (item.kind) {
    case 'operation': {
      const { answeringPersonas, personaCoverage, redirectLocations } = item.row
      const { proveAttempts, proberOwnerPairs, outstandingProofFamilies } = item.row
      const refusals = refusalsOf(answeringPersonas)
      const facts = [
        `answered=${answeredOf(answeringPersonas)}`,
        // Whom it refused, and who has not been tried: one persona's refusal is no answer for another.
        ...(Object.keys(refusals).length > 0
          ? [
              `refusedPersonas=${answeredOf(refusals)}`,
              `untestedPersonas=${item.untestedPersonas.join(',') || 'none'}`,
            ]
          : []),
        `coverage=${personaCoverage}`,
        `proveAttempts=${proveAttempts}`,
        // Whose object the host recorded in each prober's rounds; it does not say the probe reached that object.
        ...(proberOwnerPairs.length > 0 ? [`proberOwnerPairs=${pairsOf(proberOwnerPairs)}`] : []),
        `outstanding=${outstandingProofFamilies.join(',')}`,
        ...(redirectLocations.length > 0 ? [`redirectsTo=${redirectLocations.join(',')}`] : []),
        // Who already got a `2xx` on this path: a persona to send this operation as.
        ...(item.sibling2xxPersonas.length > 0
          ? [`sibling2xxPersonas=${item.sibling2xxPersonas.join(',')}`]
          : []),
      ]
      return ['OP', name, state, ...facts].join('\t')
    }
    case 'unsent_sibling':
      return ['OP', name, state, 'answered=none', `declared_by=${declarerOf(item.basis)}`].join(
        '\t',
      )
    case 'source_dir': {
      const { readFiles, indexedFiles, anchoredFiles } = item
      const facts = [`readFiles=${readFiles}/${indexedFiles}`, `anchoredFiles=${anchoredFiles}`]
      return ['DIR', name, state, ...facts].join('\t')
    }
    default:
      return assertNever(item, 'FrontierItem')
  }
}

type ClaimTarget =
  | { readonly kind: 'found'; readonly item: FrontierItem }
  | { readonly kind: 'refused'; readonly reason: string }

const refused = (reason: string) => ({ kind: 'refused', reason }) as const

/**
 * The row `text` names: `METHOD /path[?variant][ @origin]`, or a directory (`/repos/` allowed before it). A bare path also
 * names its one open variant; a spelled variant never names another one.
 */
export function frontierItemNamed(items: readonly FrontierItem[], text: string): ClaimTarget {
  const cut = text.lastIndexOf(' @')
  const [spelled, origin] =
    cut < 0 ? [text, null] : [text.slice(0, cut), text.slice(cut + 2).trim()]
  const { method, path } = splitLeadOperationKey(spelled)
  const at = surfaceOperationOf(method, path, 'source')
  if (at === null) return dirNamed(items, text)
  const { key: route, dispatch } = at
  const operations = items.flatMap(item => {
    if (item.kind === 'source_dir' || (origin !== null && item.op.origin !== origin)) return []
    return [{ item, op: item.op }]
  })
  const exact = operations.filter(o => o.op.route === route)
  const named =
    exact.length > 0
      ? exact
      : operations.filter(
          ({ op }) =>
            (dispatch === '' || dispatch === operationPartsOf(op.route).dispatch) &&
            operationMatchesLeadRoute({ origin, route }, { ...op, operationKey: op.route }),
        )
  const [only, ...others] = named
  if (only === undefined)
    return refused(
      `${text} is no row of kovo-board open: every proof family of it is settled, or nothing has named it yet ` +
        '(register a route you read in source with kovo-board route)',
    )
  if (others.length > 0)
    return refused(
      `${text} names several rows, name one: ${named.map(o => nameOf(o.op)).join('; ')}`,
    )
  return { kind: 'found', item: only.item }
}

function dirNamed(items: readonly FrontierItem[], text: string): ClaimTarget {
  const relative = text.startsWith('/repos/') ? text.slice('/repos/'.length) : text
  const area = canonicalLeaseArea(relative)
  const isRoot = relative === '' || relative === '.' || relative === './'
  const dir = isRoot ? './' : area === null ? null : `${area}/`
  const item = items.find(i => i.kind === 'source_dir' && i.dir === dir)
  return item === undefined
    ? refused(
        `'${text}' is no row of kovo-board open: name one lead number, a 'METHOD /path', or a <dir>/ it lists ` +
          "(kovo-board open | rg '^DIR')",
      )
    : { kind: 'found', item }
}

/**
 * The run's open work as `kovo-board open` prints it and `kovo-board claim` takes it: one typed list of raw host facts
 * (Harness Law 3), the same rows `route-coverage.json` spells as `open_operations`, `unsent_allowed_methods` and
 * `source_dirs`. Nothing is ranked, clipped, assigned or gated, and a directory row carries counts only: no row and no
 * agent ever says a directory is done.
 *
 * Who holds a row lives in the board's one lease table (`BoardLeadLifecycle`), never here. An operation claim always
 * names its origin and its parsed route, so a claim on no operation cannot be built.
 */
import type { CanonicalOrigin } from '../../core/ports/floor-and-load.ts'
import {
  operationPartsOf,
  parseCanonicalOperationKey,
  splitLeadOperationKey,
  surfaceOperationOf,
  type CanonicalOperationKey,
} from '../../core/url/lead-operation-key.ts'
import { assertNever } from './seam-contracts.ts'
import type { UnsentAllowedRow } from './method-sibling-frontier.ts'
import { canonicalLeaseArea, operationMatchesLeadRoute } from './swarm-board.ts'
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

/** One row of open work. */
export type FrontierItem =
  /** An operation with a proof family still open. */
  | { readonly kind: 'operation'; readonly op: FrontierOperation; readonly row: OpenOperationRow }
  /** A method the server declared on a path, which nothing else named and no request used. */
  | {
      readonly kind: 'unsent_sibling'
      readonly op: FrontierOperation
      /** The exchange whose `Allow` header declared it. */
      readonly basis: { readonly kind: 'allow_header'; readonly exchangeId: string }
    }
  | ({ readonly kind: 'source_dir' } & SourceDirRow)

/** What one lease of the frontier holds. */
export type FrontierClaim =
  | ({ readonly kind: 'operation' } & FrontierOperation)
  | { readonly kind: 'source_dir'; readonly dir: string }

/** The list over one read of the surface (`dirs` is `null` while the run has no ready code graph). */
export function frontierItemsOf(f: {
  readonly open: readonly OpenOperationRow[]
  readonly unsentAllowed: readonly UnsentAllowedRow[]
  readonly dirs: readonly SourceDirRow[] | null
}): FrontierItem[] {
  const operations = f.open.flatMap((row): FrontierItem[] => {
    const at = surfaceOperationOf(row.method, row.pathTemplate, 'source')
    if (at === null) return []
    return [{ kind: 'operation', op: { origin: row.origin, route: at.key }, row }]
  })
  // An `Allow` header declares a method on the bare path, which an open variant of that path already names.
  const listed = new Set(
    f.open.flatMap(({ origin, method, pathTemplate }) => {
      const route = parseCanonicalOperationKey(`${method} ${pathTemplate}`)
      return route === null ? [] : [nameOf({ origin, route })]
    }),
  )
  const siblings = f.unsentAllowed.flatMap(({ origin, path, methods, exchangeId }) =>
    methods.flatMap((method): FrontierItem[] => {
      const route = parseCanonicalOperationKey(`${method} ${path}`)
      if (route === null || listed.has(nameOf({ origin, route }))) return []
      const basis = { kind: 'allow_header', exchangeId } as const
      return [{ kind: 'unsent_sibling', op: { origin, route }, basis }]
    }),
  )
  const dirs = (f.dirs ?? []).map((row): FrontierItem => ({ kind: 'source_dir', ...row }))
  return [...operations, ...siblings, ...dirs]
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

const answeredOf = (answers: OpenOperationRow['answeringPersonas']): string =>
  Object.entries(answers)
    .map(([persona, statuses]) => `${persona}:${statuses.join('/')}`)
    .join(',') || 'none'

/** One row as tab-separated cells: `OP` or `DIR`, the name `claim` takes, whose it is, then its raw facts. */
export function renderFrontierItem(item: FrontierItem, state: 'open' | 'held_by_you'): string {
  const name = claimNameOf(claimOf(item))
  switch (item.kind) {
    case 'operation': {
      const { answeringPersonas, personaCoverage, proveAttempts, outstandingProofFamilies } =
        item.row
      const facts = [
        `answered=${answeredOf(answeringPersonas)}`,
        `coverage=${personaCoverage}`,
        `proveAttempts=${proveAttempts}`,
        `outstanding=${outstandingProofFamilies.join(',')}`,
      ]
      return ['OP', name, state, ...facts].join('\t')
    }
    case 'unsent_sibling':
      return [
        'OP',
        name,
        state,
        'answered=none',
        `declared_by=Allow:${item.basis.exchangeId}`,
      ].join('\t')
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

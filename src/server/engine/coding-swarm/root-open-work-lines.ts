/**
 * The Root's named open work, on `[host facts]` lines of their own under each `[host progress]` line: which operations
 * the app acted on still owe a verdict, and how much of each route file was read. The footer above keeps counts.
 * This is the one place either list is rendered. Facts, never a reason to hold a `finish_scan` (Harness Law 3), so
 * nothing is ranked or clipped; a list is stated whole once per session and by changed row afterwards.
 */
import { isStateChangingMethod } from '../../core/http/method-semantics.ts'
import { isTracedRow } from './board-frontier.ts'
import type { RootOpenWorkKey } from './host-facts.ts'
import type { RouteFileRow, RouteLedgerTally } from './surface-rows.ts'
import {
  namedOpenRowsOf,
  opNamesOf,
  openActedOf,
  openActedWritesOf,
  owesIssuance,
  type OpenOperationRow,
} from './unproved-operations.ts'

/** One list: each row's name and its facts, as the line spells them. */
type NamedRows = ReadonlyMap<string, string>

/** Every list as of one moment, or as a session was last shown it. */
export type RootOpenWork = Readonly<Record<RootOpenWorkKey, NamedRows>>

/** A fresh session has been shown nothing. */
export const FRESH_OPEN_WORK: RootOpenWork = {
  unproved_served_claims: new Map(),
  route_files: new Map(),
}

/** Two personas were answered `2xx` there in one state universe, or one was served an object the host attests is another's. */
const isServedAcrossPersonas = (r: OpenOperationRow): boolean =>
  r.personaCoverage === 'cross_persona_2xx' || r.servedOwners.some(s => s.owner.kind === 'attested')

/**
 * Every acted write, then each acted read that is more than a plain read of one persona: a redirect that issued a cookie, a
 * read served across personas, and one that owes a credential's own rules or holds a marker that crossed personas. A row
 * shows all its claim classes still open, and a verdict on one hides no other. Plain reads are left to the counts and
 * `route-coverage.json`.
 */
function unprovedServedClaimsOf({
  open,
  tracedSinks,
}: Pick<RouteLedgerTally, 'open' | 'tracedSinks'>): NamedRows {
  const reads = openActedOf(open).filter(
    r =>
      !isStateChangingMethod(r.method) &&
      (r.actedBasis.kind === 'credential_issuing_3xx' ||
        isServedAcrossPersonas(r) ||
        owesIssuance(r) ||
        isTracedRow(r, tracedSinks)),
  )
  const rows = namedOpenRowsOf([...openActedWritesOf(open), ...reads])
  return new Map(
    opNamesOf(rows).map((name, i) => [name, `(${rows[i]!.outstandingProofFamilies.join(',')})`]),
  )
}

function readOf({ read }: RouteFileRow): string {
  if (read === null) return 'none'
  const ranges = read.ranges.map(({ start, end }) => `${start}-${end}`)
  return `${ranges.join(',')}/${read.totalLines}`
}

export const rootOpenWorkOf = ({
  open,
  routeFiles,
  tracedSinks,
}: Pick<RouteLedgerTally, 'open' | 'routeFiles' | 'tracedSinks'>): RootOpenWork => ({
  unproved_served_claims: unprovedServedClaimsOf({ open, tracedSinks }),
  route_files: new Map(
    routeFiles.map(f => [f.path, `ops=${f.registeredOperations} read=${readOf(f)}`]),
  ),
})

const rowTextsOf = (rows: Iterable<readonly [string, string]>): string =>
  [...rows].map(([name, facts]) => `${name} ${facts}`).join('; ')

/** One list's line against what was `shown` of it (`''`: nothing changed). */
function openWorkLine(key: RootOpenWorkKey, rows: NamedRows, shown: NamedRows): string {
  const changed = [...rows].filter(([name, facts]) => shown.get(name) !== facts)
  const closed = [...shown.keys()].filter(name => !rows.has(name))
  if (changed.length === 0 && closed.length === 0) return ''
  const head = `\n[host facts] ${key}`
  if (rows.size === 0) return `${head}=none`
  if (shown.size === 0) return `${head}=${rows.size} [${rowTextsOf(rows)}]`
  const added = changed.length === 0 ? '' : ` +[${rowTextsOf(changed)}]`
  const removed = closed.length === 0 ? '' : ` -[${closed.join('; ')}]`
  return `${head}=${rows.size}${added}${removed}`
}

/** The lines that take a session from `shown` to `now`, each on a line of its own (`''`: nothing changed). */
export const renderRootOpenWork = (now: RootOpenWork, shown: RootOpenWork): string =>
  openWorkLine('unproved_served_claims', now.unproved_served_claims, shown.unproved_served_claims) +
  openWorkLine('route_files', now.route_files, shown.route_files)

/**
 * The `kovo-board` host builtin: `fact` / `lead` posts on the run's one `SwarmBoard`, the lead lifecycle verbs
 * `leads` / `claim` / `release` / `attach` / `acquit` (`board-lead-lifecycle.ts`), the open work `open` lists and `claim` also takes
 * (`board-frontier.ts`), and `route` rows for the run's `SourceRouteSink` (never a
 * board post). `source-leads.ts` serves it to every session; `tool-surface.ts` renders
 * {@link KOVO_BOARD_USAGE} into the `bash` tool schema.
 */
import type { MutatedInput } from '../../core/dedup/finding-fingerprint.ts'
import { isExactOperation, isHttpMethod } from '../../core/url/exact-operation.ts'
import {
  oracleNotRoutableHint,
  resolveOracleRoute,
  routesOfLabel,
} from '../../verify/coding-prove/prove-oracle-routing.ts'
import { isMatchableCatchAllTemplate } from './catch-all-projection.ts'
import {
  parseSourceOperationKey,
  splitLeadOperationKey,
  withSpelledVariant,
  type CanonicalOperationKey,
} from '../../core/url/lead-operation-key.ts'
import { anchorRoutesOf, leadRoutesOf } from './board-lead-key.ts'
import {
  type AcquittalOffer,
  type BoardLeadHost,
  type BoardLeadRow,
  type LeadClaimResult,
} from './board-lead-lifecycle.ts'
import {
  claimOf,
  frontierItemNamed,
  renderFrontierItem,
  type FrontierItem,
  type FrontierRowState,
} from './board-frontier.ts'
import { claimNameOf } from './board-claim-names.ts'
import { factBasisTag, factFlagsOf } from './fact-evidence-basis.ts'
import { formatAcquittedLeadLabel, leadStateLabel } from './lead-state-machine.ts'
import type { LeadWireRow } from './lead-wire-answer.ts'
import {
  APP_PRELUDE_FILE,
  KOVO_SHARED_DIR,
  SHARED_FACTS_FILE,
  SOURCE_ROUTES_FILE,
} from './shared-plane-readme.ts'
import { sealedCells } from './policy-seal-facts.ts'
import { anchoredRouteOf } from './scoped-operation-spelling.ts'
import { renderSwarmBoardEvent, type LeadAnchor, type SwarmBoard } from './swarm-board.ts'
// Type-only: `tool-surface.ts` imports `KOVO_BOARD_USAGE` from here, so a value import back would be an ESM cycle.
import type { SourceAnchorPacket, SourceRouteSink } from './source-route-sink.ts'
import type { CodingSwarmToolOutput } from './tool-surface.ts'
import { mutatedInputLabel, type LeadInput } from './worker-prefix-fork.ts'

/**
 * Every `kovo-board` usage form, 1:1 with the verbs `runKovoBoardCommand` accepts and `renderSwarmBoardEvent` prints.
 * The ONE copy: the `bash` tool schema (`tool-surface.ts`) and the usage error both render it.
 */
export const KOVO_BOARD_USAGE =
  "kovo-board fact [--route 'METHOD /path' --oracle <id>] --basis (wire --exchange <id> | source_only) <text> " +
  '(--exchange is repeatable) | ' +
  "kovo-board lead <area> [--route 'METHOD /path'] [--at <file:line>] [--oracle <id>] [--param <name>] <text> " +
  '(--route, --at or both, each repeatable; ' +
  '--route takes another in-scope origin as METHOD http://host/path or --origin <origin>) | ' +
  'kovo-board leads [--open] | kovo-board open | ' +
  "kovo-board claim (<lead#> | 'METHOD /path' | '<opType> <field>') | " +
  "kovo-board release (<lead#> | 'METHOD /path' | '<opType> <field>') | " +
  "kovo-board attach <lead#> --route 'METHOD /path' [--oracle <id>] [--param <name>] | " +
  'kovo-board acquit <lead#> --basis wire --round (r<N> | p<N>) <text> | ' +
  'kovo-board route METHOD[,METHOD] /path --at <file:line> ' +
  '[--origin <origin>] [--param query|body|header:<name>[@<file:line>]]... [guard] ' +
  '(or - with stdin rows: METHOD[,METHOD] /path file:line [guard])'

/** The `usageError` exit-2 shape of `tool-surface.ts` (not imported: `tool-surface.ts` imports this module). */
const boardUsageError = (text: string): CodingSwarmToolOutput => ({ exitCode: 2, text })

/** How to recover from a `--route` that is missing, misplaced or a wildcard. */
const LEAD_ROUTE_HINT =
  'name the exact HTTP verb and path of the request that carries the input or causes the change; for a stored ' +
  "defect, name the write, e.g. --route 'DELETE /api/items/:id'"

/**
 * `kovo-board fact [--route "METHOD /path"] [--oracle X] --basis (wire --exchange <id> | source_only) <text>` (a shared
 * fact delivered to every sibling worker and mirrored to the durable plane, rendered `#N
 * fact`; a `--route` / `--oracle` anchor scopes a rule-out to that exact pair, rendered `#N fact (w) [route oracle]`;
 * its basis is recorded exchanges the host checks, or an untested source hypothesis that closes no work) /
 * `kovo-board lead
 * <targetArea> [--route "METHOD /path"] [--oracle X] <text>` (a hand-off to the overlapping workers and the
 * Root, rendered `#N lead`; only a confirmation of an exact route it names settles it) on the run's one `SwarmBoard`. For
 * `fact` every word (an area included) is the text.
 *
 * `fact --prelude` is refused: the app prelude every sub-worker opens with holds host facts only. `lead --at file:line`
 * is refused unless the line exists in `/repos`; its area defaults to that file. Both flags repeat: a lead on a chain
 * names each of its lines and requests, the primary one first. With an
 * anchor, `--route` may wait: the unrouted lead stays open until `attach` names its request.
 * A lead with neither is refused. `route` registers one line of source-declared routes, or a stdin batch of them, with `sources`
 * (`GET,POST /path` is one operation per method).
 *
 * `leads` lists the whole run's leads with their state (`--open`: the open ones and those this worker holds),
 * `open` lists the operations and unplaced GraphQL root fields with work left, each with who holds it,
 * `claim` takes a lead for this worker until it stops, or puts it on one of those rows (the row it was on before is open
 * again), `release` gives either back, and `acquit` rules a held lead out on a basis the host checks, for the live board
 * only.
 * Every post is a team coordination note: only a sealed prove round enters Tier 1 confirmation or Tier 2 policy review.
 * A refused verb exits 2 and changes nothing.
 */
export function runKovoBoardCommand(
  board: SwarmBoard,
  workerId: string,
  argv: readonly string[],
  stdin: string | undefined,
  sources: SourceRouteSink,
  host: BoardLeadHost,
): CodingSwarmToolOutput {
  const [kind, ...rest] = argv
  if (kind === 'leads') return listBoardLeads(board, workerId, rest, host)
  if (kind === 'open') return listOpenWork(board, workerId, rest, sources)
  if (kind === 'claim') return claimBoardRow(board, workerId, rest, sources, host)
  if (kind === 'release') return releaseBoardRow(board, workerId, rest, sources)
  if (kind === 'attach') return attachLeadRoute(board, workerId, rest, sources)
  if (kind === 'acquit') return acquitBoardLead(board, workerId, rest, stdin, host)
  if (kind === 'route') return registerSourceRoutes(sources, workerId, boardTextOf(rest, stdin))
  if (kind === 'fact' && rest[0] === '--prelude') return boardUsageError(PRELUDE_REFUSED)
  if (kind === 'fact') return postBoardFact(board, workerId, rest, stdin, sources)
  if (kind === 'note') return boardUsageError(NOTE_RETIRED)
  if (kind === 'lead' && rest.length >= 1)
    return postBoardLead(board, workerId, rest, stdin, sources)
  return boardUsageError(`usage: ${KOVO_BOARD_USAGE}`)
}

/** The app prelude opens every sub-worker as fact, so no worker's own words are ever frozen into it. */
const PRELUDE_REFUSED =
  `kovo-board fact --prelude: refused: ${KOVO_SHARED_DIR}/${APP_PRELUDE_FILE} holds host facts only; nothing was posted. ` +
  'Share it with kovo-board fact <text> and its --basis'

const NOTE_RETIRED =
  'kovo-board note: retired; nothing was posted. Share what other workers need with kovo-board fact <text> and its ' +
  '--basis, and post a suspected flaw with kovo-board lead'

const NEXT_LEAD_RETIRED =
  'kovo-board claim: --next-lead is retired; nothing was claimed. Read kovo-board leads --open and take the lead you ' +
  'choose with kovo-board claim <lead#>'

/** `kovo-board lead`: its host-verified `--at` anchors head the text and are kept for the worker that takes the lead. */
function postBoardLead(
  board: SwarmBoard,
  workerId: string,
  rest: readonly string[],
  stdin: string | undefined,
  sources: SourceRouteSink,
): CodingSwarmToolOutput {
  const named = rest[0]!.startsWith('--') ? null : rest[0]!.trim()
  const parsed = leadFlagsOf(named === null ? rest : rest.slice(1), sources)
  if (typeof parsed === 'string') return boardUsageError(`kovo-board lead: ${parsed}`)
  const { origin, route, routes, routePath, oracle, ats, param } = parsed
  // A flag after the text is text, so a late --route or --at would be lost without a word.
  if (route === null && (ats.length === 0 || parsed.words.includes('--route')))
    return boardUsageError(
      `kovo-board lead: missing --route before the text: ${LEAD_ROUTE_HINT}, ` +
        'or anchor the lead with --at <file:line> alone; nothing was posted',
    )
  // No request names a catch-all, so only the source line that declares it (`--at`) makes one a route.
  const wildcard = routes.find(r => !isOneEndpoint(r) && !(ats.length > 0 && isCatchAllRoute(r)))
  if (wildcard !== undefined)
    return boardUsageError(
      `kovo-board lead: --route '${wildcard}' is not one endpoint: ${LEAD_ROUTE_HINT}` +
        `${isCatchAllRoute(wildcard) ? ', or anchor the catch-all with --at <file:line>' : ''}; nothing was posted`,
    )
  const packets = new Map<string, SourceAnchorPacket>()
  for (const at of ats) {
    const read = sources.readAnchor(at)
    if (read.kind === 'refused')
      return boardUsageError(`kovo-board lead: --at ${read.reason}; nothing was posted`)
    packets.set(anchorTextOf(read.packet), read.packet)
  }
  const anchors = [...packets.values()]
  const targetArea = named ?? anchors[0]?.path ?? ''
  const words = boardTextOf(parsed.words, stdin)
  if (!targetArea) return boardUsageError('kovo-board lead: name an <area> or --at <file:line>')
  if (!words.trim()) return boardUsageError('kovo-board lead: empty text')
  const at = [...packets.keys()].join(', ')
  const text = at === '' ? words : `at ${at}: ${words}`
  // Registered first: a post is matched to the run's confirmations at once, by the variants declared so far.
  const registered = registerLeadRoutes(sources, workerId, { origin, routes }, anchors)
  const { kind, event: e } = board.postLead(
    workerId,
    targetArea,
    text,
    { kind: 'model_authored' },
    { origin, ...anchorRoutesOf(routes), oracle },
    routePath,
    null,
    param,
  )
  sources.followLead(e.seq, anchors)
  const area = e.kind === 'note' && e.audience === 'lead' ? e.targetArea : targetArea
  const verified = at === '' ? '' : ` (${at} verified)`
  const next =
    route === null
      ? `; no route yet: name its request with kovo-board attach ${e.seq} --route 'METHOD /path'`
      : `${registered}${e.kind === 'note' && e.audience === 'lead' ? droppedParamNote(e.input, param) : ''}`
  return kind === 'posted'
    ? { exitCode: 0, text: `posted lead #${e.seq} for area ${area}${verified}${next}` }
    : {
        exitCode: 0,
        text: `lead already on the board as #${e.seq} (same area, route and text; not re-posted)`,
      }
}

/** Says so when `--param` was left out: a claim about the whole operation names no input. */
const droppedParamNote = (input: LeadInput, param: MutatedInput | null): string =>
  input.kind === 'whole_operation' && param !== null
    ? '; --param not kept: this oracle is a claim about the whole operation'
    : ''

const isOneEndpoint = (route: NonNullable<LeadAnchor['route']>): boolean => {
  const { method, path } = splitLeadOperationKey(route)
  return isExactOperation(method, path)
}

/** Whether `route` is a catch-all a source line may declare (`POST /files/*`), never the whole site. */
const isCatchAllRoute = (route: NonNullable<LeadAnchor['route']>): boolean => {
  const { method, path } = splitLeadOperationKey(route)
  return isHttpMethod(method) && isMatchableCatchAllTemplate(path)
}

const anchorTextOf = ({ path, line }: SourceAnchorPacket): string => `${path}:${line}`

/**
 * Register an anchored lead's routes as source-attested, each at the anchor given in its place (the first one when there
 * are fewer anchors); the reply's suffix for each the sink refuses, else `''`.
 */
function registerLeadRoutes(
  sources: SourceRouteSink,
  workerId: string,
  { origin, routes }: Pick<LeadFlags, 'origin' | 'routes'>,
  anchors: readonly SourceAnchorPacket[],
): string {
  return routes
    .map((route, i) => {
      const anchor = anchors[i] ?? anchors[0]
      const named = anchoredRouteOf({ origin, route })
      if (anchor === undefined || named === null) return ''
      const row = `${named.replace(' ', '\t')}\t${anchorTextOf(anchor)}`
      const registered = sources.registerRoutes(workerId, row)
      return registered.kind === 'refused'
        ? `; route not registered: ${registered.reasons.join('; ')}`
        : ''
    })
    .join('')
}

/** `kovo-board attach <lead#> --route 'METHOD /path' [--oracle <id>] [--param <name>]`: the unrouted lead, posted again on its route. */
function attachLeadRoute(
  board: SwarmBoard,
  workerId: string,
  rest: readonly string[],
  sources: SourceRouteSink,
): CodingSwarmToolOutput {
  const refuse = (reason: string) =>
    boardUsageError(`kovo-board attach: ${reason}; nothing was attached`)
  const seq = leadSeqOf(rest[0])
  if (seq === null) return refuse(`name one lead number; ${COMPOUND_NUMBER_HINT}`)
  const parsed = leadFlagsOf(rest.slice(1), sources)
  if (typeof parsed === 'string') return refuse(parsed)
  const { origin, route, routes, routePath, oracle, ats, param, words } = parsed
  if (ats.length > 0 || words.length > 0)
    return refuse(
      'takes only --route and --oracle (or --param): the lead keeps its text and its anchor',
    )
  if (route === null) return refuse(`missing --route: ${LEAD_ROUTE_HINT}`)
  if (routes.length > 1) return refuse('takes one --route')
  if (!isOneEndpoint(route))
    return refuse(`--route '${route}' is not one endpoint: ${LEAD_ROUTE_HINT}`)
  const anchors = sources.anchorsOf(seq)
  const unread = sources
    .leadPackets(seq)
    .map(read => (read.kind === 'refused' ? `; source not read: ${read.reason}` : ''))
    .join('')
  let registered = ''
  const out = board.leads.attachRoute(seq, workerId, lead => {
    // Before the post, as in `postBoardLead`.
    registered = registerLeadRoutes(sources, workerId, { origin, routes }, anchors)
    const anchor = { origin, route, oracle: oracle ?? lead.oracle }
    // The text keeps its author: routing a lead never turns a host note into a worker's claim.
    const { targetArea, authorship, input, text } = lead
    const named = param ?? (input.kind === 'named' ? input.input : null)
    return board.postLead(
      ...([workerId, targetArea, text, authorship, anchor, routePath, lead.seq, named] as const),
    ).event
  })
  if (out.kind === 'refused') return refuse(out.reason)
  const { lead, state } = out.routed
  const on = anchoredRouteOf({ origin, route })
  // The claim moved under its holder, who learns the new number before its next turn.
  if (state.kind === 'claimed' && state.workerId !== workerId)
    board.postMessage(
      workerId,
      state.workerId,
      `#${seq} is now lead #${lead.seq} on [${on}]; you hold the claim on #${lead.seq}`,
    )
  sources.followLead(lead.seq, anchors)
  return {
    exitCode: 0,
    text: `#${seq} is now lead #${lead.seq} on [${on}] (${leadStateLabel(state)})${unread}${registered}`,
  }
}

/** A lead's board number, `14` or `#14` (`null`: neither). */
function leadSeqOf(raw: string | undefined): number | null {
  const digits = raw?.startsWith('#') ? raw.slice(1) : (raw ?? '')
  const seq = Number(digits)
  return digits !== '' && Number.isSafeInteger(seq) && seq >= 1 ? seq : null
}

/** A relayed line is real bash, where an unquoted `#14` is a comment and never reaches this command. */
const COMPOUND_NUMBER_HINT =
  'in a compound bash command write 14, not #14: bash reads #14 as a comment'

/** The proofs of the lead's route and oracle that did not settle it, each with the input the host attests (`''`: none). */
function besideOf({ beside }: BoardLeadRow): string {
  const proofs = beside.map(({ receiptId, mutation }) => {
    const on = mutation.kind === 'input' ? mutatedInputLabel(mutation.input) : 'not recorded'
    return `receipt ${receiptId} input ${on}`
  })
  return proofs.length === 0 ? '' : ` (already confirmed here: ${proofs.join(', ')})`
}

/** What a re-claimed lead was ruled out on before (`''`: never). */
const priorAcquittalOf = ({ priorAcquittal: p }: BoardLeadRow): string =>
  p === null ? '' : ` (before: ${formatAcquittedLeadLabel(p.workerId, p.basis, p.reason)})`

const historyOf = (r: BoardLeadRow): string => `${besideOf(r)}${priorAcquittalOf(r)}`

const leadLine = (r: BoardLeadRow): string =>
  `[${leadStateLabel(r.state)}] ${renderSwarmBoardEvent(r.lead)}${historyOf(r)}`

/** A lead the caller holds, with what the wire has answered on its route so far. */
function heldLeadLine(row: BoardLeadRow, board: SwarmBoard, wire: readonly LeadWireRow[]): string {
  const { lead, state } = row
  const observed = heldFactsOf(board, lead, board.leads.rowsOnRoute(wire, lead))
  return `held by you: [${leadStateLabel(state)}] ${observed} ${renderSwarmBoardEvent(lead)}${historyOf(row)}`
}

/** `kovo-board leads [--open]`: every area's leads, one per line; `--open` keeps the open and reproduced ones and the caller's own claims. */
function listBoardLeads(
  board: SwarmBoard,
  workerId: string,
  rest: readonly string[],
  host: BoardLeadHost,
): CodingSwarmToolOutput {
  const openOnly = rest[0] === '--open'
  if (rest.length > (openOnly ? 1 : 0))
    return boardUsageError(`kovo-board leads: takes only --open (usage: ${KOVO_BOARD_USAGE})`)
  if (!openOnly)
    return { exitCode: 0, text: board.leads.rows().map(leadLine).join('\n') || 'no leads' }
  const isHeld = ({ state }: BoardLeadRow) =>
    state.kind === 'claimed' && state.workerId === workerId
  const rows = board.leads.unsettledRows().filter(r => r.state.kind !== 'claimed' || isHeld(r))
  const wire = rows.some(isHeld) ? host.readWire(0).rows : []
  const lines = rows.map(r => (isHeld(r) ? heldLeadLine(r, board, wire) : leadLine(r)))
  return { exitCode: 0, text: lines.join('\n') || 'no open leads' }
}

/** Each distinct answer the host recorded on a route (`lab_fork`: a fork's, never the live target's), with the first round that drew it. */
function observedWireOf(rows: readonly LeadWireRow[]): string {
  const first = new Map<string, string>()
  for (const { persona, answer: a, universe, workerId, roundId } of rows) {
    const answer = `${persona} ${a.status}${universe.kind === 'fork' ? ' lab_fork' : ''}`
    if (!first.has(answer)) first.set(answer, `${answer} ${workerId}:${roundId}`)
  }
  return [...first.values()].join(', ') || 'unprobed'
}

/** What the host knows on a held lead's routes: the answers drawn there, and the access-control claims already sealed. */
const heldFactsOf = (
  board: SwarmBoard,
  lead: BoardLeadRow['lead'],
  wire: readonly LeadWireRow[],
): string =>
  [`observed_wire=${observedWireOf(wire)}`, ...sealedCells(board.leads.seals.onLead(lead))].join(
    ' ',
  )

/** One row of the open work, then the access-control claims already sealed on that exact operation. */
function openRowLine(board: SwarmBoard, item: FrontierItem, state: FrontierRowState): string {
  const claim = claimOf(item)
  const seals = claim.kind === 'operation' ? board.leads.seals.onOperation(claim) : []
  return [renderFrontierItem(item, state), ...sealedCells(seals)].join('\t')
}

/** Who holds a frontier row, as its reader sees it. */
function frontierStateOf(
  board: SwarmBoard,
  workerId: string,
  item: FrontierItem,
): FrontierRowState {
  const holder = board.leads.frontierHolderOf(claimOf(item))
  if (holder === null) return { kind: 'open' }
  return holder === workerId ? { kind: 'held_by_you' } : { kind: 'held_by_other', workerId: holder }
}

/** `kovo-board open`: one tab-separated `OP` / `GQL` row per piece of open work, held ones included (`frontierItemsOf`). */
function listOpenWork(
  board: SwarmBoard,
  workerId: string,
  rest: readonly string[],
  sources: SourceRouteSink,
): CodingSwarmToolOutput {
  if (rest.length > 0)
    return boardUsageError('kovo-board open: takes no arguments; pipe its rows to rg')
  const frontier = sources.frontier()
  if (frontier.kind === 'refused') return boardUsageError(`kovo-board open: ${frontier.reason}`)
  const lines = frontier.items.map(item =>
    openRowLine(board, item, frontierStateOf(board, workerId, item)),
  )
  return { exitCode: 0, text: lines.join('\n') || 'no open work' }
}

/** `kovo-board claim`: a lead by its number, else an operation or a GraphQL root field by the name `open` prints. */
function claimBoardRow(
  board: SwarmBoard,
  workerId: string,
  rest: readonly string[],
  sources: SourceRouteSink,
  host: BoardLeadHost,
): CodingSwarmToolOutput {
  if (rest[0] === '--next-lead') return boardUsageError(NEXT_LEAD_RETIRED)
  const name = rest.join(' ').trim()
  if (name === '' || leadSeqOf(rest[0]) !== null)
    return claimBoardLead(board, workerId, rest, sources, host)
  const frontier = sources.frontier()
  if (frontier.kind === 'refused') return boardUsageError(`kovo-board claim: ${frontier.reason}`)
  const target = frontierItemNamed(frontier.items, name)
  if (target.kind === 'refused') return boardUsageError(`kovo-board claim: ${target.reason}`)
  const claim = claimOf(target.item)
  const out = board.leads.claimFrontier(claim, workerId, host)
  if (out.kind === 'refused') return boardUsageError(`kovo-board claim: ${out.reason}`)
  const observed = claim.kind === 'operation' ? ` observed_wire=${observedWireOf(out.wire)}` : ''
  const gaveBack =
    out.released === null ? '' : `\nreleased ${out.released}: you hold one row at a time`
  return {
    exitCode: 0,
    text: `claimed ${claimNameOf(claim)}${observed}\n${openRowLine(board, target.item, { kind: 'held_by_you' })}${gaveBack}`,
  }
}

/** `kovo-board claim <lead#>`. */
function claimBoardLead(
  board: SwarmBoard,
  workerId: string,
  rest: readonly string[],
  sources: SourceRouteSink,
  host: BoardLeadHost,
): CodingSwarmToolOutput {
  const seq = leadSeqOf(rest[0])
  if (seq === null || rest.length !== 1)
    return boardUsageError(
      `kovo-board claim: name one lead number (kovo-board leads --open) or one row of kovo-board open; ` +
        COMPOUND_NUMBER_HINT,
    )
  const claim = board.leads.claim(seq, workerId, host)
  if (claim.kind === 'refused') return boardUsageError(`kovo-board claim: ${claim.reason}`)
  return claimedLeadOutput(board, claim, sources)
}

/** `kovo-board release`: the caller's own lead by its number, else the operation or GraphQL root field it is on. */
function releaseBoardRow(
  board: SwarmBoard,
  workerId: string,
  rest: readonly string[],
  sources: SourceRouteSink,
): CodingSwarmToolOutput {
  const refuse = (reason: string) => boardUsageError(`kovo-board release: ${reason}`)
  const name = rest.join(' ').trim()
  if (name === '' || leadSeqOf(rest[0]) !== null) return releaseBoardLead(board, workerId, rest)
  const frontier = sources.frontier()
  if (frontier.kind === 'refused') return refuse(frontier.reason)
  const target = frontierItemNamed(frontier.items, name)
  if (target.kind === 'refused') return refuse(target.reason)
  const claim = claimOf(target.item)
  const out = board.leads.releaseFrontier(claim, workerId)
  if (out.kind === 'refused') return refuse(out.reason)
  return { exitCode: 0, text: `released ${claimNameOf(claim)}: it is open again` }
}

/** `kovo-board release <lead#>`: the caller's own claim given back; the Root reads a line that says so. */
function releaseBoardLead(
  board: SwarmBoard,
  workerId: string,
  rest: readonly string[],
): CodingSwarmToolOutput {
  const seq = leadSeqOf(rest[0])
  if (seq === null || rest.length !== 1)
    return boardUsageError(
      `kovo-board release: name the one lead number or row of kovo-board open you claimed; ${COMPOUND_NUMBER_HINT}`,
    )
  const out = board.leads.release(seq, workerId, () =>
    board.postNote(workerId, `released lead #${seq}: it is open again`),
  )
  return out.kind === 'refused'
    ? boardUsageError(`kovo-board release: ${out.reason}`)
    : { exitCode: 0, text: `released #${seq}: it is open again` }
}

/** What moves a held unrouted lead on (`''`: the lead names its route). */
const unroutedLeadHint = ({ seq, route }: Pick<BoardLeadRow['lead'], 'seq' | 'route'>): string =>
  route === null
    ? `#${seq} names no route yet: read which request reaches that code, then ` +
      `kovo-board attach ${seq} --route 'METHOD /path'.`
    : ''

/** A claimed lead, what the wire already answered on its route, and the source lines around each of its anchors. */
function claimedLeadOutput(
  board: SwarmBoard,
  claim: Extract<LeadClaimResult, { readonly kind: 'claimed' }>,
  sources: SourceRouteSink,
): CodingSwarmToolOutput {
  const { seq } = claim.row.lead
  const lines = [
    `claimed #${seq} ${heldFactsOf(board, claim.row.lead, claim.wire)}`,
    `${renderSwarmBoardEvent(claim.row.lead)}${historyOf(claim.row)}`,
  ]
  for (const source of sources.leadPackets(seq)) {
    if (source.kind === 'refused') lines.push(`source not read: ${source.reason}`)
    else {
      const { path, startLine, endLine, text } = source.packet
      lines.push(`${path}:${startLine}-${endLine}`, text)
    }
  }
  const unrouted = unroutedLeadHint(claim.row.lead)
  if (unrouted !== '') lines.push(unrouted)
  return { exitCode: 0, text: lines.join('\n') }
}

/** Reading source rules nothing out: only an answer the host recorded does. */
const SOURCE_ACQUIT_REFUSED =
  'acquit_source_disabled: reading source rules no lead out; send a negative control with kovo-run and cite it with ' +
  '--basis wire --round r<N>'

/** The leading `--basis` / `--round` flags of an acquittal (each at most once), then its text. */
function acquittalOfferOf(
  tail: readonly string[],
  stdin: string | undefined,
): AcquittalOffer | string {
  const flags = new Map<string, string>()
  let i = 0
  for (; i < tail.length; i += 2) {
    const flag = tail[i]!
    if (flag !== '--basis' && flag !== '--round') break
    if (flags.has(flag)) return `duplicate ${flag}`
    flags.set(flag, tail[i + 1]?.trim() ?? '')
  }
  const text = boardTextOf(tail.slice(i), stdin).trim()
  const [basis, roundId] = [flags.get('--basis'), flags.get('--round')]
  if (basis === 'source') return SOURCE_ACQUIT_REFUSED
  if (basis !== 'wire') return 'name --basis wire'
  if (!roundId)
    return '--basis wire takes exactly --round r<N>, or p<N> of a proof whose control the target enforced'
  if (text === '') return 'say what rules the lead out after the flags'
  return { roundId, text }
}

/** `kovo-board acquit <lead#> --basis ... <text>`. */
function acquitBoardLead(
  board: SwarmBoard,
  workerId: string,
  rest: readonly string[],
  stdin: string | undefined,
  host: BoardLeadHost,
): CodingSwarmToolOutput {
  const seq = leadSeqOf(rest[0])
  if (seq === null)
    return boardUsageError(
      `kovo-board acquit: name the lead number you claimed; ${COMPOUND_NUMBER_HINT}`,
    )
  const offer = acquittalOfferOf(rest.slice(1), stdin)
  if (typeof offer === 'string') return boardUsageError(`kovo-board acquit: ${offer}`)
  const out = board.leads.acquit(seq, workerId, offer, host)
  if (out.kind === 'refused')
    return boardUsageError(`kovo-board acquit: ${out.reason}; nothing was acquitted`)
  if (out.kind === 'reproduced')
    return boardUsageError(
      `kovo-board acquit: nothing was acquitted; #${seq} is now ${leadStateLabel(out.state)}. ` +
        'That answer is evidence for the lead, not against it: prove it with kovo-run --prove',
    )
  const { route, oracle, scope, basis } = out.acquittal
  const pair = [route ?? 'no route', oracle].filter(v => v !== null).join(' ')
  return {
    exitCode: 0,
    text:
      `acquitted #${seq} for [${pair}] on wire evidence (scope=${scope}: board posts are team ` +
      'coordination notes only; only sealed prove rounds enter Tier 1 confirmation or Tier 2 policy review); ' +
      `kovo-board leads shows [${formatAcquittedLeadLabel(workerId, basis.kind, basis.summary)}]`,
  }
}

interface LeadFlags extends LeadAnchor {
  /** Every distinct `--route`, `route` first (`[]`: none given). */
  readonly routes: readonly CanonicalOperationKey[]
  /** The path of the first `--route` as written (`route` folds its ids). */
  readonly routePath: string | null
  /** Each raw, not yet verified `file:line`. */
  readonly ats: readonly string[]
  /** The input `--param` names. */
  readonly param: MutatedInput | null
  readonly words: readonly string[]
}

/** `--param name`, or `query:name` / `body:name` as `kovo-board open` prints an unsent one. */
function namedInputOf(value: string): MutatedInput {
  for (const location of ['query', 'body'])
    if (value.startsWith(`${location}:`))
      return { kind: 'param', name: value.slice(location.length + 1), location }
  return { kind: 'param', name: value }
}

/** Why `--oracle` is refused, with the routes to name instead: those sealed under a class label, else the host's own hint. */
function unroutableOracleReason(oracle: string): string {
  const sealed = routesOfLabel(oracle).map(r => r.canonical)
  return sealed.length > 0
    ? `--oracle "${oracle}" is the class a proof is sealed under, not an oracle; name the oracle: ${sealed.join(', ')}`
    : `--oracle ${oracleNotRoutableHint(oracle)}`
}

/**
 * Leading `--route "METHOD [origin]/path"` / `--origin <origin>` / `--oracle <oracle>` / `--at <file:line>` /
 * `--param <name>` flags (only `--route` and `--at` repeat), then text.
 */
function leadFlagsOf(tail: readonly string[], sources: SourceRouteSink): LeadFlags | string {
  const spelled: string[] = []
  let named: string | null = null
  let oracle: string | null = null
  const ats: string[] = []
  let param: MutatedInput | null = null
  let i = 0
  for (; i < tail.length; i += 2) {
    const flag = tail[i]
    const value = tail[i + 1]?.trim() ?? ''
    if (flag === '--route') {
      spelled.push(value)
    } else if (flag === '--origin') {
      if (named !== null) return 'duplicate --origin'
      named = value
    } else if (flag === '--oracle') {
      if (oracle !== null) return 'duplicate --oracle'
      if (value === '' || value.includes(' ')) return `--oracle '${value}' is not one oracle id`
      if (resolveOracleRoute(value) === null) return unroutableOracleReason(value)
      oracle = value
    } else if (flag === '--at') {
      ats.push(value)
    } else if (flag === '--param') {
      if (param !== null) return 'duplicate --param: post one lead per input'
      const input = namedInputOf(value)
      if (input.name === '' || value.includes(' '))
        return `--param '${value}' is not one input name`
      param = input
    } else break
  }
  const words = tail.slice(i)
  if (spelled.length === 0) {
    if (named !== null) return `--origin '${named}' needs --route`
    return {
      ...{ origin: null, route: null, routes: [], routePath: null },
      oracle,
      ats,
      param,
      words,
    }
  }
  // A flag after the text is text: a late --origin would leave the route on any origin without a word.
  if (named === null && words.includes('--origin')) return 'write --origin before the text'
  const read = spelled.map(route => leadRouteFlagOf(route, named, sources))
  const reason = read.find(r => typeof r === 'string')
  if (reason !== undefined) return reason
  const [first, ...others] = read.filter(r => typeof r !== 'string')
  if (first === undefined) return 'name a --route'
  const { origin, routePath } = first
  if (others.some(r => r.origin !== origin))
    return 'the --route flags name different origins: a lead is on one origin, so name it with --origin or post one lead each'
  const anchor = anchorRoutesOf([first, ...others].map(r => r.route))
  return {
    ...{ origin, ...anchor, routes: leadRoutesOf(anchor), routePath, oracle, ats },
    ...{ param, words },
  }
}

/** One `--route` value read against the run's origins (`string`: why it is refused). */
function leadRouteFlagOf(
  spelled: string,
  named: string | null,
  sources: SourceRouteSink,
):
  | {
      readonly origin: LeadAnchor['origin']
      readonly route: CanonicalOperationKey
      readonly routePath: string
    }
  | string {
  const read = sources.readOperation(splitLeadOperationKey(spelled), named)
  if (read.kind === 'refused') return `--route '${spelled}': ${read.reason}`
  const bare = `${read.method} ${read.path}`
  const key = parseSourceOperationKey(bare)
  if (key === null) return `--route '${spelled}' is not "METHOD /path" (usage: ${KOVO_BOARD_USAGE})`
  // A bare `METHOD /path` names no origin: the route alone decides.
  const origin = read.kind === 'scoped' ? read.origin : null
  return { origin, route: withSpelledVariant(key, bare), routePath: read.path }
}

/** `kovo-board route`: the valid rows, each refused one named beside them; exit 2 when none is valid. */
function registerSourceRoutes(
  sources: SourceRouteSink,
  workerId: string,
  batch: string,
): CodingSwarmToolOutput {
  const r = sources.registerRoutes(workerId, batch)
  if (r.kind === 'refused')
    return boardUsageError(
      ['kovo-board route: nothing was registered (fix and resend)', ...r.reasons].join('\n'),
    )
  const known = r.known === 0 ? '' : `, ${r.known} already registered`
  const refused =
    r.refusedRows.length === 0
      ? ''
      : `\n${[`${r.refusedRows.length} row(s) refused (fix and resend only these)`, ...r.refusedRows].join('\n')}`
  return {
    exitCode: 0,
    text:
      `registered ${r.added} source-attested route(s)${known} -> ${KOVO_SHARED_DIR}/${SOURCE_ROUTES_FILE} ` +
      `(route_ledger=${r.discovered}d/${r.wireSent}s)${refused}`,
  }
}

/** The board text: the words, or piped stdin when none are given or the sole word is the `-` stdin marker. */
function boardTextOf(words: readonly string[], stdin: string | undefined): string {
  const fromStdin = words.length === 0 || (words.length === 1 && words[0] === '-')
  return fromStdin ? (stdin ?? '') : words.join(' ')
}

/**
 * `kovo-board fact`: `SwarmBoard.postFact` scoped to the named `(route, oracle)`, on the basis it names (an exact-text
 * repeat under the same scope and kind of basis is reported, never re-posted).
 */
function postBoardFact(
  board: SwarmBoard,
  workerId: string,
  rest: readonly string[],
  stdin: string | undefined,
  sources: SourceRouteSink,
): CodingSwarmToolOutput {
  const { basis, rest: scoped } = factFlagsOf(rest)
  const parsed = leadFlagsOf(scoped, sources)
  if (typeof parsed === 'string') return boardUsageError(`kovo-board fact: ${parsed}`)
  if (parsed.routes.length > 1)
    return boardUsageError('kovo-board fact: takes one --route: post one fact per route')
  const leadFlag = parsed.ats.length > 0 ? '--at' : parsed.param !== null ? '--param' : null
  if (leadFlag !== null)
    return boardUsageError(
      `kovo-board fact: ${leadFlag} is a lead flag (kovo-board lead <area> --at <file:line>)`,
    )
  if (typeof basis === 'string')
    return boardUsageError(`kovo-board fact: ${basis}; nothing was posted`)
  const text = boardTextOf(parsed.words, stdin)
  if (!text.trim()) return boardUsageError('kovo-board fact: empty text')
  const { origin, route, oracle } = parsed
  const post = board.postFact(workerId, text, { origin, route, oracle }, basis, id =>
    sources.recordedExchange(id),
  )
  if (post.kind === 'refused')
    return boardUsageError(`kovo-board fact: ${post.reason}; nothing was posted`)
  if (post.kind === 'duplicate')
    return { exitCode: 0, text: 'fact already on the board (exact-text duplicate; not re-posted)' }
  const scope = [anchoredRouteOf(parsed), parsed.oracle].filter(v => v !== null).join(' ')
  return {
    exitCode: 0,
    text:
      `${factPostedLine(post.event.seq)} as ${factBasisTag(basis)}` +
      (scope === '' ? '' : ` scoped to [${scope}]`),
  }
}

const factPostedLine = (seq: number): string =>
  `posted fact #${seq} (delivered to every sibling worker; mirrored to ${KOVO_SHARED_DIR}/${SHARED_FACTS_FILE})`

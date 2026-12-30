/**
 * The `kovo-board` host builtin: `note` / `fact` / `lead` posts on the run's one `SwarmBoard`, the lead lifecycle verbs
 * `leads` / `claim` / `attach` / `acquit` (`board-lead-lifecycle.ts`), the open work `open` lists and `claim` also takes
 * (`board-frontier.ts`), and `route` rows for the run's `SourceRouteSink` (never a
 * board post). `source-leads.ts` serves it to every session; `tool-surface.ts` renders
 * {@link KOVO_BOARD_USAGE} into the `bash` tool schema.
 */
import type { MutatedInput } from '../../core/dedup/finding-fingerprint.ts'
import { isExactOperation } from '../../core/url/exact-operation.ts'
import {
  parseSourceOperationKey,
  splitLeadOperationKey,
  withSpelledVariant,
} from '../../core/url/lead-operation-key.ts'
import {
  leadStateLabel,
  unroutedLeadHint,
  type AcquittalOffer,
  type BoardLeadHost,
  type BoardLeadRow,
} from './board-lead-lifecycle.ts'
import {
  claimNameOf,
  claimOf,
  frontierItemNamed,
  renderFrontierItem,
  type FrontierItem,
} from './board-frontier.ts'
import type { LeadWireRow } from './lead-wire-answer.ts'
import {
  APP_PRELUDE_FILE,
  KOVO_SHARED_DIR,
  SHARED_FACTS_FILE,
  SOURCE_ROUTES_FILE,
} from './shared-plane-readme.ts'
import { anchoredRouteOf } from './scoped-operation-spelling.ts'
import {
  renderSwarmBoardEvent,
  UNANCHORED_LEAD,
  type LeadAnchor,
  type SwarmBoard,
} from './swarm-board.ts'
// Type-only: `tool-surface.ts` imports `KOVO_BOARD_USAGE` from here, so a value import back would be an ESM cycle.
import type { SourceAnchorPacket, SourceRouteSink } from './source-route-sink.ts'
import type { CodingSwarmToolOutput } from './tool-surface.ts'
import { mutatedInputLabel, type LeadInput } from './worker-prefix-fork.ts'

/**
 * Every `kovo-board` usage form, 1:1 with the verbs `runKovoBoardCommand` accepts and `renderSwarmBoardEvent` prints.
 * The ONE copy: the `bash` tool schema (`tool-surface.ts`) and the usage error both render it.
 */
export const KOVO_BOARD_USAGE =
  "kovo-board note <text> | kovo-board fact [--prelude | --route 'METHOD /path' --oracle <id>] <text> | " +
  "kovo-board lead <area> [--route 'METHOD /path'] [--at <file:line>] [--oracle <id>] [--param <name>] <text> " +
  '(--route, --at or both; --route takes another in-scope origin as METHOD http://host/path or --origin <origin>) | kovo-board leads [--open] | kovo-board open | ' +
  "kovo-board claim (<lead#> | 'METHOD /path' | '<opType> <field>' | <dir>/) | " +
  "kovo-board attach <lead#> --route 'METHOD /path' [--oracle <id>] [--param <name>] | " +
  'kovo-board acquit <lead#> (--basis source --at <file:line> | --basis wire --round r<N>) <text> | ' +
  'kovo-board route METHOD[,METHOD] /path --at <file:line> ' +
  '[--origin <origin>] [--params (query|body):<name>,... [--params-at <file:line>]...] [guard] ' +
  '(or - with stdin rows: METHOD[,METHOD] /path file:line [--params ...] [guard])'

/** The `usageError` exit-2 shape of `tool-surface.ts` (not imported: `tool-surface.ts` imports this module). */
const boardUsageError = (text: string): CodingSwarmToolOutput => ({ exitCode: 2, text })

/** How to recover from a `--route` that is missing, misplaced or a wildcard. */
const LEAD_ROUTE_HINT =
  'name the exact HTTP verb and path of the request that carries the input or causes the change; for a stored ' +
  "defect, name the write, e.g. --route 'DELETE /api/items/:id'"

/**
 * `kovo-board note <text>` (one untargeted Root-only note, rendered `#N note`) / `kovo-board fact [--route "METHOD /path"]
 * [--oracle X] <text>` (a shared fact delivered to every sibling worker and mirrored to the durable plane, rendered `#N
 * fact`; a `--route` / `--oracle` anchor scopes a rule-out to that exact pair, rendered `#N fact (w) [route oracle]`) /
 * `kovo-board lead
 * <targetArea> [--route "METHOD /path"] [--oracle X] <text>` (a hand-off to the overlapping workers and the
 * Root, rendered `#N lead`; only a confirmation of the exact route settles it) on the run's one `SwarmBoard`. For
 * `note` and `fact` every word (an area included) is the text.
 *
 * `fact --prelude` also offers the fact to the write-once app prelude every sub-worker opens with. `lead --at file:line`
 * is refused unless the line exists in `/repos`; its area defaults to that file. With an
 * anchor, `--route` may wait: the unrouted lead stays open until `attach` names its request or `acquit` closes it.
 * A lead with neither is refused. `route` registers one line of source-declared routes, or a stdin batch of them, with `sources` (`GET,POST /path` is one operation per method);
 * `--params` declares the parameters its handler reads.
 *
 * `leads` lists the whole run's leads with their state (`--open`: the open ones and those this worker holds),
 * `open` lists the operations, unplaced GraphQL root fields and source directories nobody else holds,
 * `claim` takes a lead or one of those rows for
 * this worker until it stops, and `acquit` rules a held lead out on a basis the host checks, for the live board only.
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
  if (kind === 'attach') return attachLeadRoute(board, workerId, rest, sources)
  if (kind === 'acquit') return acquitBoardLead(board, workerId, rest, stdin, sources, host)
  if (kind === 'route') return registerSourceRoutes(sources, workerId, boardTextOf(rest, stdin))
  if (
    kind === 'fact' &&
    rest[0] === '--prelude' &&
    (rest[1] === '--route' || rest[1] === '--oracle')
  )
    return boardUsageError(
      'kovo-board fact --prelude: a prelude fact is app-wide (drop --route / --oracle)',
    )
  if (kind === 'fact' && rest[0] === '--prelude')
    return postPreludeFact(board, workerId, boardTextOf(rest.slice(1), stdin), sources)
  if (kind === 'fact') return postBoardFact(board, workerId, rest, stdin, sources)
  if (kind === 'note') {
    const text = boardTextOf(rest, stdin)
    if (!text.trim()) return boardUsageError(`kovo-board ${kind}: empty text`)
    const { seq } = board.postNote(workerId, text)
    return {
      exitCode: 0,
      text: `posted note #${seq} (Root-only; kovo-board fact <text...> shares a fact with every sibling worker)`,
    }
  }
  if (kind === 'lead' && rest.length >= 1)
    return postBoardLead(board, workerId, rest, stdin, sources)
  return boardUsageError(`usage: ${KOVO_BOARD_USAGE}`)
}

/** `kovo-board lead`: a host-verified `--at` anchor heads the text and is kept for the worker spawned on the lead. */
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
  const { origin, route, routePath, oracle, at, param } = parsed
  // A flag after the text is text, so a late --route would be lost without a word.
  if (route === null && (at === null || parsed.words.includes('--route')))
    return boardUsageError(
      `kovo-board lead: missing --route before the text: ${LEAD_ROUTE_HINT}, ` +
        'or anchor the lead with --at <file:line> alone; nothing was posted',
    )
  if (route !== null && !isOneEndpoint(route))
    return boardUsageError(
      `kovo-board lead: --route '${route}' is not one endpoint: ${LEAD_ROUTE_HINT}; nothing was posted`,
    )
  let packet: SourceAnchorPacket | null = null
  if (at !== null) {
    const read = sources.readAnchor(at)
    if (read.kind === 'refused')
      return boardUsageError(`kovo-board lead: --at ${read.reason}; nothing was posted`)
    packet = read.packet
  }
  const targetArea = named ?? packet?.path ?? ''
  const words = boardTextOf(parsed.words, stdin)
  if (!targetArea) return boardUsageError('kovo-board lead: name an <area> or --at <file:line>')
  if (!words.trim()) return boardUsageError('kovo-board lead: empty text')
  const anchor = packet === null ? '' : `${packet.path}:${packet.line}`
  const text = packet === null ? words : `at ${anchor}: ${words}`
  // Registered first: a post is matched to the run's confirmations at once, by the variants declared so far.
  const registered =
    route === null ? '' : registerLeadRoute(sources, workerId, { origin, route }, packet)
  const { kind, event: e } = board.postLead(
    workerId,
    targetArea,
    text,
    { kind: 'model_authored' },
    { origin, route, oracle },
    routePath,
    null,
    param,
  )
  if (packet !== null) sources.followLead(e.seq, packet)
  const area = e.kind === 'note' && e.audience === 'lead' ? e.targetArea : targetArea
  const verified = packet === null ? '' : ` (${anchor} verified)`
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

/** Register an anchored lead's route as source-attested; the reply's suffix when the sink refuses it, else `''`. */
function registerLeadRoute(
  sources: SourceRouteSink,
  workerId: string,
  anchor: Pick<LeadAnchor, 'origin' | 'route'>,
  packet: SourceAnchorPacket | null,
): string {
  const route = anchoredRouteOf(anchor)
  if (packet === null || route === null) return ''
  const row = `${route.replace(' ', '\t')}\t${packet.path}:${packet.line}`
  const registered = sources.registerRoutes(workerId, row)
  return registered.kind === 'refused'
    ? `; route not registered: ${registered.reasons.join('; ')}`
    : ''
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
  const { origin, route, routePath, oracle, at, param, words } = parsed
  if (at !== null || words.length > 0)
    return refuse(
      'takes only --route and --oracle (or --param): the lead keeps its text and its anchor',
    )
  if (route === null) return refuse(`missing --route: ${LEAD_ROUTE_HINT}`)
  if (!isOneEndpoint(route))
    return refuse(`--route '${route}' is not one endpoint: ${LEAD_ROUTE_HINT}`)
  const source = sources.leadPacket(seq)
  const packet = source.kind === 'read' ? source.packet : null
  let registered = ''
  const out = board.leads.attachRoute(seq, workerId, lead => {
    // Before the post, as in `postBoardLead`.
    registered = registerLeadRoute(sources, workerId, { origin, route }, packet)
    const anchor = { origin, route, oracle: oracle ?? lead.oracle }
    const text = board.uncutTextOf(lead)
    // The text keeps its author: routing a lead never turns a host note into a worker's claim.
    const { targetArea, authorship, input } = lead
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
  if (packet !== null) sources.followLead(lead.seq, packet)
  const unread = source.kind === 'refused' ? `; source not read: ${source.reason}` : ''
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

const leadLine = (r: BoardLeadRow): string =>
  `[${leadStateLabel(r.state)}] ${renderSwarmBoardEvent(r.lead)}${besideOf(r)}`

/** A lead the caller holds, with what the wire has answered on its route so far. */
function heldLeadLine(row: BoardLeadRow, board: SwarmBoard, wire: readonly LeadWireRow[]): string {
  const { lead, state } = row
  const observed = `observed_wire=${observedWireOf(board.leads.rowsOnRoute(wire, lead))}`
  return `held by you: [${leadStateLabel(state)}] ${observed} ${renderSwarmBoardEvent(lead)}${besideOf(row)}`
}

/** `kovo-board leads [--open]`: every area's leads, one per line; `--open` keeps the open ones and the caller's own claims. */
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
  const rows = board.leads.unsettledRows().filter(r => r.state.kind === 'open' || isHeld(r))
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

/** Who holds a frontier row, as its reader sees it. */
function frontierStateOf(
  board: SwarmBoard,
  workerId: string,
  item: FrontierItem,
): 'open' | 'held_by_you' | 'held_by_other' {
  const holder = board.leads.frontierHolderOf(claimOf(item), workerId)
  if (holder === null) return 'open'
  return holder === workerId ? 'held_by_you' : 'held_by_other'
}

/** `kovo-board open`: one tab-separated `OP` / `GQL` / `DIR` row per piece of open work no other worker holds (`frontierItemsOf`). */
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
  const lines = frontier.items.flatMap(item => {
    const state = frontierStateOf(board, workerId, item)
    return state === 'held_by_other' ? [] : [renderFrontierItem(item, state)]
  })
  return { exitCode: 0, text: lines.join('\n') || 'no open work' }
}

/** `kovo-board claim`: a lead by its number, else an operation, a GraphQL root field or a source directory by the name `open` prints. */
function claimBoardRow(
  board: SwarmBoard,
  workerId: string,
  rest: readonly string[],
  sources: SourceRouteSink,
  host: BoardLeadHost,
): CodingSwarmToolOutput {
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
  return {
    exitCode: 0,
    text: `claimed ${claimNameOf(claim)}${observed}\n${renderFrontierItem(target.item, 'held_by_you')}`,
  }
}

/** `kovo-board claim <lead#>`: the lead, what the wire already answered on its route, and its anchored source lines. */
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
  const mode = host.repoRoot() === null ? 'blackbox' : 'whitebox'
  const source = sources.leadPacket(seq)
  const lines = [
    `claimed #${seq} target_mode=${mode} observed_wire=${observedWireOf(claim.wire)}`,
    `${renderSwarmBoardEvent(claim.row.lead)}${besideOf(claim.row)}`,
  ]
  if (source.kind === 'read') {
    const { path, startLine, endLine, text } = source.packet
    lines.push(`${path}:${startLine}-${endLine}`, text)
  } else if (source.kind === 'refused') lines.push(`source not read: ${source.reason}`)
  const unrouted = unroutedLeadHint(claim.row.lead)
  if (unrouted !== '') lines.push(unrouted)
  return { exitCode: 0, text: lines.join('\n') }
}

/** The leading `--basis` / `--at` / `--round` flags of an acquittal (each at most once), then its text. */
function acquittalOfferOf(
  tail: readonly string[],
  stdin: string | undefined,
): AcquittalOffer | string {
  const flags = new Map<string, string>()
  let i = 0
  for (; i < tail.length; i += 2) {
    const flag = tail[i]!
    if (flag !== '--basis' && flag !== '--at' && flag !== '--round') break
    if (flags.has(flag)) return `duplicate ${flag}`
    flags.set(flag, tail[i + 1]?.trim() ?? '')
  }
  const text = boardTextOf(tail.slice(i), stdin).trim()
  const [basis, at, roundId] = [flags.get('--basis'), flags.get('--at'), flags.get('--round')]
  if (basis !== 'source' && basis !== 'wire') return 'name --basis source or --basis wire'
  if (text === '') return 'say what rules the lead out after the flags'
  if (basis === 'source')
    return at && roundId === undefined
      ? { kind: 'source', at, text }
      : '--basis source takes exactly --at <file:line>'
  return roundId && at === undefined
    ? { kind: 'wire', roundId, text }
    : '--basis wire takes exactly --round r<N>'
}

/** `kovo-board acquit <lead#> --basis ... <text>`. */
function acquitBoardLead(
  board: SwarmBoard,
  workerId: string,
  rest: readonly string[],
  stdin: string | undefined,
  sources: SourceRouteSink,
  host: BoardLeadHost,
): CodingSwarmToolOutput {
  const seq = leadSeqOf(rest[0])
  if (seq === null)
    return boardUsageError(
      `kovo-board acquit: name the lead number you claimed; ${COMPOUND_NUMBER_HINT}`,
    )
  const offer = acquittalOfferOf(rest.slice(1), stdin)
  if (typeof offer === 'string') return boardUsageError(`kovo-board acquit: ${offer}`)
  const out = board.leads.acquit(seq, workerId, offer, sources, host)
  if (out.kind === 'refused')
    return boardUsageError(`kovo-board acquit: ${out.reason}; nothing was acquitted`)
  const { route, oracle, scope } = out.acquittal
  const pair = [route ?? 'no route', oracle].filter(v => v !== null).join(' ')
  return {
    exitCode: 0,
    text:
      `acquitted #${seq} for [${pair}] on ${offer.kind} evidence (scope=${scope}: board posts are team ` +
      'coordination notes only; only sealed prove rounds enter Tier 1 confirmation or Tier 2 policy review)',
  }
}

interface LeadFlags extends LeadAnchor {
  /** The path of `--route` as written (`route` folds its ids). */
  readonly routePath: string | null
  /** The raw, not yet verified `file:line`. */
  readonly at: string | null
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

/** Leading `--route "METHOD [origin]/path"` / `--origin <origin>` / `--oracle <oracle>` / `--at <file:line>` / `--param <name>` flags (each at most once), then text. */
function leadFlagsOf(tail: readonly string[], sources: SourceRouteSink): LeadFlags | string {
  let spelled: string | null = null
  let named: string | null = null
  let oracle: string | null = null
  let at: string | null = null
  let param: MutatedInput | null = null
  let i = 0
  for (; i < tail.length; i += 2) {
    const flag = tail[i]
    const value = tail[i + 1]?.trim() ?? ''
    if (flag === '--route') {
      if (spelled !== null) return 'duplicate --route'
      spelled = value
    } else if (flag === '--origin') {
      if (named !== null) return 'duplicate --origin'
      named = value
    } else if (flag === '--oracle') {
      if (oracle !== null) return 'duplicate --oracle'
      if (value === '' || value.includes(' ')) return `--oracle '${value}' is not one oracle id`
      oracle = value
    } else if (flag === '--at') {
      if (at !== null) return 'duplicate --at'
      at = value
    } else if (flag === '--param') {
      if (param !== null) return 'duplicate --param: post one lead per input'
      const input = namedInputOf(value)
      if (input.name === '' || value.includes(' '))
        return `--param '${value}' is not one input name`
      param = input
    } else break
  }
  const words = tail.slice(i)
  if (spelled === null) {
    if (named !== null) return `--origin '${named}' needs --route`
    return { ...{ origin: null, route: null, routePath: null }, oracle, at, param, words }
  }
  // A flag after the text is text: a late --origin would leave the route on any origin without a word.
  if (named === null && words.includes('--origin')) return 'write --origin before the text'
  const read = sources.readOperation(splitLeadOperationKey(spelled), named)
  if (read.kind === 'refused') return `--route '${spelled}': ${read.reason}`
  const bare = `${read.method} ${read.path}`
  const key = parseSourceOperationKey(bare)
  if (key === null) return `--route '${spelled}' is not "METHOD /path" (usage: ${KOVO_BOARD_USAGE})`
  // A bare `METHOD /path` names no origin: the route alone decides.
  const origin = read.kind === 'scoped' ? read.origin : null
  const route = withSpelledVariant(key, bare)
  return { origin, route, routePath: read.path, oracle, at, param, words }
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
  const params =
    r.declaredParams === 0
      ? ''
      : `; declared ${r.declaredParams} parameter(s), and kovo-board open lists the unsent ones as unsentParams=`
  const refused =
    r.refusedRows.length === 0
      ? ''
      : `\n${[`${r.refusedRows.length} row(s) refused (fix and resend only these)`, ...r.refusedRows].join('\n')}`
  return {
    exitCode: 0,
    text:
      `registered ${r.added} source-attested route(s)${known} -> ${KOVO_SHARED_DIR}/${SOURCE_ROUTES_FILE} ` +
      `(route_ledger=${r.discovered}d/${r.wireSent}s)${params}${refused}`,
  }
}

/** The board text: the words, or piped stdin when none are given or the sole word is the `-` stdin marker. */
function boardTextOf(words: readonly string[], stdin: string | undefined): string {
  const fromStdin = words.length === 0 || (words.length === 1 && words[0] === '-')
  return fromStdin ? (stdin ?? '') : words.join(' ')
}

/**
 * `kovo-board fact [--route "METHOD /path"] [--oracle X] <text>`: `SwarmBoard.postFact` scoped to the named
 * `(route, oracle)` (an exact-text repeat under the same scope is reported, never re-posted).
 */
function postBoardFact(
  board: SwarmBoard,
  workerId: string,
  rest: readonly string[],
  stdin: string | undefined,
  sources: SourceRouteSink,
): CodingSwarmToolOutput {
  const parsed = leadFlagsOf(rest, sources)
  if (typeof parsed === 'string') return boardUsageError(`kovo-board fact: ${parsed}`)
  if (parsed.at !== null || parsed.param !== null)
    return boardUsageError(
      `kovo-board fact: ${parsed.at === null ? '--param' : '--at'} is a lead flag (kovo-board lead <area> --at <file:line>)`,
    )
  const text = boardTextOf(parsed.words, stdin)
  if (!text.trim()) return boardUsageError('kovo-board fact: empty text')
  const e = board.postFact(workerId, text, {
    origin: parsed.origin,
    route: parsed.route,
    oracle: parsed.oracle,
  })
  if (e === null)
    return { exitCode: 0, text: 'fact already on the board (exact-text duplicate; not re-posted)' }
  const scope = [anchoredRouteOf(parsed), parsed.oracle].filter(v => v !== null).join(' ')
  return {
    exitCode: 0,
    text: factPostedLine(e.seq) + (scope === '' ? '' : ` scoped to [${scope}]`),
  }
}

const factPostedLine = (seq: number): string =>
  `posted fact #${seq} (delivered to every sibling worker; mirrored to ${KOVO_SHARED_DIR}/${SHARED_FACTS_FILE})`

/** `kovo-board fact --prelude`: a shared fact whose scrubbed text is also offered to the write-once app prelude. */
function postPreludeFact(
  board: SwarmBoard,
  workerId: string,
  text: string,
  sources: SourceRouteSink,
): CodingSwarmToolOutput {
  if (!text.trim()) return boardUsageError('kovo-board fact --prelude: empty text')
  if (!sources.isBound())
    return boardUsageError('kovo-board fact --prelude: no run plane is bound; nothing was posted')
  const e = board.postFact(workerId, text, UNANCHORED_LEAD)
  if (e?.kind !== 'note')
    return {
      exitCode: 0,
      text: 'fact already on the board (exact-text duplicate; not re-posted, prelude unchanged)',
    }
  const frozen = sources.freezePrelude(e.text)
  const file = `${KOVO_SHARED_DIR}/${APP_PRELUDE_FILE}`
  const prelude =
    frozen?.prior === 'unfrozen'
      ? `froze it into ${file} (sha256=${frozen.sha256}), which opens every later sub-worker`
      : `${file} was already frozen, so it is unchanged`
  return { exitCode: 0, text: `${factPostedLine(e.seq)}; ${prelude}` }
}

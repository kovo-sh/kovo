/**
 * The `kovo-board` host builtin: `note` / `fact` / `lead` posts on the run's one `SwarmBoard`, and `route` rows for the
 * run's `SourceRouteSink` (never a board post). `source-leads.ts` serves it to every session; `tool-surface.ts` renders
 * {@link KOVO_BOARD_USAGE} into the `bash` tool schema.
 */
import { isExactOperation } from '../../core/url/exact-operation.ts'
import { splitLeadOperationKey } from '../../core/url/lead-operation-key.ts'
import {
  APP_PRELUDE_FILE,
  KOVO_SHARED_DIR,
  SHARED_FACTS_FILE,
  SOURCE_ROUTES_FILE,
} from './shared-plane-readme.ts'
import { namedOperationOf } from './prove-rejection-disposition.ts'
import { UNANCHORED_LEAD, type LeadAnchor, type SwarmBoard } from './swarm-board.ts'
// Type-only: `tool-surface.ts` imports `KOVO_BOARD_USAGE` from here, so a value import back would be an ESM cycle.
import type { SourceAnchorPacket, SourceRouteSink } from './source-route-sink.ts'
import type { CodingSwarmToolOutput } from './tool-surface.ts'

/**
 * Every `kovo-board` usage form, 1:1 with the verbs `runKovoBoardCommand` accepts and `renderSwarmBoardEvent` prints.
 * The ONE copy: the `bash` tool schema (`tool-surface.ts`) and the usage error both render it.
 */
export const KOVO_BOARD_USAGE =
  "kovo-board note <text> | kovo-board fact [--prelude | --route 'METHOD /path' --oracle <id>] <text> | " +
  "kovo-board lead <area> --route 'METHOD /path' [--at <file:line>] [--oracle <id>] <text> | " +
  'kovo-board route - (stdin rows: METHOD /path file:line [guard])'

/** The `usageError` exit-2 shape of `tool-surface.ts` (not imported: `tool-surface.ts` imports this module). */
const boardUsageError = (text: string): CodingSwarmToolOutput => ({ exitCode: 2, text })

/** How to recover from a lead whose `--route` is missing or a wildcard. */
const LEAD_ROUTE_HINT =
  'name the exact HTTP verb and path of the vulnerable endpoint before the text (the read route for a disclosure, ' +
  "the write route for an unauthorized write), e.g. --route 'DELETE /api/items/:id'; nothing was posted"

/**
 * `kovo-board note <text>` (one untargeted Root-only note, rendered `#N note`) / `kovo-board fact [--route "METHOD /path"]
 * [--oracle X] <text>` (a shared fact delivered to every sibling worker and mirrored to the durable plane, rendered `#N
 * fact`; a `--route` / `--oracle` anchor scopes a rule-out to that exact pair, rendered `#N fact (w) [route oracle]`) /
 * `kovo-board lead
 * <targetArea> --route "METHOD /path" [--oracle X] <text>` (a hand-off to the overlapping workers and the
 * Root, rendered `#N lead`; only a confirmation of the exact route settles it) on the run's one `SwarmBoard`. For
 * `note` and `fact` every word (an area included) is the text.
 *
 * `fact --prelude` also offers the fact to the write-once app prelude every sub-worker opens with. `lead --at file:line`
 * is refused unless the line exists in `/repos`; its area defaults to that file. A lead without one exact `--route` is
 * refused: neither a prover nor the source review can act on it. `route` registers a stdin batch of
 * source-declared routes with `sources`.
 */
export function runKovoBoardCommand(
  board: SwarmBoard,
  workerId: string,
  argv: readonly string[],
  stdin: string | undefined,
  sources: SourceRouteSink,
): CodingSwarmToolOutput {
  const [kind, ...rest] = argv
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
  if (kind === 'fact') return postBoardFact(board, workerId, rest, stdin)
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
  const parsed = leadFlagsOf(named === null ? rest : rest.slice(1))
  if (typeof parsed === 'string') return boardUsageError(`kovo-board lead: ${parsed}`)
  const { route, oracle, at } = parsed
  if (route === null) return boardUsageError(`kovo-board lead: missing --route: ${LEAD_ROUTE_HINT}`)
  const { method, path } = splitLeadOperationKey(route)
  if (!isExactOperation(method, path))
    return boardUsageError(
      `kovo-board lead: --route '${route}' is not one endpoint: ${LEAD_ROUTE_HINT}`,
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
  const { kind, event: e } = board.postLead(workerId, targetArea, text, { route, oracle })
  if (packet !== null) sources.followLead(e.seq, packet)
  const registered =
    packet === null
      ? null
      : sources.registerRoutes(workerId, `${route.replace(' ', '\t')}\t${anchor}`)
  const area = e.kind === 'note' && e.audience === 'lead' ? e.targetArea : targetArea
  const verified = packet === null ? '' : ` (${anchor} verified)`
  const unregistered =
    registered?.kind === 'refused' ? `; route not registered: ${registered.reasons.join('; ')}` : ''
  return kind === 'posted'
    ? { exitCode: 0, text: `posted lead #${e.seq} for area ${area}${verified}${unregistered}` }
    : {
        exitCode: 0,
        text: `lead already on the board as #${e.seq} (same area, route and text; not re-posted)`,
      }
}

interface LeadFlags extends LeadAnchor {
  /** The raw, not yet verified `file:line`. */
  readonly at: string | null
  readonly words: readonly string[]
}

/** Leading `--route "METHOD /path"` / `--oracle <oracle>` / `--at <file:line>` flags (each at most once), then text. */
function leadFlagsOf(tail: readonly string[]): LeadFlags | string {
  let route: string | null = null
  let oracle: string | null = null
  let at: string | null = null
  let i = 0
  for (; i < tail.length; i += 2) {
    const flag = tail[i]
    const value = tail[i + 1]?.trim() ?? ''
    if (flag === '--route') {
      if (route !== null) return 'duplicate --route'
      const named = namedOperationOf(value)
      if (named === null)
        return `--route '${value}' is not "METHOD /path" (usage: ${KOVO_BOARD_USAGE})`
      route = named
    } else if (flag === '--oracle') {
      if (oracle !== null) return 'duplicate --oracle'
      if (value === '' || value.includes(' ')) return `--oracle '${value}' is not one oracle id`
      oracle = value
    } else if (flag === '--at') {
      if (at !== null) return 'duplicate --at'
      at = value
    } else break
  }
  return { route, oracle, at, words: tail.slice(i) }
}

/** `kovo-board route`: the whole batch, or exit 2 naming every refused row. */
function registerSourceRoutes(
  sources: SourceRouteSink,
  workerId: string,
  batch: string,
): CodingSwarmToolOutput {
  const r = sources.registerRoutes(workerId, batch)
  if (r.kind === 'refused')
    return boardUsageError(
      ['kovo-board route: nothing was registered (fix and resend the batch)', ...r.reasons].join(
        '\n',
      ),
    )
  const known = r.known === 0 ? '' : `, ${r.known} already registered`
  return {
    exitCode: 0,
    text:
      `registered ${r.added} source-attested route(s)${known} -> ${KOVO_SHARED_DIR}/${SOURCE_ROUTES_FILE} ` +
      `(route_ledger=${r.discovered}d/${r.wireSent}s unprobed_write_routes=${r.unprobedWrites})`,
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
): CodingSwarmToolOutput {
  const parsed = leadFlagsOf(rest)
  if (typeof parsed === 'string') return boardUsageError(`kovo-board fact: ${parsed}`)
  if (parsed.at !== null)
    return boardUsageError(
      'kovo-board fact: --at is a lead flag (kovo-board lead <area> --at <file:line>)',
    )
  const text = boardTextOf(parsed.words, stdin)
  if (!text.trim()) return boardUsageError('kovo-board fact: empty text')
  const e = board.postFact(workerId, text, { route: parsed.route, oracle: parsed.oracle })
  if (e === null)
    return { exitCode: 0, text: 'fact already on the board (exact-text duplicate; not re-posted)' }
  const scope = [parsed.route, parsed.oracle].filter(v => v !== null).join(' ')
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

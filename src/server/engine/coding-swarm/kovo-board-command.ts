/**
 * The `kovo-board` host builtin: `note` / `fact` / `lead` posts on the run's one `SwarmBoard` (`source-leads.ts` serves
 * it to every session; `tool-surface.ts` renders {@link KOVO_BOARD_USAGE} into the `bash` tool schema).
 */
import { KOVO_SHARED_DIR, SHARED_FACTS_FILE } from './shared-plane-readme.ts'
import { leadRouteOf, type LeadAnchor, type SwarmBoard } from './swarm-board.ts'
// Type-only: `tool-surface.ts` imports `KOVO_BOARD_USAGE` from here, so a value import back would be an ESM cycle.
import type { CodingSwarmToolOutput } from './tool-surface.ts'

/**
 * Every `kovo-board` usage form, 1:1 with the verbs `runKovoBoardCommand` accepts and `renderSwarmBoardEvent` prints.
 * The ONE copy: the `bash` tool schema (`tool-surface.ts`) and the usage error both render it.
 */
export const KOVO_BOARD_USAGE =
  'kovo-board note <text> | kovo-board fact <text> | ' +
  "kovo-board lead <area> [--route 'METHOD /path'] [--oracle <id>] <text>"

/** The `usageError` exit-2 shape of `tool-surface.ts` (not imported: `tool-surface.ts` imports this module). */
const boardUsageError = (text: string): CodingSwarmToolOutput => ({ exitCode: 2, text })

/**
 * `kovo-board note <text>` (one untargeted Root-only note, rendered `#N note`) / `kovo-board fact <text>` (a shared fact
 * delivered to every sibling worker and mirrored to the durable plane, rendered `#N fact`) / `kovo-board lead
 * <targetArea> [--route "METHOD /path"] [--oracle X] <text>` (a hand-off to the overlapping verify workers and the
 * Root, rendered `#N lead`; only a confirmation of the exact route settles it) on the run's one `SwarmBoard`. For
 * `note` and `fact` every word (an area included) is the text.
 */
export function runKovoBoardCommand(
  board: SwarmBoard,
  workerId: string,
  argv: readonly string[],
  stdin: string | undefined,
): CodingSwarmToolOutput {
  const [kind, ...rest] = argv
  if (kind === 'note' || kind === 'fact') {
    const text = boardTextOf(rest, stdin)
    if (!text.trim()) return boardUsageError(`kovo-board ${kind}: empty text`)
    if (kind === 'fact') return postBoardFact(board, workerId, text)
    const { seq } = board.postNote(workerId, text)
    return {
      exitCode: 0,
      text: `posted note #${seq} (Root-only; kovo-board fact <text...> shares a fact with every sibling worker)`,
    }
  }
  if (kind === 'lead' && rest.length >= 1) {
    const [targetArea, ...tail] = rest
    const parsed = leadAnchorOf(tail)
    if (typeof parsed === 'string') return boardUsageError(`kovo-board lead: ${parsed}`)
    const text = boardTextOf(parsed.words, stdin)
    if (!text.trim() || !targetArea!.trim()) return boardUsageError('kovo-board lead: empty text')
    const post = board.postLead(workerId, targetArea!.trim(), text, parsed.anchor)
    const e = post.event
    const area = e.kind === 'note' && e.audience === 'lead' ? e.targetArea : targetArea!.trim()
    return post.kind === 'posted'
      ? { exitCode: 0, text: `posted lead #${e.seq} for area ${area}` }
      : {
          exitCode: 0,
          text: `lead already on the board as #${e.seq} (same area, route and text; not re-posted)`,
        }
  }
  return boardUsageError(`usage: ${KOVO_BOARD_USAGE}`)
}

/** Leading `--route "METHOD /path"` / `--oracle <oracle>` flags of a lead (each at most once), then its text words. */
function leadAnchorOf(
  tail: readonly string[],
): { readonly anchor: LeadAnchor; readonly words: readonly string[] } | string {
  let route: string | null = null
  let oracle: string | null = null
  let i = 0
  for (; i < tail.length && (tail[i] === '--route' || tail[i] === '--oracle'); i += 2) {
    const value = tail[i + 1]?.trim() ?? ''
    if (tail[i] === '--route') {
      if (route !== null) return 'duplicate --route'
      route = leadRouteOf(value)
      if (route === null)
        return `--route '${value}' is not "METHOD /path" (usage: ${KOVO_BOARD_USAGE})`
    } else {
      if (oracle !== null) return 'duplicate --oracle'
      if (value === '' || value.includes(' ')) return `--oracle '${value}' is not one oracle id`
      oracle = value
    }
  }
  return { anchor: { route, oracle }, words: tail.slice(i) }
}

/** The board text: the words, or piped stdin when none are given or the sole word is the `-` stdin marker. */
function boardTextOf(words: readonly string[], stdin: string | undefined): string {
  const fromStdin = words.length === 0 || (words.length === 1 && words[0] === '-')
  return fromStdin ? (stdin ?? '') : words.join(' ')
}

/** `kovo-board fact`: `SwarmBoard.postFact` (an exact-text repeat is reported, never re-posted). */
function postBoardFact(board: SwarmBoard, workerId: string, text: string): CodingSwarmToolOutput {
  const e = board.postFact(workerId, text)
  if (e === null)
    return { exitCode: 0, text: 'fact already on the board (exact-text duplicate; not re-posted)' }
  const mirror = `${KOVO_SHARED_DIR}/${SHARED_FACTS_FILE}`
  return {
    exitCode: 0,
    text: `posted fact #${e.seq} (delivered to every sibling worker; mirrored to ${mirror})`,
  }
}

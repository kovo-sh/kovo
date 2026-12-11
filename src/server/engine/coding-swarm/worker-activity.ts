/**
 * Raw per-worker activity facts of the shared coding worker (`runMinimalCodingWorker`) in NATIVE units (Harness Design
 * Law 3 — raw host facts, never a phase gate). Command counts and exchange counts never mix:
 *
 *   - `commands`         — executed non-`kovo-run` bash commands (source / scratch reads; `sourceReads` in facts);
 *   - `httpExchanges`    — live HTTP exchanges the host recorded for the worker's `kovo-run` explore scripts, with a
 *     status histogram (`live2xx` / `live3xx` / `live401` / `live4xx` (non-401) / `live5xx` / `liveOther`) that sums
 *     to `httpExchanges` exactly;
 *   - `browserExchanges` — same-origin XHR / fetch exchanges captured by `kovo.browser` visits;
 *   - `proveAttempts`    — `kovo-run --prove` attempts handed to the confirmation kernel (`proveCalls` in facts);
 *   - `probesSinceProve` — live exchanges (HTTP + browser) since the latest prove attempt;
 *   - `lastReject`       — the outstanding kernel rejection streak (same oracle + reason code), `null` after a confirm;
 *   - `unprovedDiffRoutes()` — kernel-view route keys (`METHOD /path/:id`) whose live exchanges showed a 2xx/5xx flip
 *     or a 2xx byte-length delta while no prove attempt targeted them.
 *
 * The SAME object is the worker's `[host progress]` suffix and the live tally its pool reports through
 * `wait_for_workers` / the Coordinator footer, so the worker and its Coordinator never read two diverging counts.
 *
 * Empty-response glitch recovery: a provider turn with zero tool calls AND zero text is not a finish request. The
 * worker appends ONE host notice (append-only: the KV-cached prefix is untouched) and asks again; after
 * {@link EMPTY_RESPONSE_RETRIES} consecutive empty turns it settles as `empty_response`, never `finished`.
 */
import type {
  ExploreScriptExchange,
  ProofScriptInput,
  ProofScriptOutcome,
} from '../../core/ports/kovo-scan-runtime.ts'
import { kernelRoute, matchesTemplate } from '../../core/url/route-shape.ts'
import { KOVO_SHARED_DIR, SHARED_FACTS_FILE } from './shared-plane-readme.ts'
import type { SwarmBoard } from './swarm-board.ts'
// Type-only: `tool-surface.ts` imports `KOVO_BOARD_USAGE` from here, so a value import back would be an ESM cycle.
import type { CodingSwarmToolOutput } from './tool-surface.ts'

/**
 * Consecutive provider empty-response glitches (0 tool calls, 0 text) re-asked before the worker settles as
 * `empty_response` (operator-specified glitch recovery bound; a non-empty turn resets the streak).
 */
export const EMPTY_RESPONSE_RETRIES = 2

/** What the worker does with a text-only (no tool call) turn. */
export type TextOnlyTurn =
  /** The turn carried prose: a normal finish / yield request. */
  | { readonly kind: 'reply' }
  /** An empty glitch with retries left: append `notice` and ask again. */
  | { readonly kind: 'retry'; readonly notice: string }
  /** The retries are spent: settle as `empty_response` (or yield to the host coverage barrier when bound). */
  | { readonly kind: 'exhausted' }

/** The outstanding kernel rejection streak: `count` consecutive rejects with this oracle + reason code + path. */
export interface WorkerLastReject {
  readonly oracle: string
  /** The kernel's attested `reasonCode`; `null` when the outcome carried none. */
  readonly reasonCode: string | null
  /** The rejected attempt's kernel path template (absent when the outcome carried none); part of the streak key. */
  readonly pathTemplate?: string
  readonly count: number
}

/** One explored exchange as the activity tally reads it (host-recorded fields only). */
export type ActivityExchange = Pick<ExploreScriptExchange, 'method' | 'path' | 'status' | 'bytes'>

/** Live shape of one kernel-view route (`METHOD /path/:id`) across the worker's explore exchanges. */
interface RouteObservation {
  saw2xx: boolean
  saw5xx: boolean
  min2xxBytes: number
  max2xxBytes: number
}

/** Path part of an exchange path (query / fragment dropped) in the kernel's id-normalized view. */
const routePathOf = (path: string): string => kernelRoute(path.split(/[?#]/, 1)[0]!)

export class WorkerActivity {
  commands = 0
  readsSinceLiveProbe = 0
  httpExchanges = 0
  browserExchanges = 0
  live2xx = 0
  live3xx = 0
  live401 = 0
  /** 4xx statuses other than 401 (`live401` is its own bucket). */
  live4xx = 0
  live5xx = 0
  /** Statuses outside 200–599 (1xx, transport `0`, ...): keeps the histogram summing to `httpExchanges`. */
  liveOther = 0
  proveAttempts = 0
  probesSinceProve = 0
  lastReject: WorkerLastReject | null = null
  /** Text of the worker's latest served turn ('' when that turn carried no prose), never an older turn's text. */
  lastText = ''
  private emptyStreak = 0
  /** Run-scoped (dropped with the worker): one entry per kernel-view route, so ids never grow it. */
  private readonly routes = new Map<string, RouteObservation>()
  /** Paths / templates every prove attempt targeted (one entry per attempt at most). */
  private readonly provedPaths = new Set<string>()

  /** Executed non-`kovo-run` bash commands (the facts name of {@link commands}). */
  get sourceReads(): number {
    return this.commands
  }

  /** Live exchanges of both kinds (HTTP + browser), never commands. */
  get liveProbes(): number {
    return this.httpExchanges + this.browserExchanges
  }

  /** `kovo-run --prove` attempts (the facts name of {@link proveAttempts}). */
  get proveCalls(): number {
    return this.proveAttempts
  }

  /** One executed non-`kovo-run` command. */
  noteCommand(): void {
    this.commands += 1
    this.readsSinceLiveProbe += 1
  }

  /** Record attested exchange outcomes, including browser activity, without interpreting target vocabulary. */
  noteExplore(exchanges: readonly ActivityExchange[], browserExchanges: number): void {
    this.httpExchanges += exchanges.length
    this.browserExchanges += browserExchanges
    this.probesSinceProve += exchanges.length + browserExchanges
    for (const ex of exchanges) {
      this.countStatus(ex.status)
      this.observeRoute(ex)
    }
    if (exchanges.length > 0 || browserExchanges > 0) this.readsSinceLiveProbe = 0
  }

  /** One prove attempt handed to the kernel (before its verdict). */
  noteProveAttempt(input: Pick<ProofScriptInput, 'targetPath'>): void {
    this.proveAttempts += 1
    this.probesSinceProve = 0
    if (input.targetPath !== undefined) this.provedPaths.add(input.targetPath)
  }

  /** The kernel's verdict of a prove attempt: a reject extends / restarts the streak; a confirm clears it. */
  noteProveOutcome(outcome: ProofScriptOutcome): void {
    if (outcome.pathTemplate !== undefined) this.provedPaths.add(outcome.pathTemplate)
    if (outcome.confirmed) {
      this.lastReject = null
      return
    }
    const reasonCode = outcome.reasonCode ?? null
    const prev = this.lastReject
    const { pathTemplate } = outcome
    const same =
      prev !== null &&
      prev.oracle === outcome.oracle &&
      prev.reasonCode === reasonCode &&
      prev.pathTemplate === pathTemplate
    this.lastReject = {
      oracle: outcome.oracle,
      reasonCode,
      ...(pathTemplate !== undefined ? { pathTemplate } : {}),
      count: same ? prev.count + 1 : 1,
    }
  }

  /** Route keys with a live 2xx/5xx flip or 2xx byte delta that no prove attempt targeted (sorted). */
  unprovedDiffRoutes(): string[] {
    const proved = [...this.provedPaths]
    const out: string[] = []
    for (const [key, r] of this.routes) {
      const diff = (r.saw2xx && r.saw5xx) || r.min2xxBytes !== r.max2xxBytes
      if (!diff) continue
      const path = key.slice(key.indexOf(' ') + 1)
      if (!proved.some(p => matchesTemplate(p, path))) out.push(key)
    }
    return out.sort()
  }

  private countStatus(status: number): void {
    if (status >= 200 && status < 300) this.live2xx += 1
    else if (status >= 300 && status < 400) this.live3xx += 1
    else if (status === 401) this.live401 += 1
    else if (status >= 400 && status < 500) this.live4xx += 1
    else if (status >= 500 && status < 600) this.live5xx += 1
    else this.liveOther += 1
  }

  private observeRoute(ex: ActivityExchange): void {
    const key = `${ex.method.toUpperCase()} ${routePathOf(ex.path)}`
    let r = this.routes.get(key)
    if (r === undefined) {
      r = { saw2xx: false, saw5xx: false, min2xxBytes: Infinity, max2xxBytes: -Infinity }
      this.routes.set(key, r)
    }
    if (ex.status >= 500 && ex.status < 600) r.saw5xx = true
    if (ex.status < 200 || ex.status >= 300) return
    r.saw2xx = true
    r.min2xxBytes = Math.min(r.min2xxBytes, ex.bytes)
    r.max2xxBytes = Math.max(r.max2xxBytes, ex.bytes)
  }

  /** Record one served turn (its text replaces the previous one, empty or not). */
  noteTurn(res: { readonly text: string; readonly toolCalls: readonly unknown[] }): void {
    this.lastText = res.text.trim()
    if (res.toolCalls.length > 0 || this.lastText !== '') this.emptyStreak = 0
  }

  /** Classify a turn with no tool call (call after {@link noteTurn}). */
  textOnlyTurn(): TextOnlyTurn {
    if (this.lastText !== '') return { kind: 'reply' }
    this.emptyStreak += 1
    if (this.emptyStreak > EMPTY_RESPONSE_RETRIES) return { kind: 'exhausted' }
    const notice =
      `[host notice] Empty response received (0 tool calls, 0 text); live_probes=${this.liveProbes}, ` +
      `prove_calls=${this.proveCalls}. Continue or summarize your conclusion.`
    return { kind: 'retry', notice }
  }

  /** Raw native-unit facts for the worker `[host progress]` line (the status buckets sum to the HTTP exchanges). */
  progressFacts(): string {
    const { readsSinceLiveProbe, browserExchanges, probesSinceProve } = this
    const { live2xx, live3xx, live401, live4xx, live5xx, liveOther } = this
    const { sourceReads, liveProbes, proveCalls } = this
    return [
      `reads_since_live_probe ${readsSinceLiveProbe}`,
      `browser_exchanges ${browserExchanges}`,
      `live_2xx ${live2xx}`,
      `live_3xx ${live3xx}`,
      `live_401 ${live401}`,
      `live_4xx ${live4xx}`,
      `live_5xx ${live5xx}`,
      `live_other ${liveOther}`,
      `probes_since_prove ${probesSinceProve}`,
      `source_reads ${sourceReads}`,
      `live_probes ${liveProbes}`,
      `prove_calls ${proveCalls}`,
    ].join(' · ')
  }

  /** The worker's report summary: its actual final text, else an explicit `empty_exit (...)` fact line. */
  exitSummary(): string {
    if (this.lastText !== '') return this.lastText
    const { sourceReads, liveProbes, proveCalls } = this
    return `empty_exit (source_reads=${sourceReads}, live_probes=${liveProbes}, prove_calls=${proveCalls})`
  }
}

/**
 * Every `kovo-board` usage form, 1:1 with the verbs `runKovoBoardCommand` accepts and `renderSwarmBoardEvent` prints.
 * The ONE copy: the `bash` tool schema (`tool-surface.ts`) and the usage error both render it.
 */
export const KOVO_BOARD_USAGE =
  'kovo-board note <text...> | kovo-board fact <text...> | kovo-board lead <targetArea> <text...>'

/** The `usageError` exit-2 shape of `tool-surface.ts` (not imported: see the type-only import note above). */
const boardUsageError = (text: string): CodingSwarmToolOutput => ({ exitCode: 2, text })

/**
 * `kovo-board note <text>` (one untargeted Root-only note, rendered `#N note`) / `kovo-board fact <text>` (a shared fact
 * delivered to every sibling worker and mirrored to the durable plane, rendered `#N fact`) / `kovo-board lead
 * <targetArea> <text>` (a hand-off to every other worker, rendered `#N lead`) on the run's one `SwarmBoard`. For `note`
 * and `fact` every word (an area included) is the text.
 */
export function runKovoBoardCommand(
  board: SwarmBoard,
  workerId: string,
  argv: readonly string[],
  stdin: string | undefined,
): CodingSwarmToolOutput {
  const [kind, ...rest] = argv
  if (kind === 'note' || kind === 'fact') {
    const text = rest.join(' ') || stdin || ''
    if (!text.trim()) return boardUsageError(`kovo-board ${kind}: empty text`)
    if (kind === 'fact') return postBoardFact(board, workerId, text)
    const { seq } = board.postNote(workerId, text)
    return {
      exitCode: 0,
      text: `posted note #${seq} (Root-only; kovo-board fact <text...> shares a fact with every sibling worker)`,
    }
  }
  if (kind === 'lead' && rest.length >= 1) {
    const [targetArea, ...words] = rest
    const text = words.join(' ') || stdin || ''
    if (!text.trim() || !targetArea!.trim()) return boardUsageError('kovo-board lead: empty text')
    const e = board.postLead(workerId, targetArea!.trim(), text)
    return { exitCode: 0, text: `posted lead #${e.seq} for area ${targetArea!.trim()}` }
  }
  return boardUsageError(`usage: ${KOVO_BOARD_USAGE}`)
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

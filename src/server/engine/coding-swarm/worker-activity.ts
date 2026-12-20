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
 *   - `leadsPosted` / `readsSinceLead` — `kovo-board lead` posts and source reads since the latest one (per-turn tail);
 *   - `unprovedDiffRoutes()` — kernel-view route keys (`METHOD /path/:id`) with a STRUCTURAL host wire signal (another
 *     principal's owned canary in a full response body, a `3xx` to this round's minted `redirectCanary` origin, or an
 *     unpromoted `kovo.diff` cross-principal `2xx` match (`prove-auto-settle.ts`)) that no SETTLED verdict retired yet; byte-length / status flips are never a signal (benign pagination, timestamps).
 *     Retirement is post-verdict and METHOD-EXACT: only a `confirmed` / `not_applicable` disposition
 *     (`proveDispositionOf`) of a `(method, pathTemplate, oracle)` operation retires the same-method signal on a
 *     matching path; a setup gap, a transient verdict, an unkeyed prove or a `GET` verdict on a `PATCH` route never
 *     does. The latest round (`r<N>`) of each such route rides the per-turn `[host progress]` tail as
 *     `unproved_signals`, beside `last_reject` (the latest non-settling disposition, cleared by a confirm).
 *
 * The SAME object is the worker's `[host progress]` suffix and the live tally its pool reports through
 * `wait_for_workers` / the Coordinator footer, so the worker and its Coordinator never read two diverging counts.
 *
 * Empty-response glitch recovery: a provider turn with zero tool calls AND zero text is not a finish request. The
 * worker appends ONE host notice (append-only: the KV-cached prefix is untouched) and asks again; after
 * `SWARM_EMPTY_RESPONSE_RETRIES` consecutive empty turns (no thinking either) it settles as `empty_response`, never
 * `finished`. A thinking-only turn is non-empty: it resets the glitch streak and is re-asked with the raw host fact
 * `thought_only_streak=N` (never the false "Empty response" notice), never counted toward the glitch retries.
 */
import type {
  ExploreScriptExchange,
  ProofScriptInput,
  ProofScriptOutcome,
} from '../../core/ports/kovo-scan-runtime.ts'
import type { ExploreAutoMatrixProof } from '../../core/ports/explore-auto-matrix.ts'
import type { CrossPrincipalMatch } from '../../core/ports/explore-auto-settle.ts'
import { SWARM_EMPTY_RESPONSE_RETRIES } from '../../core/budgets/run-safety-budgets-swarm.ts'
import { canonicalMethod } from '../../core/http/method-semantics.ts'
import { kernelRoute, matchesTemplate } from '../../core/url/route-shape.ts'
import {
  proveDispositionOf,
  renderProveDisposition,
  type ProveDisposition,
} from './prove-rejection-disposition.ts'
import type { RootWorkerMode } from './coordinator-tool-surface.ts'
import { renderHostFacts, type HostFact, type WorkerProgressKey } from './host-facts.ts'
import { KOVO_SHARED_DIR, SHARED_FACTS_FILE } from './shared-plane-readme.ts'
import { leadRouteOf, type LeadAnchor, type SwarmBoard } from './swarm-board.ts'
// Type-only: `source-leads.ts` imports `runKovoBoardCommand` from here.
import type { WireFactLeadSink } from './source-leads.ts'
// Type-only: `tool-surface.ts` imports `KOVO_BOARD_USAGE` from here, so a value import back would be an ESM cycle.
import type { CodingSwarmToolOutput } from './tool-surface.ts'

/** What the worker does with a text-only (no tool call) turn. */
export type TextOnlyTurn =
  /** The turn carried prose: a normal finish / yield request. */
  | { readonly kind: 'reply' }
  /** An empty glitch with retries left, or a thinking-only turn: append `notice` and ask again. */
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
export type ActivityExchange = Pick<ExploreScriptExchange, 'method' | 'path' | 'status'>

/** One explored exchange as the structural-signal tally reads it (host-recorded wire facts only). */
type SignalExchange = Pick<
  ExploreScriptExchange,
  'method' | 'path' | 'foreignCanaryHits' | 'redirectCanaryOrigin'
>

/** The latest structural wire signal of one kernel-view route (`METHOD /path/:id`). */
interface RouteSignal {
  /** The explore round (`r<N>`) that last showed it: the `--from` the worker replays. */
  round: string
  /** Owner personas of foreign canaries seen in this route's full response bodies (deduplicated). */
  readonly foreignOwners: Set<string>
  /** The host-minted `redirectCanary` origin a `3xx` `Location` resolved to (`null` = none seen). */
  redirectCanaryOrigin: string | null
  /** Probe personas of unpromoted `kovo.diff` cross-principal `2xx` matches on this route (deduplicated). */
  readonly crossPrincipal: Set<string>
}

const newRouteSignal = (round: string): RouteSignal => ({
  round,
  foreignOwners: new Set(),
  redirectCanaryOrigin: null,
  crossPrincipal: new Set(),
})

/** Path part of an exchange path (query / fragment dropped) in the kernel's id-normalized view. */
const routePathOf = (path: string): string => kernelRoute(path.split(/[?#]/, 1)[0]!)

/** What a child's prose-only reply is judged against: its spawn mode and whether the run still has runway. */
export interface ProseReplyContext {
  readonly mode: RootWorkerMode
  /** The run signal is live and the bound deadline (if any) has not passed. */
  readonly runwayRemains: boolean
}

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
  /** `kovo-board lead` hand-offs this worker posted (fed by the pool's board listener). */
  leadsPosted = 0
  /** Executed non-`kovo-run` commands since the worker's latest posted lead (or since it started). */
  readsSinceLead = 0
  /** Text of the worker's latest served turn ('' when that turn carried no prose), never an older turn's text. */
  lastText = ''
  /** Whether the worker's latest served turn carried provider thinking (non-empty even with no text / tool call). */
  private lastThought = false
  private emptyStreak = 0
  /** Consecutive served turns that carried only thinking (no tool call, no text); reset by any other turn. */
  private thoughtOnlyStreak = 0
  /** Prose-only replies since the latest tool call (a child's 2nd consecutive one ends its session). */
  private proseReplyStreak = 0
  /** Run-scoped (dropped with the worker): one entry per signalled kernel-view route, so ids never grow it. */
  private readonly signals = new Map<string, RouteSignal>()
  /** Method-exact settled operations (`METHOD /template oracle`, one entry per settled operation): retire signals. */
  private readonly settledOps = new Map<
    string,
    { readonly method: string; readonly template: string }
  >()
  /** The latest non-confirmed disposition (`null` before any reject and after a confirm). */
  private lastDisposition: ProveDisposition | null = null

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
    this.readsSinceLead += 1
  }

  /** One `kovo-board lead` this worker posted on the run's board. */
  noteLead(): void {
    this.leadsPosted += 1
    this.readsSinceLead = 0
  }

  /** Record attested exchange outcomes, including browser activity, without interpreting target vocabulary. */
  noteExplore(exchanges: readonly ActivityExchange[], browserExchanges: number): void {
    this.httpExchanges += exchanges.length
    this.browserExchanges += browserExchanges
    this.probesSinceProve += exchanges.length + browserExchanges
    for (const ex of exchanges) this.countStatus(ex.status)
    if (exchanges.length > 0 || browserExchanges > 0) this.readsSinceLiveProbe = 0
  }

  /** One prove attempt handed to the kernel (before its verdict: an attempt retires nothing). */
  noteProveAttempt(): void {
    this.proveAttempts += 1
    this.probesSinceProve = 0
  }

  /** The kernel's verdict of a prove attempt: its disposition, then the reject streak (a confirm clears it). */
  noteProveOutcome(
    input: Pick<ProofScriptInput, 'oracle' | 'opId'>,
    outcome: ProofScriptOutcome,
  ): void {
    this.noteDisposition(proveDispositionOf(input, outcome))
    this.noteVerdict(outcome)
  }

  /** One auto-matrix row the run seam proved inside an explore round: a prove attempt plus its kernel verdict. */
  noteAutoMatrixProof({ endpoint, pathTemplate, verdict: v }: ExploreAutoMatrixProof): void {
    this.noteProveAttempt()
    const method = endpoint.slice(0, Math.max(0, endpoint.indexOf(' ')))
    const confirmed = v.kind === 'confirmed'
    const settled =
      v.kind === 'confirmed' ? { receiptId: v.receiptId } : { reasonCode: v.reasonCode }
    const opId = method === '' ? {} : { opId: `${method} ${pathTemplate}` }
    this.noteDisposition(
      proveDispositionOf({ oracle: v.oracle, ...opId }, { confirmed, ...settled }),
    )
    this.noteVerdict({ confirmed, oracle: v.oracle, pathTemplate, ...settled })
  }

  /** A settling disposition retires its method-exact operation; any other one is the worker's `last_reject`. */
  private noteDisposition(d: ProveDisposition): void {
    if (d.kind === 'confirmed') this.lastDisposition = null
    else this.lastDisposition = d
    if (d.operationKey === null || (d.kind !== 'confirmed' && d.kind !== 'not_applicable')) return
    const [method, template] = d.operationKey.split(' ', 2) as [string, string]
    this.settledOps.set(d.operationKey, { method, template })
  }

  private noteVerdict(
    outcome: Pick<ProofScriptOutcome, 'confirmed' | 'oracle' | 'reasonCode' | 'pathTemplate'>,
  ): void {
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

  /**
   * One explore round's structural wire signals (`round` = its `r<N>` id): a full-body foreign canary hit or a
   * redirect-canary `3xx`. Status / byte-length shapes are never read here.
   */
  noteRoundSignals(round: string, exchanges: readonly SignalExchange[]): void {
    for (const ex of exchanges) {
      const redirect = ex.redirectCanaryOrigin ?? null
      const foreign = ex.foreignCanaryHits.filter(h => h.relation === 'foreign_canary')
      if (foreign.length === 0 && redirect === null) continue
      const s = this.signalOf(`${canonicalMethod(ex.method)} ${routePathOf(ex.path)}`, round)
      for (const hit of foreign) s.foreignOwners.add(hit.persona)
      if (redirect !== null) s.redirectCanaryOrigin = redirect
    }
  }

  /** One round's unpromoted `kovo.diff` cross-principal `2xx` matches (`op` is already `METHOD /path/template`). */
  noteCrossPrincipalMatches(round: string, matches: readonly CrossPrincipalMatch[]): void {
    for (const m of matches) this.signalOf(m.op, round).crossPrincipal.add(m.probe)
  }

  /** The route's signal entry, re-pointed at `round` (the `--from` the worker replays). */
  private signalOf(key: string, round: string): RouteSignal {
    const s = this.signals.get(key) ?? newRouteSignal(round)
    s.round = round
    this.signals.set(key, s)
    return s
  }

  /** Route keys with a structural wire signal (foreign canary / redirect canary) no settled verdict retired (sorted). */
  unprovedDiffRoutes(): string[] {
    return this.unprovedSignals().map(([key]) => key)
  }

  private unprovedSignals(): [string, RouteSignal][] {
    const settled = [...this.settledOps.values()]
    const out: [string, RouteSignal][] = []
    for (const [key, s] of this.signals) {
      const space = key.indexOf(' ')
      const method = key.slice(0, space)
      const path = key.slice(space + 1)
      const retired = settled.some(op => op.method === method && matchesTemplate(op.template, path))
      if (!retired) out.push([key, s])
    }
    return out.sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))
  }

  private countStatus(status: number): void {
    if (status >= 200 && status < 300) this.live2xx += 1
    else if (status >= 300 && status < 400) this.live3xx += 1
    else if (status === 401) this.live401 += 1
    else if (status >= 400 && status < 500) this.live4xx += 1
    else if (status >= 500 && status < 600) this.live5xx += 1
    else this.liveOther += 1
  }

  /** Record one served turn (its text replaces the previous one, empty or not); thinking alone is non-empty. */
  noteTurn(res: {
    readonly text: string
    readonly toolCalls: readonly unknown[]
    readonly thinking?: string
  }): void {
    this.lastText = res.text.trim()
    this.lastThought = (res.thinking ?? '').trim() !== ''
    if (res.toolCalls.length > 0) this.proseReplyStreak = 0
    if (res.toolCalls.length > 0 || this.lastText !== '' || this.lastThought) this.emptyStreak = 0
    if (res.toolCalls.length > 0 || this.lastText !== '' || !this.lastThought)
      this.thoughtOnlyStreak = 0
    else this.thoughtOnlyStreak += 1
  }

  /** Classify a turn with no tool call (call after {@link noteTurn}). */
  textOnlyTurn(): TextOnlyTurn {
    if (this.lastText !== '') return { kind: 'reply' }
    const { liveProbes, proveCalls } = this
    if (this.lastThought) {
      const facts: HostFact<WorkerProgressKey>[] = [
        { key: 'thought_only_streak', value: this.thoughtOnlyStreak },
        { key: 'live_probes', value: liveProbes },
        { key: 'prove_calls', value: proveCalls },
      ]
      return { kind: 'retry', notice: `[host notice] ${renderHostFacts(facts, 'assigned')}` }
    }
    this.emptyStreak += 1
    if (this.emptyStreak > SWARM_EMPTY_RESPONSE_RETRIES) return { kind: 'exhausted' }
    const notice =
      `[host notice] Empty response received (0 tool calls, 0 text); live_probes=${this.liveProbes}, ` +
      `prove_calls=${this.proveCalls}. Continue or summarize your conclusion.`
    return { kind: 'retry', notice }
  }

  /**
   * A child's prose-only reply (call after {@link textOnlyTurn} returned `reply`): the FIRST such reply since the latest
   * tool call yields one raw-fact `[host notice]` to append while `unproved_signals` or `last_reject` is open, or while a
   * `verify` child with runway left has made no prove call (`live_probes=N prove_calls=0 source_reads=M`). A second
   * consecutive one, or one with nothing to report, yields `null` (the session ends cleanly: never a gate).
   */
  proseReplyNotice(reply: ProseReplyContext): string | null {
    this.proseReplyStreak += 1
    if (this.proseReplyStreak > 1) return null
    const open = this.openFacts()
    const zeroProve = reply.mode === 'verify' && reply.runwayRemains && this.proveCalls === 0
    const counts: HostFact<WorkerProgressKey>[] = zeroProve
      ? [
          { key: 'live_probes', value: this.liveProbes },
          { key: 'prove_calls', value: this.proveCalls },
          { key: 'source_reads', value: this.sourceReads },
        ]
      : []
    const facts = [...counts, ...open]
    if (facts.length === 0) return null
    return `[host notice] No tool called (prose only). ${renderHostFacts(facts, 'assigned')}`
  }

  /** The open-lead facts: `unproved_signals` and `last_reject` (each elided when none). */
  private openFacts(): HostFact<WorkerProgressKey>[] {
    const unproved = this.unprovedSignals()
    // Lossless elision: absent = no structural signal awaits a prove (append-only tail, never the KV prefix).
    const signal = unproved.map(([key, s]) => renderRouteSignal(key, s)).join('; ')
    const signalFacts: HostFact<WorkerProgressKey>[] =
      unproved.length > 0 ? [{ key: 'unproved_signals', value: `[${signal}]` }] : []
    // Lossless elision: absent = no non-settling verdict since the latest confirm (or none yet).
    const d = this.lastDisposition
    return d === null
      ? signalFacts
      : [...signalFacts, { key: 'last_reject', value: renderProveDisposition(d) }]
  }

  /** Every surviving unproved route signal as `{ route, text }` (sorted by route key). */
  unprovedSignalLeads(): { readonly route: string; readonly text: string }[] {
    return this.unprovedSignals().map(([key, s]) => ({
      route: key,
      text: renderRouteSignal(key, s),
    }))
  }

  /** {@link progressFactList} rendered as the `[host progress]` tail (the full snapshot). */
  progressFacts(): string {
    return renderHostFacts(this.progressFactList(), 'progress_tail')
  }

  /**
   * Raw native-unit facts for the worker `[host progress]` line (the status buckets sum to the HTTP exchanges). Rendered
   * in the per-turn dynamic tail only: the Turn-0 KV prefix never carries them.
   */
  progressFactList(): HostFact<WorkerProgressKey>[] {
    const { readsSinceLiveProbe, browserExchanges, probesSinceProve, leadsPosted, readsSinceLead } =
      this
    // Lossless elision: before the first lead `reads_since_lead` equals `source_reads`, so the absent pair reads 0 leads.
    type Fact = HostFact<WorkerProgressKey>
    const leadFacts: Fact[] =
      leadsPosted > 0
        ? [
            { key: 'leads_posted', value: leadsPosted },
            { key: 'reads_since_lead', value: readsSinceLead },
          ]
        : []
    const { live2xx, live3xx, live401, live4xx, live5xx, liveOther } = this
    const { sourceReads, liveProbes, proveCalls, thoughtOnlyStreak } = this
    // Lossless elision: absent = no thinking-only turn since the latest tool call / text reply.
    const thoughtFacts: Fact[] =
      thoughtOnlyStreak > 0 ? [{ key: 'thought_only_streak', value: thoughtOnlyStreak }] : []
    return [
      { key: 'reads_since_live_probe', value: readsSinceLiveProbe },
      { key: 'browser_exchanges', value: browserExchanges },
      { key: 'live_2xx', value: live2xx },
      { key: 'live_3xx', value: live3xx },
      { key: 'live_401', value: live401 },
      { key: 'live_4xx', value: live4xx },
      { key: 'live_5xx', value: live5xx },
      { key: 'live_other', value: liveOther },
      { key: 'probes_since_prove', value: probesSinceProve },
      { key: 'source_reads', value: sourceReads },
      { key: 'live_probes', value: liveProbes },
      { key: 'prove_calls', value: proveCalls },
      ...thoughtFacts,
      ...leadFacts,
      ...this.openFacts(),
    ]
  }

  /** The worker's report summary: its actual final text, else an explicit `empty_exit (...)` fact line. */
  exitSummary(): string {
    if (this.lastText !== '') return this.lastText
    const { sourceReads, liveProbes, proveCalls } = this
    return `empty_exit (source_reads=${sourceReads}, live_probes=${liveProbes}, prove_calls=${proveCalls})`
  }
}

/** `r<N> METHOD /path foreign_canary(owner,...) redirect_canary(<origin>) cross_principal_2xx(probe,...)`. */
function renderRouteSignal(key: string, s: RouteSignal): string {
  const owners = [...s.foreignOwners].sort()
  const probes = [...s.crossPrincipal].sort()
  const parts = [
    `${s.round} ${key}`,
    owners.length > 0 ? `foreign_canary(${owners.join(',')})` : '',
    s.redirectCanaryOrigin !== null ? `redirect_canary(${s.redirectCanaryOrigin})` : '',
    probes.length > 0 ? `cross_principal_2xx(${probes.join(',')})` : '',
  ]
  return parts.filter(Boolean).join(' ')
}

/**
 * A settling worker's surviving unproved route signals -> durable host-authored leads (`sink.workerId` = `host`) on its
 * area, each anchored to its exact route (only a confirmation of that operation settles it) plus its durable
 * `wire_fact` source lead, so a promising lead never dies inside a finished transcript. Returns the posted count.
 */
export function postUnprovedSignalLeads(
  sink: WireFactLeadSink,
  fromWorker: string,
  activity: Pick<WorkerActivity, 'unprovedSignalLeads'>,
): number {
  const { rt, board, workerId, area } = sink
  let posted = 0
  for (const lead of activity.unprovedSignalLeads()) {
    const text = `[unproved_signal ${fromWorker}] ${lead.text}`
    const anchor = { route: leadRouteOf(lead.route), oracle: null }
    if (board.postLead(workerId, area, text, anchor).kind === 'duplicate') continue
    rt.kernel.postSourceLead({
      workerId,
      mode: 'host',
      area,
      targetArea: area,
      text,
      source: 'wire_fact',
    })
    posted += 1
  }
  return posted
}

/**
 * Every `kovo-board` usage form, 1:1 with the verbs `runKovoBoardCommand` accepts and `renderSwarmBoardEvent` prints.
 * The ONE copy: the `bash` tool schema (`tool-surface.ts`) and the usage error both render it.
 */
export const KOVO_BOARD_USAGE =
  'kovo-board note <text> | kovo-board fact <text> | ' +
  "kovo-board lead <area> [--route 'METHOD /path'] [--oracle <id>] <text>"

/** The `usageError` exit-2 shape of `tool-surface.ts` (not imported: see the type-only import note above). */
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

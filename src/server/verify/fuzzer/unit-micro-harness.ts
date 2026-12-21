/**
 * Air-gapped unit micro-harness (`kovo.fuzzUnit` host primitive).
 *
 * The LLM points the host at one pure target function (sanitizer / parser / validator) wrapped in a caller-written
 * stdio harness inside a container image, plus a compact grammar (`CfgGrammar`, the `exploreGrammar` format). The
 * host derives and grammar-mutates inputs under an explicit seed and streams them, pipelined, to the harness over
 * NDJSON stdio. The harness evaluates the caller's structural invariant itself (it is the caller's code, running
 * air-gapped) and answers one verdict per input, in order:
 *
 *   harness → host   {"ready":true}                                   (once, before any input is read)
 *   host → harness   {"id":0,"input":"..."}                           (one line per input)
 *   harness → host   {"id":0,"verdict":"holds"|"violated","detail":"..."}   (`detail` optional, same order as ids)
 *
 * Every container runs under the SANDBOX-RULE `run` grammar only (`assertSandboxRuleArgv`, role `lab`):
 * `--network none --read-only`, 512 MiB / 1 CPU / 64 pids, non-root `65534:65534`, `--cap-drop=ALL`,
 * `no-new-privileges`, `--rm`, `--pull never`, and lives at most `UNIT_HARNESS_CONTAINER_WALL_MS` before the host
 * force-removes it by name. A harness exit mid-stream is a `crashed` outcome of the first unanswered input; a fresh
 * container that answers nothing before its wall cap makes that input `stalled`; a container that made progress is
 * respawned for the remainder. Outcomes are keyed structurally (verdict + digit-collapsed, reflection-neutralized
 * detail hash, or exit status); the first input reaching each anomalous key is `ddmin`-compacted to the shortest
 * input that still reaches exactly that key, over the same persistent container session.
 *
 * Zero built-in input tables: every byte sent comes from the caller grammar. Never throws on target misbehaviour:
 * protocol violations, engine failures and aborts halt cleanly with a typed reason.
 */
import { randomBytes } from 'node:crypto'
import { createInterface } from 'node:readline'
import type { TeardownHost } from '../../core/fx/run-scope.ts'
import { runEngineArgv, spawnEngineArgv } from '../../runtime/lab/container-engine-runner.ts'
import { assertSandboxRuleArgv } from '../../runtime/lab/sandbox-rule.ts'
import {
  UNIT_HARNESS_CONTAINER_CPUS,
  UNIT_HARNESS_CONTAINER_MEMORY_BYTES,
  UNIT_HARNESS_CONTAINER_PIDS,
  UNIT_HARNESS_CONTAINER_WALL_MS,
} from '../../run-safety-budgets.ts'
import { ddmin, type DdminTestOutcome } from './ddmin-compactor.ts'
import {
  collapseDigits,
  compileGrammar,
  createSeededRng,
  derivationText,
  derive,
  mutate,
  neutralizeReflection,
  shortHash,
  type CfgGrammar,
  type DerivationNode,
  type GrammarRejection,
} from './slot-grammar-fuzzer.ts'

// ── Sandbox argv ─────────────────────────────────────────────────────────────────────────────────────────────────

/** Non-root POSIX `nobody:nogroup`: independent of the host user, so the harness never inherits host file ownership. */
const UNPRIVILEGED_USER = '65534:65534'

export type UnitHarnessMount =
  | { readonly kind: 'none' }
  /** Read-only bind of the harness source directory (`source` absolute on the host) at `target` in the container. */
  | { readonly kind: 'bind_readonly'; readonly source: string; readonly target: string }

export interface UnitHarnessTarget {
  /** Locally present image (`--pull never`: the host never fetches it). */
  readonly image: string
  /** Harness command inside the container (speaks the NDJSON protocol above on stdin / stdout). */
  readonly command: readonly string[]
  readonly mount: UnitHarnessMount
}

export type UnitHarnessArgv =
  | { readonly kind: 'ok'; readonly argv: readonly string[] }
  | { readonly kind: 'rejected'; readonly message: string }

/** Engine `run` argv for one harness container, admitted by `assertSandboxRuleArgv(argv, 'lab')` or rejected. */
export function buildUnitHarnessArgv(
  target: UnitHarnessTarget,
  containerName: string,
): UnitHarnessArgv {
  const memory = `${UNIT_HARNESS_CONTAINER_MEMORY_BYTES / (1024 * 1024)}m`
  const mount: string[] = []
  switch (target.mount.kind) {
    case 'none':
      break
    case 'bind_readonly':
      mount.push(
        '--mount',
        `type=bind,source=${target.mount.source},target=${target.mount.target},readonly`,
      )
      break
    default: {
      const never: never = target.mount
      throw new Error(`unit-micro-harness: unhandled mount ${JSON.stringify(never)}`)
    }
  }
  const argv = [
    'run',
    '--rm',
    '--interactive',
    '--name',
    containerName,
    '--pull',
    'never',
    '--network',
    'none',
    '--read-only',
    '--memory',
    memory,
    '--memory-swap',
    memory,
    '--cpus',
    String(UNIT_HARNESS_CONTAINER_CPUS),
    '--pids-limit',
    String(UNIT_HARNESS_CONTAINER_PIDS),
    '--user',
    UNPRIVILEGED_USER,
    '--cap-drop=ALL',
    '--security-opt=no-new-privileges',
    ...mount,
    target.image,
    ...target.command,
  ]
  try {
    assertSandboxRuleArgv(argv, 'lab')
  } catch (err) {
    if (err instanceof Error && err.name === 'SandboxRuleViolation')
      return { kind: 'rejected', message: err.message }
    throw err
  }
  return { kind: 'ok', argv }
}

// ── Process channel port ─────────────────────────────────────────────────────────────────────────────────────────

export type UnitExit =
  | { readonly kind: 'code'; readonly code: number }
  | { readonly kind: 'signal'; readonly signal: string }
  | { readonly kind: 'spawn_error'; readonly message: string }

/** One running harness container as seen over stdio. */
export interface UnitChannel {
  readonly write: (chunk: string) => void
  /** Stdout lines; ends when the process closes stdout. */
  readonly lines: AsyncIterator<string>
  readonly exited: Promise<UnitExit>
  /** Force-stop and remove the container; idempotent (every call returns the same settlement). */
  readonly kill: () => Promise<void>
}

export interface UnitHarnessPorts {
  readonly open: (spawnSpec: {
    readonly argv: readonly string[]
    readonly containerName: string
  }) => UnitChannel
  readonly sleep: (ms: number, signal: AbortSignal) => Promise<void>
  readonly now: () => number
}

/**
 * Production channel through the one admitted engine path (`spawnEngineArgv`, role `lab`: SANDBOX-RULE re-check,
 * local Docker Unix socket only, process group reaped by `host`). `kill` force-removes the container by name, then
 * closes our pipe ends and SIGKILLs the engine client's process group (an attached client cannot forward SIGKILL, so
 * killing the client alone could orphan a hung container).
 */
export function engineUnitChannel(
  host: TeardownHost,
  env: NodeJS.ProcessEnv,
): UnitHarnessPorts['open'] {
  return ({ argv, containerName }) => {
    const { child, killGroup } = spawnEngineArgv(host, argv, 'lab', env)
    const { stdin, stdout, stderr } = child
    if (stdin === null || stdout === null || stderr === null)
      throw new Error('unit-micro-harness: engine child spawned without piped stdio')
    // Engine / harness diagnostics stay visible to the operator (draining also keeps a chatty harness from blocking).
    stderr.on('data', (chunk: Buffer) => process.stderr.write(chunk))
    const exited = new Promise<UnitExit>(resolve => {
      child.once('error', err => resolve({ kind: 'spawn_error', message: err.message }))
      child.once('close', (code, signal) =>
        resolve(signal !== null ? { kind: 'signal', signal } : { kind: 'code', code: code ?? -1 }),
      )
    })
    // A write after the harness died raises EPIPE here; that death is reported through `exited` (crash / halt).
    stdin.on('error', () => undefined)
    let killing: Promise<void> | null = null
    return {
      write: chunk => {
        if (stdin.writable) stdin.write(chunk)
      },
      lines: createInterface({ input: stdout, crlfDelay: Infinity })[Symbol.asyncIterator](),
      exited,
      kill: () =>
        (killing ??= (async () => {
          // Remove first, while the container still runs: closing stdin first would let the harness exit and
          // start the daemon's own `--rm` removal, racing ours.
          await forceRemoveContainer(containerName, env)
          stdin.destroy()
          stdout.destroy()
          await killGroup('SIGKILL')
        })()),
    }
  }
}

/**
 * `rm --force` by name. A harness exiting on its own at the same instant starts the daemon's `--rm` auto-removal,
 * which races ours; a failed `rm` therefore only stands when the container still exists outside the daemon's reaping
 * states `removing` / `dead` (no process left), read back through `ps --format {{.State}}`, never from error text.
 */
async function forceRemoveContainer(containerName: string, env: NodeJS.ProcessEnv): Promise<void> {
  try {
    await runEngineArgv(['rm', '--force', containerName], undefined, 'lab', env)
  } catch (rmErr) {
    const listArgv = [
      'ps',
      '--all',
      '--filter',
      `name=^/${containerName}$`,
      '--format',
      '{{.State}}',
    ]
    const states = (await runEngineArgv(listArgv, undefined, 'lab', env))
      .split('\n')
      .map(line => line.trim())
      .filter(line => line !== '')
    if (states.some(state => state !== 'removing' && state !== 'dead')) throw rmErr
  }
}

// ── Session ──────────────────────────────────────────────────────────────────────────────────────────────────────

export type UnitInputOutcome =
  | { readonly kind: 'answered'; readonly verdict: 'holds' | 'violated'; readonly detail: string }
  | { readonly kind: 'crashed'; readonly exit: UnitExit }
  /** A fresh container answered nothing for this input before its wall cap. */
  | { readonly kind: 'stalled' }

export type UnitHaltReason =
  | { readonly kind: 'aborted' }
  | { readonly kind: 'sandbox_rejected'; readonly message: string }
  /** The engine refused to launch (endpoint / grammar re-check in the production channel). */
  | { readonly kind: 'engine_unavailable'; readonly message: string }
  /** The container never printed `{"ready":true}` within its wall cap. */
  | { readonly kind: 'harness_unresponsive' }
  | { readonly kind: 'harness_exited_before_ready'; readonly exit: UnitExit }
  | { readonly kind: 'protocol_error'; readonly message: string }

type EvaluateResult =
  | { readonly kind: 'ok'; readonly outcomes: readonly UnitInputOutcome[] }
  | {
      readonly kind: 'halted'
      readonly outcomes: readonly UnitInputOutcome[]
      readonly reason: UnitHaltReason
    }

type ReadEvent =
  | { readonly kind: 'line'; readonly text: string }
  | { readonly kind: 'eof' }
  | { readonly kind: 'wall_cap' }
  | { readonly kind: 'aborted' }

interface LiveContainer {
  readonly channel: UnitChannel
  readonly wallCap: Promise<'wall_cap'>
  readonly stopWallTimer: AbortController
  pendingLine: Promise<IteratorResult<string>> | null
  nextId: number
  answered: number
}

function parseLine(text: string): unknown {
  try {
    return JSON.parse(text)
  } catch (err) {
    if (err instanceof SyntaxError) return undefined
    throw err
  }
}

function abortPromise(signal: AbortSignal): Promise<'aborted'> {
  return new Promise(resolve => {
    if (signal.aborted) resolve('aborted')
    else signal.addEventListener('abort', () => resolve('aborted'), { once: true })
  })
}

/** Persistent, self-respawning harness container session shared by exploration and ddmin compaction. */
class HarnessSession {
  readonly telemetry = { spawns: 0, wallCapRespawns: 0, crashes: 0, stalls: 0 }
  private live: LiveContainer | null = null
  /** First halt latches: later evaluations (ddmin included) return it without respawning a container. */
  private latched: UnitHaltReason | null = null
  private readonly aborted: Promise<'aborted'>

  private readonly target: UnitHarnessTarget
  private readonly ports: UnitHarnessPorts
  private readonly signal: AbortSignal

  constructor(target: UnitHarnessTarget, ports: UnitHarnessPorts, signal: AbortSignal) {
    this.target = target
    this.ports = ports
    this.signal = signal
    this.aborted = abortPromise(signal)
  }

  async close(): Promise<void> {
    const c = this.live
    if (c === null) return
    this.live = null
    c.stopWallTimer.abort()
    await c.channel.kill()
  }

  private async read(c: LiveContainer): Promise<ReadEvent> {
    c.pendingLine ??= c.channel.lines.next()
    // The cap and abort come first: once either settles it wins over already-buffered answer lines.
    const winner = await Promise.race([c.wallCap, this.aborted, c.pendingLine])
    if (winner === 'aborted') return { kind: 'aborted' }
    if (winner === 'wall_cap') return { kind: 'wall_cap' }
    c.pendingLine = null
    return winner.done === true ? { kind: 'eof' } : { kind: 'line', text: winner.value }
  }

  private async spawnReady(): Promise<LiveContainer | UnitHaltReason> {
    const containerName = `kovo-unit-${randomBytes(8).toString('hex')}`
    const built = buildUnitHarnessArgv(this.target, containerName)
    if (built.kind === 'rejected') return { kind: 'sandbox_rejected', message: built.message }
    this.telemetry.spawns += 1
    let channel: UnitChannel
    try {
      channel = this.ports.open({ argv: built.argv, containerName })
    } catch (err) {
      return {
        kind: 'engine_unavailable',
        message: err instanceof Error ? err.message : String(err),
      }
    }
    const stopWallTimer = new AbortController()
    // A stopped timer never settles: the container it guarded is already disposed and no longer read.
    const never = new Promise<'wall_cap'>(() => undefined)
    const wallCap = this.ports.sleep(UNIT_HARNESS_CONTAINER_WALL_MS, stopWallTimer.signal).then(
      () => (stopWallTimer.signal.aborted ? never : ('wall_cap' as const)),
      (err: unknown) => {
        if (stopWallTimer.signal.aborted) return never
        throw err
      },
    )
    const c: LiveContainer = {
      channel,
      wallCap,
      stopWallTimer,
      pendingLine: null,
      nextId: 0,
      answered: 0,
    }
    const first = await this.read(c)
    const dispose = async (): Promise<void> => {
      stopWallTimer.abort()
      await channel.kill()
    }
    switch (first.kind) {
      case 'line': {
        const parsed = parseLine(first.text)
        if (
          typeof parsed === 'object' &&
          parsed !== null &&
          (parsed as { ready?: unknown }).ready === true
        )
          return c
        await dispose()
        return {
          kind: 'protocol_error',
          message: `expected {"ready":true} as the first line, got ${JSON.stringify(first.text)}`,
        }
      }
      case 'eof': {
        const exit = await channel.exited
        await dispose()
        return { kind: 'harness_exited_before_ready', exit }
      }
      case 'wall_cap':
        await dispose()
        return { kind: 'harness_unresponsive' }
      case 'aborted':
        await dispose()
        return { kind: 'aborted' }
      default: {
        const never: never = first
        throw new Error(`unit-micro-harness: unhandled read ${JSON.stringify(never)}`)
      }
    }
  }

  /** Evaluate `inputs` in order, pipelined over the live container, respawning on crash / wall cap. */
  async evaluate(inputs: readonly string[]): Promise<EvaluateResult> {
    const outcomes: UnitInputOutcome[] = []
    const halt = async (reason: UnitHaltReason): Promise<EvaluateResult> => {
      this.latched = reason
      await this.close()
      return { kind: 'halted', outcomes, reason }
    }
    if (this.latched !== null) return { kind: 'halted', outcomes, reason: this.latched }
    let i = 0
    while (i < inputs.length) {
      if (this.signal.aborted) return await halt({ kind: 'aborted' })
      if (this.live === null) {
        const spawned = await this.spawnReady()
        if ('channel' in spawned) this.live = spawned
        else return await halt(spawned)
      }
      const c = this.live
      const firstId = c.nextId
      let chunk = ''
      for (let j = i; j < inputs.length; j += 1)
        chunk += `${JSON.stringify({ id: c.nextId++, input: inputs[j] })}\n`
      c.channel.write(chunk)
      for (let expected = firstId; expected < c.nextId; expected += 1) {
        const event = await this.read(c)
        if (event.kind === 'line') {
          const parsed = parseLine(event.text) as
            | { id?: unknown; verdict?: unknown; detail?: unknown }
            | undefined
          const verdict = parsed?.verdict
          const detail = parsed?.detail ?? ''
          if (
            typeof parsed !== 'object' ||
            parsed === null ||
            parsed.id !== expected ||
            (verdict !== 'holds' && verdict !== 'violated') ||
            typeof detail !== 'string'
          ) {
            return await halt({
              kind: 'protocol_error',
              message: `expected {"id":${expected},"verdict":"holds"|"violated","detail"?:string}, got ${JSON.stringify(event.text)}`,
            })
          }
          outcomes.push({ kind: 'answered', verdict, detail })
          c.answered += 1
          i += 1
          continue
        }
        if (event.kind === 'aborted') return await halt({ kind: 'aborted' })
        // Read the real exit status before the kill (which would otherwise race it into a SIGKILL).
        const exit: UnitExit | null = event.kind === 'eof' ? await c.channel.exited : null
        this.live = null
        c.stopWallTimer.abort()
        await c.channel.kill()
        if (exit !== null) {
          if (exit.kind === 'code' && exit.code === 0) {
            return await halt({
              kind: 'protocol_error',
              message: `harness exited 0 with ${c.nextId - expected} unanswered input(s)`,
            })
          }
          outcomes.push({ kind: 'crashed', exit })
          this.telemetry.crashes += 1
          i += 1
        } else if (c.answered === 0) {
          outcomes.push({ kind: 'stalled' })
          this.telemetry.stalls += 1
          i += 1
        } else {
          this.telemetry.wallCapRespawns += 1
        }
        break
      }
    }
    return { kind: 'ok', outcomes }
  }
}

// ── Fuzzing ──────────────────────────────────────────────────────────────────────────────────────────────────────

/** Structural outcome key: verdict + neutralized detail hash, exit status, or `stalled`. */
export function unitOutcomeKey(outcome: UnitInputOutcome, input: string): string {
  switch (outcome.kind) {
    case 'answered':
      return `${outcome.verdict}:${shortHash(collapseDigits(neutralizeReflection(outcome.detail, input)))}`
    case 'crashed': {
      const exit = outcome.exit
      switch (exit.kind) {
        case 'code':
          return `crashed:code:${exit.code}`
        case 'signal':
          return `crashed:signal:${exit.signal}`
        case 'spawn_error':
          return 'crashed:spawn_error'
        default: {
          const never: never = exit
          throw new Error(`unit-micro-harness: unhandled exit ${JSON.stringify(never)}`)
        }
      }
    }
    case 'stalled':
      return 'stalled'
    default: {
      const never: never = outcome
      throw new Error(`unit-micro-harness: unhandled outcome ${JSON.stringify(never)}`)
    }
  }
}

const isAnomaly = (o: UnitInputOutcome): boolean =>
  !(o.kind === 'answered' && o.verdict === 'holds')

export interface FuzzUnitRequest {
  readonly target: UnitHarnessTarget
  readonly grammar: CfgGrammar
  readonly seed: number
  /**
   * Operator budgets. `inputs`: exploration units — one per evaluated input and one per derivation repeating an
   * already-evaluated input (so a finite language terminates). `compactEvaluations`: inputs evaluated by every
   * counterexample's ddmin compaction together.
   */
  readonly budget: {
    readonly inputs: number
    readonly compactEvaluations: number
    readonly maxDerivationDepth: number
  }
  readonly signal: AbortSignal
}

export type UnitCompaction =
  | { readonly kind: 'minimal'; readonly input: string; readonly evaluations: number }
  | { readonly kind: 'budget_exhausted'; readonly input: string; readonly evaluations: number }
  | {
      readonly kind: 'halted'
      readonly input: string
      readonly evaluations: number
      readonly reason: UnitHaltReason
    }

export interface UnitCounterexample {
  readonly key: string
  readonly outcome: UnitInputOutcome
  /** The derived input that first reached this key. */
  readonly derived: string
  readonly compaction: UnitCompaction
}

export interface FuzzUnitTelemetry {
  readonly evaluated: number
  readonly derivations: number
  readonly duplicateDerivations: number
  readonly distinctOutcomeKeys: number
  readonly spawns: number
  readonly wallCapRespawns: number
  readonly crashes: number
  readonly stalls: number
  readonly explorationMs: number
  readonly inputsPerSecond: number
}

export type FuzzUnitResult =
  | {
      readonly kind: 'rejected'
      readonly reason:
        | { readonly kind: 'grammar'; readonly reason: GrammarRejection }
        | { readonly kind: 'sandbox'; readonly message: string }
    }
  | {
      readonly kind: 'fuzzed'
      readonly outcome:
        | { readonly kind: 'budget_spent' }
        | { readonly kind: 'halted'; readonly reason: UnitHaltReason }
      readonly counterexamples: readonly UnitCounterexample[]
      readonly telemetry: FuzzUnitTelemetry
    }

/** Run one budgeted, seeded, air-gapped grammar fuzz of a stdio unit harness. */
export async function fuzzUnit(
  request: FuzzUnitRequest,
  ports: UnitHarnessPorts,
): Promise<FuzzUnitResult> {
  const compiled = compileGrammar(request.grammar, request.budget.maxDerivationDepth)
  if (compiled.kind === 'rejected')
    return { kind: 'rejected', reason: { kind: 'grammar', reason: compiled.reason } }
  const probe = buildUnitHarnessArgv(request.target, 'kovo-unit-probe')
  if (probe.kind === 'rejected')
    return { kind: 'rejected', reason: { kind: 'sandbox', message: probe.message } }
  const g = compiled.grammar
  const maxDepth = request.budget.maxDerivationDepth
  const rng = createSeededRng(request.seed)
  const session = new HarnessSession(request.target, ports, request.signal)
  try {
    const seen = new Set<string>()
    const tried = new Set<string>()
    const corpus: DerivationNode[] = []
    const discovered: {
      readonly key: string
      readonly outcome: UnitInputOutcome
      readonly derived: string
    }[] = []
    let remaining = request.budget.inputs
    let evaluated = 0
    let derivations = 0
    let duplicateDerivations = 0
    let outcome:
      | { readonly kind: 'budget_spent' }
      | { readonly kind: 'halted'; readonly reason: UnitHaltReason } = { kind: 'budget_spent' }
    const startedAt = ports.now()

    // Rounds double in size (1, 1, 2, 4, …) so early novelty feeds the mutation corpus while large rounds pipeline.
    while (remaining > 0) {
      const roundSize = Math.min(remaining, Math.max(1, evaluated))
      const round: { readonly node: DerivationNode; readonly text: string }[] = []
      while (round.length < roundSize && remaining > 0) {
        const node =
          corpus.length > 0 && rng.next() < 0.5
            ? mutate(g, corpus[Math.floor(rng.next() * corpus.length)]!, maxDepth, rng)
            : derive(g, g.start, maxDepth, rng)
        derivations += 1
        remaining -= 1
        const text = derivationText(node)
        if (tried.has(text)) {
          duplicateDerivations += 1
          continue
        }
        tried.add(text)
        round.push({ node, text })
      }
      const result = await session.evaluate(round.map(r => r.text))
      result.outcomes.forEach((o, idx) => {
        const { node, text } = round[idx]!
        const key = unitOutcomeKey(o, text)
        if (seen.has(key)) return
        seen.add(key)
        corpus.push(node)
        if (isAnomaly(o)) discovered.push({ key, outcome: o, derived: text })
      })
      evaluated += result.outcomes.length
      if (result.kind === 'halted') {
        outcome = { kind: 'halted', reason: result.reason }
        break
      }
    }
    const explorationMs = ports.now() - startedAt

    const compactBudget = { remaining: request.budget.compactEvaluations }
    const counterexamples: UnitCounterexample[] = []
    for (const witness of discovered) {
      const compaction = await compactCounterexample(witness, session, compactBudget)
      counterexamples.push({ ...witness, compaction })
    }
    return {
      kind: 'fuzzed',
      outcome,
      counterexamples,
      telemetry: {
        evaluated,
        derivations,
        duplicateDerivations,
        distinctOutcomeKeys: seen.size,
        ...session.telemetry,
        explorationMs,
        inputsPerSecond:
          explorationMs > 0 ? Math.round((evaluated * 1000) / explorationMs) : evaluated,
      },
    }
  } finally {
    await session.close()
  }
}

/** `ddmin` over the counterexample characters, preserving exactly its outcome key. */
async function compactCounterexample(
  witness: { readonly key: string; readonly derived: string },
  session: HarnessSession,
  budget: { remaining: number },
): Promise<UnitCompaction> {
  let evaluations = 0
  let exhausted = false
  let haltReason: UnitHaltReason | null = null
  const result = await ddmin<string>({
    items: [...witness.derived],
    key: c => c.join(''),
    test: async (candidate): Promise<DdminTestOutcome> => {
      if (budget.remaining <= 0) {
        exhausted = true
        return { kind: 'halt', reason: 'budget_exhausted' }
      }
      const text = candidate.join('')
      const evaluatedCandidate = await session.evaluate([text])
      if (evaluatedCandidate.kind === 'halted') {
        haltReason = evaluatedCandidate.reason
        return { kind: 'halt', reason: evaluatedCandidate.reason.kind }
      }
      budget.remaining -= 1
      evaluations += 1
      return unitOutcomeKey(evaluatedCandidate.outcomes[0]!, text) === witness.key
        ? { kind: 'reproduces' }
        : { kind: 'differs' }
    },
  })
  const input = result.items.join('')
  if (result.kind === 'minimal') return { kind: 'minimal', input, evaluations }
  if (haltReason !== null) return { kind: 'halted', input, evaluations, reason: haltReason }
  if (exhausted) return { kind: 'budget_exhausted', input, evaluations }
  throw new Error(`unit-micro-harness: ddmin halted without a recorded reason (${result.reason})`)
}

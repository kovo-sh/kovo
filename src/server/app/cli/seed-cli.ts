/**
 * c57 `kovo seed synthesize | apply | verify` (edge `E11` producer; dispatched by `scripts/cli.ts` at the W3 cutover).
 *
 *   - `synthesize`: boots a dirty sandboxed stack + `LabExternalServicesHost`, runs {@link synthesizeSeedRecipe}
 *     whose clean-room gate boots a fresh stack (fresh ext host, ephemeral apply key) per proposal and replays the
 *     recipe at `$0`; writes the secret-free `seed-recipe.json` (+ `SEEDING_NEEDS.md` only when declared).
 *   - `apply`: `$0` {@link runLabSeedGeneration} (apply -> verification triad -> atomic `0600` generation publish)
 *     against a fresh stack (`--replay`) or a running lab (`--origin`). Drift exits `2` with zero generation files.
 *   - `verify`: `$0` non-interfering {@link verifySeededState} of a running seeded target, rebuilt from the published
 *     generation (custody jars + manifest readback paths) and the apply key; principals must match the manifest.
 *
 * Docker boot, pin observation, and the model turn driver are injected ports ({@link SeedCliDeps}). Every stack and
 * ext host the CLI opens is closed in LIFO order before it reports; the summary carries the open/close counters and
 * the lingering count (must be 0). Cross-tenant reads are never probed here.
 * All scratch (ext-host state, sockets) lives in a sibling `.kovo-seed-work-*` dir removed on every exit path.
 */
import { createHash, randomBytes } from 'node:crypto'
import { chmod, copyFile, lstat, mkdir, mkdtemp, readFile, rm } from 'node:fs/promises'
import { dirname, join } from 'node:path'
import { z } from 'zod'
import { seedDrift, type SeedRecipe } from '../../../domain/seed-recipe.ts'
import { assertNever } from '../../../shared/run-status.ts'
import { isErr, mapResult, ok, type Result } from '../../core/fx/result.ts'
import { redactForExport } from '../../redact.ts'
import { resolveLabColdBootDiscoveryMs } from '../../run-safety-budgets.ts'
import {
  type LabExternalEndpoints,
  type LabExternalHostSeed,
  LabExternalServicesHost,
} from '../../runtime/lab/lab-external-host.ts'
import type { LabDbPlantStartupPort } from '../../runtime/lab/lab-db-plant-startup.ts'
import {
  type LabSeedGeneration,
  publishDbPlantedCanaries,
  readSeedManifest,
  runLabSeedGeneration,
} from '../../runtime/lab/lab-seed-orchestrator.ts'
import { createLabSocketDir, type LabSocketDirAccess } from '../../runtime/lab/lab-socket-dir.ts'
import {
  parseSeedRecipeText,
  type SeedApplyInput,
  type SeedApplyState,
  type SeedBrowserPort,
  type SeedContainerExecPort,
  type SeedDrift,
  type SeedRecipePin,
} from '../../runtime/lab/seed-apply.ts'
import { everyOk } from '../../runtime/lab/seed-apply-drift.ts'
import { mintRecipeParams } from '../../runtime/lab/seed-param-minter.ts'
import {
  type SeedCleanRoomPort,
  type SeedExplorePort,
  synthesizeSeedRecipe,
  type SeedSynthTurnDriver,
} from '../../runtime/lab/seed-synthesizer.ts'
import { verifySeededState } from '../../runtime/lab/seed-verify.ts'
import { loadApplyKey } from './seed-apply-key.ts'
import {
  formatSeedCliHelp,
  parseSeedCliArgs,
  type SeedCliArgs,
  type SeedCliTimeout,
  SeedCliUsageError,
  type SeedComposeTarget,
} from './seed-cli-args.ts'

// ------------------------------------------------------------------------------------------------ ports

/** Structured `container_exec` inside one lab service (only reached for `--allow-exec` services). */
export interface SeedLabExec {
  run(req: {
    service: string
    argv: readonly string[]
    signal: AbortSignal
  }): Promise<{ exitCode: number }>
}

/** One lab stack the CLI seeds. `dispose` stops every container / socket the port started (attach: detach only). */
export interface SeedLabStack {
  readonly baseOrigin: string
  /** `$ref(origin:<service>)` targets reachable from the host. */
  readonly origins: ReadonlyMap<string, string>
  readonly bootGenerationId: string
  readonly exec: SeedLabExec
  readonly browser: SeedBrowserPort
  /** Lab-startup DB plant (MATRIX-WIRE a): a running compose lab plants seeded personas' owned rows after publish. */
  readonly dbPlant: LabDbPlantStartupPort
  dispose(): Promise<void>
}

/** Boot-time recipe: `none` for the dirty exploratory stack, else the recipe's `boot.env` resolved at `t=0`. */
export type SeedLabBootRecipe =
  | { readonly kind: 'none' }
  | { readonly kind: 'recipe'; readonly recipeText: string; readonly applyKey: string }

/** Sandboxed lab lifecycle (rootless / cap-dropped containers per SANDBOX-RULE; owned by the lab runner). */
export interface SeedLabPort {
  /** Host-observed pin for the tree / compose / registry images (never trusted from the recipe). */
  observePin(req: { target: SeedComposeTarget; signal: AbortSignal }): Promise<SeedRecipePin>
  /** `discoveryTimeoutMs`: cold-boot HTTP endpoint discovery wait, sized from the operator timeout. A drift: the boot env. */
  bootFresh(req: {
    target: SeedComposeTarget
    recipe: SeedLabBootRecipe
    ext: LabExternalEndpoints
    discoveryTimeoutMs: number
    signal: AbortSignal
  }): Promise<Result<SeedLabStack, SeedDrift>>
  attach(req: {
    target: SeedComposeTarget
    origin: string
    ext: LabExternalEndpoints
    signal: AbortSignal
  }): Promise<SeedLabStack>
}

/** Live lab handles an exploratory synthesis step runs against. */
export type SeedExploreLab = Pick<
  SeedApplyInput,
  'baseOrigin' | 'origins' | 'extHost' | 'containerExec' | 'browser'
>

export type SeedSynthPort =
  | {
      readonly kind: 'available'
      readonly driver: SeedSynthTurnDriver
      explore(lab: SeedExploreLab): SeedExplorePort
    }
  | { readonly kind: 'unavailable'; readonly reason: string }

export interface SeedCliDeps {
  readonly lab: SeedLabPort
  readonly synth: SeedSynthPort
  readonly ext: {
    readonly seed: LabExternalHostSeed
    /** Short, DooD-shared base for the ext-host AF_UNIX socket dirs. */
    readonly socketBaseDir: string
    /** Socket access without `--compose-network` (a `--compose-network` stack is always `foreign_uid_peer`). */
    readonly socketAccess: LabSocketDirAccess
  }
  /** Operator abort signal (SIGINT / SIGTERM). */
  readonly signal: AbortSignal
  readonly nowMs: () => number
  readonly stdout: (line: string) => void
  readonly stderr: (line: string) => void
}

/** `0` ok, `1` usage / runtime error / synthesis without an accepted recipe, `2` typed `SEED_RECIPE_DRIFT`. */
export type SeedCliExit = 0 | 1 | 2

// ------------------------------------------------------------------------------------------------ lifecycle

type SeedCliLifecycleCounter =
  | 'seed.cli.stacks_booted'
  | 'seed.cli.stacks_disposed'
  | 'seed.cli.ext_hosts_opened'
  | 'seed.cli.ext_hosts_closed'

type Lifecycle = Record<SeedCliLifecycleCounter, number>

/** LIFO cleanup scope; `close` is idempotent and rethrows every cleanup failure. */
class CleanupScope {
  readonly #steps: Array<() => Promise<void>> = []
  #closed: Promise<void> | null = null

  defer(step: () => Promise<void>): void {
    if (this.#closed !== null) throw new Error('seed cli: cleanup scope already closed')
    this.#steps.push(step)
  }

  close(): Promise<void> {
    this.#closed ??= this.#run()
    return this.#closed
  }

  async #run(): Promise<void> {
    const errors: unknown[] = []
    for (const step of this.#steps.splice(0).reverse()) {
      try {
        await step()
      } catch (err) {
        errors.push(err)
      }
    }
    if (errors.length === 1) throw errors[0]
    if (errors.length > 1) throw new AggregateError(errors, 'seed cli: cleanup failed')
  }
}

interface OpenExtHost {
  readonly host: LabExternalServicesHost
  readonly statePath: string
  readonly endpoints: LabExternalEndpoints
}

/**
 * Socket access for the ext host of a stack on `target`: a `--compose-network` stack's sockets are dialed by the
 * `kovo-ext` container's non-root uid (search-only dir, `0666` sockets), otherwise the operator-configured access.
 */
function extSocketAccess(deps: SeedCliDeps, target: SeedComposeTarget): LabSocketDirAccess {
  return target.composeNetwork === null ? deps.ext.socketAccess : { kind: 'foreign_uid_peer' }
}

async function openExtHost(
  scope: CleanupScope,
  deps: SeedCliDeps,
  life: Lifecycle,
  workDir: string,
  name: string,
  target: SeedComposeTarget,
): Promise<OpenExtHost> {
  const sockets = createLabSocketDir({
    baseDir: deps.ext.socketBaseDir,
    access: extSocketAccess(deps, target),
  })
  scope.defer(async () => sockets.remove())
  const statePath = join(workDir, `${name}-ext-host-state.json`)
  const host = await LabExternalServicesHost.create(deps.ext.seed, {
    statePath,
    socketDir: sockets.dir,
    loopback: 'enabled',
    nowMs: deps.nowMs,
  })
  life['seed.cli.ext_hosts_opened'] += 1
  scope.defer(async () => {
    await host.close()
    life['seed.cli.ext_hosts_closed'] += 1
  })
  return { host, statePath, endpoints: await host.start() }
}

async function trackStack(
  scope: CleanupScope,
  life: Lifecycle,
  boot: () => Promise<Result<SeedLabStack, SeedDrift>>,
): Promise<Result<SeedLabStack, SeedDrift>> {
  const booted = await boot()
  if (isErr(booted)) return booted
  const stack = booted.value
  life['seed.cli.stacks_booted'] += 1
  scope.defer(async () => {
    await stack.dispose()
    life['seed.cli.stacks_disposed'] += 1
  })
  return booted
}

/** Sibling scratch dir of `outDir` (never inside a generation dir), removed on every exit path. */
async function openWorkDir(scope: CleanupScope, outDir: string): Promise<string> {
  await mkdir(dirname(outDir), { recursive: true, mode: 0o700 })
  const dir = await mkdtemp(join(dirname(outDir), '.kovo-seed-work-'))
  await chmod(dir, 0o700)
  scope.defer(() => rm(dir, { recursive: true, force: true }))
  return dir
}

function containerExecOf(stack: SeedLabStack, allowExec: readonly string[]): SeedContainerExecPort {
  if (allowExec.length === 0) return { kind: 'denied', reason: 'no --allow-exec service given' }
  return { kind: 'allowed', services: new Set(allowExec), run: req => stack.exec.run(req) }
}

/** Lab cold-boot discovery wait under the operator timeout (no `--timeout-sec`: the registered physical ceiling). */
function discoveryTimeoutOf(timeout: SeedCliTimeout): number {
  switch (timeout.kind) {
    case 'operator_signal_only':
      return resolveLabColdBootDiscoveryMs(null)
    case 'bounded':
      return resolveLabColdBootDiscoveryMs(timeout.sec * 1000)
    default:
      return assertNever(timeout, 'Unhandled seed CLI timeout')
  }
}

function boundedSignal(operator: AbortSignal, timeout: SeedCliTimeout): AbortSignal {
  switch (timeout.kind) {
    case 'operator_signal_only':
      return operator
    case 'bounded':
      return AbortSignal.any([operator, AbortSignal.timeout(timeout.sec * 1000)])
    default:
      return assertNever(timeout, 'Unhandled seed CLI timeout')
  }
}

// ------------------------------------------------------------------------------------------------ commands

interface CommandReport {
  readonly ok: boolean
  readonly headline: string
  readonly body: Readonly<Record<string, unknown>>
}

/** What a command reports, or the drift that ended it. */
type Ran = Promise<Result<CommandReport, SeedDrift>>

type Cmd<C extends SeedCliArgs['command']> = Extract<SeedCliArgs, { command: C }>

async function runSynthesize(
  args: Cmd<'synthesize'>,
  deps: SeedCliDeps,
  scope: CleanupScope,
  life: Lifecycle,
): Ran {
  if (deps.synth.kind === 'unavailable')
    throw new Error(`kovo seed synthesize needs a model profile: ${deps.synth.reason}`)
  const synth = deps.synth
  const { target, allowExec } = args
  const pin = await deps.lab.observePin({ target, signal: deps.signal })
  const workDir = await openWorkDir(scope, args.outDir)
  const dirtyExt = await openExtHost(scope, deps, life, workDir, 'explore', target)
  const discoveryTimeoutMs = resolveLabColdBootDiscoveryMs(args.timeoutSec * 1000)
  const explored = await trackStack(scope, life, () =>
    deps.lab.bootFresh({
      target,
      recipe: { kind: 'none' },
      ext: dirtyExt.endpoints,
      discoveryTimeoutMs,
      signal: deps.signal,
    }),
  )
  if (isErr(explored)) return explored
  const dirty = explored.value
  let rooms = 0
  const cleanRoom: SeedCleanRoomPort = {
    bootFresh: async ({ recipeText, signal }) => {
      const room = new CleanupScope()
      scope.defer(() => room.close())
      rooms += 1
      // The recipe is key-independent: each clean room mints from its own ephemeral apply key.
      const applyKey = randomBytes(32).toString('hex')
      const ext = await openExtHost(room, deps, life, workDir, `clean-${rooms}`, target)
      const booted = await trackStack(room, life, () =>
        deps.lab.bootFresh({
          target,
          recipe: { kind: 'recipe', recipeText, applyKey },
          ext: ext.endpoints,
          discoveryTimeoutMs,
          signal,
        }),
      )
      return mapResult(booted, stack => ({
        applyInput: {
          applyKey,
          observedPin: pin,
          baseOrigin: stack.baseOrigin,
          origins: stack.origins,
          extHost: ext.host,
          containerExec: containerExecOf(stack, allowExec),
          browser: stack.browser,
        },
        dispose: () => room.close(),
      }))
    },
  }
  const result = await synthesizeSeedRecipe({
    branchId: `seed-synth-${randomBytes(6).toString('hex')}`,
    driver: synth.driver,
    explore: synth.explore({
      baseOrigin: dirty.baseOrigin,
      origins: dirty.origins,
      extHost: dirtyExt.host,
      containerExec: containerExecOf(dirty, allowExec),
      browser: dirty.browser,
    }),
    cleanRoom,
    dossier: { pin, originNames: [...dirty.origins.keys()], brief: args.brief },
    sourceRoot: target.repo,
    outDir: args.outDir,
    governance: {
      budgetUsd: args.budgetUsd,
      timeoutSec: args.timeoutSec,
      signal: deps.signal,
      nowMs: deps.nowMs,
    },
  })
  const { outcome, stopReason } = result
  // Export redaction on top of the synthesizer's recorded-secret redaction (drift text quotes live responses).
  const lastDrift =
    result.lastDrift === null
      ? null
      : { ...result.lastDrift, message: redactForExport(result.lastDrift.message) }
  const driftNote =
    lastDrift === null
      ? ''
      : `; last drift ${lastDrift.stage}/${lastDrift.reason}: ${lastDrift.message}`
  return ok({
    ok: outcome.kind === 'accepted',
    headline:
      outcome.kind === 'accepted'
        ? `wrote ${outcome.recipePath} (clean-room replay verified, $${result.spendUsd.toFixed(4)})`
        : `no recipe accepted (${outcome.kind}: ${stopReason}, $${result.spendUsd.toFixed(4)}${driftNote})`,
    body: {
      outcome,
      stopReason,
      lastDrift,
      seedingNeedsPath: result.seedingNeedsPath,
      spendUsd: result.spendUsd,
      counters: result.counters,
      kvPrefix: result.kvPrefix,
    },
  })
}

async function runApply(
  args: Cmd<'apply'>,
  deps: SeedCliDeps,
  scope: CleanupScope,
  life: Lifecycle,
): Ran {
  const signal = boundedSignal(deps.signal, args.timeout)
  const applyKey = await loadApplyKey(args.applyKey)
  const recipeText = await readFile(args.recipe, 'utf8')
  const { apply } = args
  const observedPin = await deps.lab.observePin({ target: apply.target, signal })
  const workDir = await openWorkDir(scope, args.outDir)
  const ext = await openExtHost(scope, deps, life, workDir, 'apply', apply.target)
  const booted = await trackStack(scope, life, async () => {
    switch (apply.kind) {
      case 'replay':
        return deps.lab.bootFresh({
          target: apply.target,
          recipe: { kind: 'recipe', recipeText, applyKey },
          ext: ext.endpoints,
          discoveryTimeoutMs: discoveryTimeoutOf(args.timeout),
          signal,
        })
      case 'running':
        return ok(
          await deps.lab.attach({
            target: apply.target,
            origin: apply.origin,
            ext: ext.endpoints,
            signal,
          }),
        )
      default:
        return assertNever(apply, 'Unhandled seed apply target')
    }
  })
  if (isErr(booted)) return booted
  const stack = booted.value
  const seeded = await runLabSeedGeneration({
    recipeText,
    applyKey,
    observedPin,
    baseOrigin: stack.baseOrigin,
    origins: stack.origins,
    extHost: ext.host,
    containerExec: containerExecOf(stack, args.allowExec),
    browser: stack.browser,
    signal,
    bootGenerationId: stack.bootGenerationId,
    generationDir: args.outDir,
    extHostStatePath: ext.statePath,
    // Cross-tenant readback is host-only telemetry; the CLI never runs or reports it.
  })
  if (isErr(seeded)) return seeded
  const generation = seeded.value
  const { manifest } = generation
  const dbPlant = await plantGeneration(stack.dbPlant, generation, signal)
  return ok({
    ok: true,
    headline: `published ${generation.generationDir} (${manifest.personas.length} personas, $0 replay; db plant ${dbPlant.status})`,
    body: {
      mode: apply.kind,
      generationDir: generation.generationDir,
      bootGenerationId: manifest.bootGenerationId,
      recipeSha256: manifest.recipeSha256,
      personas: manifest.personas.map(p => ({ handle: p.handle, principalId: p.principalId })),
      counters: generation.counters,
      dbPlant,
    },
  })
}

type SeedDbPlantSummary =
  | {
      readonly status: 'planted'
      readonly markersPublished: number
      readonly rowsPlanted: number
      readonly rowsRefused: number
      readonly engines: readonly string[]
    }
  | { readonly status: 'skipped'; readonly reason: string; readonly detail: string }

/**
 * Plant the seeded personas' owned DB rows and merge the markers into the generation's custody file. Fail-open: a
 * stack without a plantable DB (or a plant / merge error) reports `skipped` and leaves the published generation as is.
 */
async function plantGeneration(
  port: LabDbPlantStartupPort,
  generation: LabSeedGeneration,
  signal: AbortSignal,
): Promise<SeedDbPlantSummary> {
  if (port.kind === 'unavailable')
    return { status: 'skipped', reason: 'unavailable', detail: port.reason }
  try {
    const outcome = await port.plant(generation.plantPersonas, signal)
    if (outcome.kind === 'skipped')
      return { status: 'skipped', reason: outcome.reason, detail: redactForExport(outcome.detail) }
    const markersPublished = await publishDbPlantedCanaries(
      generation.generationDir,
      generation.manifest.bootGenerationId,
      outcome,
    )
    return { status: 'planted', markersPublished, ...outcome.telemetry }
  } catch (err) {
    signal.throwIfAborted()
    return { status: 'skipped', reason: 'plant_error', detail: errText(err) }
  }
}

const recipeCanarySchema = z.object({ tenant: z.string(), slug: z.string(), canary: z.string() })

const custodySchema = z.object({
  bootGenerationId: z.string().min(1),
  recipeSha256: z.string(),
  personas: z.array(
    z.object({
      handle: z.string(),
      cookies: z.array(z.object({ name: z.string(), value: z.string() })),
      headers: z.record(z.string(), z.string()),
    }),
  ),
  // Lab-startup DB-planted markers are random per plant: only recipe-minted canaries replay from the apply key.
  canaries: z.array(
    z.union([
      z.object({ provenance: z.literal('db_plant'), ownerHandle: z.string(), canary: z.string() }),
      recipeCanarySchema,
    ]),
  ),
})

async function readCustody(
  path: string,
): Promise<Result<z.infer<typeof custodySchema>, SeedDrift>> {
  const stat = await lstat(path)
  if (!stat.isFile() || (stat.mode & 0o077) !== 0)
    return seedDrift(
      ...(['pin', 'GENERATION_MISMATCH', path] as const),
      'personas.json must be a 0600 regular file',
    )
  return ok(custodySchema.parse(JSON.parse(await readFile(path, 'utf8')) as unknown))
}

async function runVerify(args: Cmd<'verify'>, deps: SeedCliDeps, scope: CleanupScope): Ran {
  const signal = boundedSignal(deps.signal, args.timeout)
  const applyKey = await loadApplyKey(args.applyKey)
  const recipeText = await readFile(args.recipe, 'utf8')
  const parsed = parseSeedRecipeText(recipeText)
  if (isErr(parsed)) return parsed
  const recipe = parsed.value
  const recipeSha256 = createHash('sha256').update(recipeText).digest('hex')
  const held = await readCustody(join(args.outDir, 'personas.json'))
  if (isErr(held)) return held
  const custody = held.value
  if (custody.recipeSha256 !== recipeSha256)
    return seedDrift(
      'pin',
      'GENERATION_MISMATCH',
      '$personas.recipeSha256',
      'generation was seeded from another recipe',
    )
  const published = await readSeedManifest(args.outDir, custody.bootGenerationId)
  if (isErr(published)) return published
  const manifest = published.value
  const mint = mintRecipeParams(recipe, { applyKey, recipeSha256 })
  if (isErr(mint)) return mint
  const minted = mint.value
  const recipeCanaries = custody.canaries.filter(
    (c): c is z.infer<typeof recipeCanarySchema> => 'slug' in c,
  )
  for (const c of recipeCanaries)
    if (minted.get(`$ref(mint:canary:${c.tenant}:${c.slug})`) !== c.canary)
      return seedDrift(
        'canary_partition',
        'GENERATION_MISMATCH',
        '$personas.canaries',
        'apply key does not reproduce the canaries',
      )

  const custodyOf = new Map(custody.personas.map(p => [p.handle, p]))
  const pathOf = new Map(manifest.objects.map(o => [o.slug, o.readback.path]))
  const lookup = <V>(
    map: ReadonlyMap<string, V>,
    key: string,
    path: string,
  ): Result<V, SeedDrift> => {
    const value = map.get(key)
    return value === undefined
      ? seedDrift(
          'pin',
          'GENERATION_MISMATCH',
          path,
          'recipe entry absent from the published generation',
        )
      : ok(value)
  }
  // Published readback paths and resolved persona headers stand in for the apply-time captures.
  const personas = everyOk(recipe.personas, (p, i) =>
    mapResult(lookup(custodyOf, p.handle, `$.personas[${i}]`), ({ headers }) => ({
      ...p,
      extraHeaders: headers,
    })),
  )
  if (isErr(personas)) return personas
  const objects = everyOk(recipe.objects, (o, i) =>
    mapResult(lookup(pathOf, o.slug, `$.objects[${i}]`), path => ({
      ...o,
      readback: { ...o.readback, path },
    })),
  )
  if (isErr(objects)) return objects
  const seeded: SeedRecipe = { ...recipe, personas: personas.value, objects: objects.value }
  const workDir = await openWorkDir(scope, args.outDir)
  const statePath = join(workDir, 'ext-host-state.json')
  await copyFile(join(args.outDir, 'ext-host-state.json'), statePath)
  await chmod(statePath, 0o600)
  const extHost = await LabExternalServicesHost.load({
    statePath,
    socketDir: workDir,
    loopback: 'disabled',
    nowMs: deps.nowMs,
  })
  scope.defer(() => extHost.close())
  const jars = new Map<string | null, Map<string, string>>(
    custody.personas.map(p => [p.handle, new Map(p.cookies.map(c => [c.name, c.value]))]),
  )
  const state: SeedApplyState = {
    recipe: seeded,
    recipeSha256,
    minted,
    captures: new Map(),
    extCaptures: new Map(),
    smtpLinks: new Map(),
    jars,
    // Custody headers (rebound as `extraHeaders` above) already carry every learned persona header carrier.
    headerJars: new Map(),
    baseOrigin: args.origin,
    origins: new Map(),
    allowedOrigins: new Set([args.origin]),
    extHost,
    signal,
    counters: {
      'seed.apply.private_canaries_minted': 0,
      'seed.apply.llm_calls': 0,
      'seed.apply.steps_executed': 0,
    },
  }
  const verified = await verifySeededState(state)
  if (isErr(verified)) return verified
  const report = verified.value
  for (const [i, p] of manifest.personas.entries())
    if (report.principals.get(p.handle) !== p.principalId)
      return seedDrift(
        'whoami',
        'GENERATION_MISMATCH',
        `$manifest.personas[${i}]`,
        'whoami principal differs from the seed',
      )
  const c = report.counters
  return ok({
    ok: true,
    headline: `verified ${args.outDir} (${c['seed.verify.whoami_distinct_ok']} distinct whoami, ${c['seed.verify.owner_readback_ok']} owner readbacks, ${c['seed.verify.shared_audience_ok']} shared audiences)`,
    body: {
      generationDir: args.outDir,
      bootGenerationId: manifest.bootGenerationId,
      checks: {
        whoamiDistinct: 'pass',
        ownerReadback: 'pass',
        sharedAudience: 'pass',
      },
      counters: c,
    },
  })
}

function runCommand(
  args: SeedCliArgs,
  deps: SeedCliDeps,
  scope: CleanupScope,
  life: Lifecycle,
): Ran {
  switch (args.command) {
    case 'synthesize':
      return runSynthesize(args, deps, scope, life)
    case 'apply':
      return runApply(args, deps, scope, life)
    case 'verify':
      return runVerify(args, deps, scope)
    default:
      return assertNever(args, 'Unhandled seed CLI command')
  }
}

// ------------------------------------------------------------------------------------------------ entry

const errText = (err: unknown): string =>
  redactForExport(err instanceof Error ? err.message : String(err))

interface CommandFailure {
  readonly exit: 1 | 2
  readonly body: Readonly<Record<string, unknown>>
}

const driftFailure = ({ stage, reason, path, detail }: SeedDrift): CommandFailure => ({
  exit: 2,
  body: { code: 'SEED_RECIPE_DRIFT', stage, reason, path, message: redactForExport(detail) },
})

function failureOf(err: unknown): CommandFailure {
  const code = err instanceof SeedCliUsageError ? 'SEED_CLI_USAGE' : 'SEED_CLI_ERROR'
  return { exit: 1, body: { code, message: errText(err) } }
}

/** `kovo seed ...` entry (argv after `seed`). */
export async function runSeedCli(argv: readonly string[], deps: SeedCliDeps): Promise<SeedCliExit> {
  if (argv.length === 0 || argv[0] === '--help' || argv[0] === '-h' || argv[0] === 'help') {
    deps.stdout(formatSeedCliHelp())
    return 0
  }
  let args: SeedCliArgs
  try {
    args = parseSeedCliArgs(argv)
  } catch (err) {
    deps.stderr(`[kovo] ${errText(err)}`)
    return 1
  }
  const life: Lifecycle = {
    'seed.cli.stacks_booted': 0,
    'seed.cli.stacks_disposed': 0,
    'seed.cli.ext_hosts_opened': 0,
    'seed.cli.ext_hosts_closed': 0,
  }
  const scope = new CleanupScope()
  let ran: { readonly report: CommandReport } | { readonly failure: CommandFailure }
  try {
    const end = await runCommand(args, deps, scope, life)
    ran = isErr(end) ? { failure: driftFailure(end.error) } : { report: end.value }
  } catch (err) {
    ran = { failure: failureOf(err) }
  }
  const cleanup: unknown[] = []
  try {
    await scope.close()
  } catch (err) {
    if ('failure' in ran) cleanup.push(err)
    else ran = { failure: failureOf(err) }
  }
  const lifecycle = {
    ...life,
    lingering: {
      stacks: life['seed.cli.stacks_booted'] - life['seed.cli.stacks_disposed'],
      extHosts: life['seed.cli.ext_hosts_opened'] - life['seed.cli.ext_hosts_closed'],
    },
  }
  if ('report' in ran) {
    const { report } = ran
    const exit: SeedCliExit = report.ok ? 0 : 1
    if (args.json)
      deps.stdout(
        JSON.stringify({ ok: report.ok, command: args.command, ...report.body, lifecycle }),
      )
    else (report.ok ? deps.stdout : deps.stderr)(`[kovo] seed ${args.command}: ${report.headline}`)
    return exit
  }
  const { failure } = ran
  const error = {
    ...failure.body,
    ...(cleanup.length > 0 ? { cleanupErrors: cleanup.map(errText) } : {}),
  }
  if (args.json) deps.stdout(JSON.stringify({ ok: false, command: args.command, error, lifecycle }))
  else deps.stderr(`[kovo] seed ${args.command} failed: ${JSON.stringify(error)}`)
  return failure.exit
}

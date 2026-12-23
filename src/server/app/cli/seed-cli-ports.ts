/**
 * Production host ports for `kovo seed` (`SeedCliDeps`, assembled by {@link createSeedCliDeps} for `scripts/cli.ts`).
 *
 *   - `observePin`: the host-observed recipe pin, never trusted from the recipe: `baseTreeSha256` over the git-listed
 *     work tree (tracked + untracked-not-ignored paths, content-hashed as they are on disk), `composeSha256` over the
 *     compose file bytes, and `registryBaseImageDigests` for every compose `image:` from the local Docker image store
 *     (an image missing locally is pulled once before the digest is read; the lab boot itself never pulls).
 *   - `bootFresh`: a fresh sandboxed stack through the shared `LabRunner` (rootless / cap-dropped per SANDBOX-RULE)
 *     under a fresh boot generation id (the lab run id, stamped on every container as `dev.kovo.run`); the recipe's
 *     `boot.env` is the primary service's t=0 env (`$ref(origin:<service>)` resolved by the lab).
 *   - `attach`: a running loopback lab; its boot generation is read from the live Docker container publishing the
 *     origin's port ({@link observeSeedOriginBootGeneration}: container id + start time), the SAME reader the scan
 *     uses to admit a `--seed-manifest` against an external origin, so a restarted / recreated lab fails closed.
 *
 * `--compose-network` on `attach` bridges the ext host onto the operator's running stack: the real `kovo-ext` sidecar
 * joins the operator network (detached on dispose, never removed) and the ext host's `0666` sockets (its
 * `foreign_uid_peer` dir) are hard-linked into the sidecar's own read-only-mounted socket dir, so the sidecar dials the
 * SAME in-process listeners with no host relay. A fresh boot refuses `--compose-network`
 * (`SEED_COMPOSE_NETWORK_FRESH_BOOT`): its target containers live on the run's own lab network, where mocks on an
 * operator network would be unreachable. The lab port boots no browser (`unavailable`); {@link createSeedCliDeps} binds
 * every booted / attached stack to the sandboxed Chromium seed browser port over its origins (`seed-browser-port.ts`).
 *
 * `synthesize` drives the engine's shared live turn driver (`createV9TurnDriver`: provider failover, stall circuit,
 * frozen KV prefix) over the operator store's tactical profile pool, offering the synthesizer's own tool schemas, and
 * explores through `createSeedExploreSession` (the deterministic applier's step executor). Its spend lands on a
 * synthesis run row in that store, so the store's budget check and the synthesizer's operator budget agree.
 */
import { createHash, randomUUID } from 'node:crypto'
import { createReadStream } from 'node:fs'
import { link, lstat, readFile, readlink } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { basename, dirname, isAbsolute, join, relative, sep } from 'node:path'
import { z } from 'zod'
import { parseSeedRecipe } from '../../../domain/seed-recipe.ts'
import { assertNever } from '../../../shared/run-status.ts'
import { liveHostRuntime } from '../../core/fx/host-runtime.ts'
import type { CrownJewelAsset } from '../../engine/engine-types.ts'
import { createStallCreditedRunTimeHorizon } from '../../engine/coding-swarm/seam-contracts.ts'
import { assertRunLimit, checkRunLimit } from '../../engine/live-egress.ts'
import { isTextOnlySettle, readAssistantOutput } from '../../engine/live-transcript-writer.ts'
import type { V9LiveMetrics } from '../../engine/live-bootstrap.ts'
import { createV9TurnDriver } from '../../engine/live-turn-driver.ts'
import type { InvestigatorAction } from '../../engine/tools/index.ts'
import { LAB_PROXY_IMAGE_DEFAULT } from '../../lab-proxy.ts'
import type { LabExternalEndpoints } from '../../runtime/lab/lab-external-host.ts'
import { startLabExternalSidecar } from '../../runtime/lab/lab-external-sidecar.ts'
import {
  composeLabDbPlantPort,
  type LabDbPlantStartupPort,
} from '../../runtime/lab/lab-db-plant-startup.ts'
import { LAB_LABELS } from '../../runtime/lab/lab-proxy-spec.ts'
import { attestedBridgePeersOf, takeLabSensorsFile } from '../../runtime/lab/lab-sensors-handoff.ts'
import { parseLabCompose } from '../../runtime/lab/lab-runner-boot.ts'
import type { LabTargetHandle, StartLabTargetParams } from '../../runtime/lab/lab-runner-types.ts'
import { assertSandboxRuleArgv } from '../../runtime/lab/sandbox-rule.ts'
import {
  createSeedExploreSession,
  seedDrift,
  type SeedBrowserPort,
  type SeedRecipePin,
} from '../../runtime/lab/seed-apply.ts'
import {
  SEED_SYNTH_TOOL_SCHEMAS,
  type SeedSynthToolCall,
  type SeedSynthTurnDriver,
  type SeedSynthTurnRequest,
} from '../../runtime/lab/seed-synthesizer.ts'
import {
  privateModelProfiles,
  resolveProfilePoolForRole,
  type ResolvedModelProfile,
} from '../../runtime/llm/model-settings.ts'
import { type Store, store as operatorStore } from '../../store.ts'
import { spawnDisposable } from '../../runtime/disposable-handles.ts'
import type { ContainerSupervisor } from '../../runtime/sandbox/container-supervisor.ts'
import { dockerEnv } from '../../runtime/sandbox/worker-backend.ts'
import { CAPTURED_WIRE_VAULT_MAX_BYTES } from '../../run-safety-budgets.ts'
import type {
  SeedCliDeps,
  SeedLabExec,
  SeedLabPort,
  SeedLabStack,
  SeedSynthPort,
} from './seed-cli.ts'
import { type SeedComposeTarget, SeedCliUsageError } from './seed-cli-args.ts'
import { resolveSeedBrowserPort, SEED_BROWSER_HOST } from './seed-browser-port.ts'

/** The Docker CLI the seed lab port drives (production: the lab supervisor's runner + an exit-status spawn). */
export interface SeedDockerCli {
  /** stdout of `docker <args>`; a non-zero exit throws. */
  output(args: readonly string[], signal: AbortSignal): Promise<string>
  /**
   * Exit status of `docker <args>`, admitted by the SANDBOX-RULE `lab` grammar before anything spawns (stdio
   * discarded: exec output may carry seeded secrets).
   */
  status(args: readonly string[], signal: AbortSignal): Promise<number>
}

/** The container-supervisor surface the `--compose-network` `kovo-ext` sidecar needs (argv runner, owner labels, teardown). */
export type SeedSidecarSupervisor = Pick<
  ContainerSupervisor,
  'docker' | 'ownerExtraLabels' | 'teardownExternalSidecar'
>

/** The `LabRunner` surface the seed lab port needs: fresh boots and the shared container supervisor. */
export interface SeedLabRunner {
  startLabTarget(params: StartLabTargetParams): Promise<LabTargetHandle>
  readonly supervisor: SeedSidecarSupervisor
}

/** Lifetime of the tokens the lab's mock IdP issues during a `kovo seed` apply (fixture token clock, not a run cap). */
const SEED_LAB_MOCK_IDP_TOKEN_LIFETIME_MS = 3_600_000

/** A lab stack owns no browser; the CLI deps bind the Chromium seed browser port (see {@link createSeedCliDeps}). */
const SEED_BROWSER_UNAVAILABLE: SeedBrowserPort = {
  kind: 'unavailable',
  reason: 'the lab port boots no browser; the kovo seed CLI binds the seed browser port',
}

/** A fresh boot is torn down when `kovo seed apply` exits, so rows planted into it would never reach a scan. */
const SEED_FRESH_BOOT_DB_PLANT: LabDbPlantStartupPort = {
  kind: 'unavailable',
  reason:
    'a fresh-boot stack is disposed when kovo seed apply exits; plant a running lab (apply --origin)',
}

const COMPOSE_PROJECT_LABEL = 'com.docker.compose.project'
const COMPOSE_SERVICE_LABEL = 'com.docker.compose.service'
const IMAGE_DIGEST_RE = /^sha256:[0-9a-f]{64}$/
const LOOPBACK_HOSTS: Readonly<Record<string, true>> = {
  '127.0.0.1': true,
  localhost: true,
  '[::1]': true,
}

// ------------------------------------------------------------------------------------------------ host tools

interface HostToolResult {
  readonly code: number
  readonly stdout: Buffer
  readonly stderr: string
}

/** Run a host tool in its own process group; the group is reaped on exit and on abort. */
async function runHostTool(
  cmd: string,
  args: readonly string[],
  opts: { signal: AbortSignal; env?: NodeJS.ProcessEnv; capture: boolean },
): Promise<HostToolResult> {
  opts.signal.throwIfAborted()
  const teardown: Array<() => void | Promise<void>> = []
  const { child, killGroup } = spawnDisposable({ defer: step => teardown.push(step) }, cmd, args, {
    ...(opts.env ? { env: opts.env } : {}),
    stdio: ['ignore', opts.capture ? 'pipe' : 'ignore', opts.capture ? 'pipe' : 'ignore'],
  })
  // An abort-time kill failure resurfaces from the `finally` teardown below (it re-runs the same group kill).
  const onAbort = (): void => void killGroup('SIGTERM').catch(() => undefined)
  opts.signal.addEventListener('abort', onAbort, { once: true })
  const out: Buffer[] = []
  const err: Buffer[] = []
  child.stdout?.on('data', (chunk: Buffer) => out.push(chunk))
  child.stderr?.on('data', (chunk: Buffer) => err.push(chunk))
  try {
    const code = await new Promise<number>((resolveCode, reject) => {
      child.once('error', reject)
      child.once('close', (status, signal) => {
        if (opts.signal.aborted) reject(opts.signal.reason)
        else if (status === null) reject(new Error(`${cmd} terminated by ${signal ?? 'a signal'}`))
        else resolveCode(status)
      })
    })
    opts.signal.throwIfAborted()
    return { code, stdout: Buffer.concat(out), stderr: Buffer.concat(err).toString('utf8').trim() }
  } finally {
    opts.signal.removeEventListener('abort', onAbort)
    for (const step of teardown.splice(0)) await step()
  }
}

/**
 * Production Docker CLI: the lab supervisor's admitted runner for output, an own-group spawn for exit statuses whose
 * argv (every lab `container_exec`) passes the same default-deny `assertSandboxRuleArgv` grammar first.
 */
export function createSeedDockerCli(
  output: (args: string[], signal?: AbortSignal) => Promise<string>,
): SeedDockerCli {
  return {
    output: (args, signal) => output([...args], signal),
    status: async (args, signal) => {
      assertSandboxRuleArgv(args, 'lab')
      return (await runHostTool('docker', args, { signal, env: dockerEnv(), capture: false })).code
    },
  }
}

// ------------------------------------------------------------------------------------------------ pin

function composeRelativePath(target: SeedComposeTarget): string {
  const rel = relative(target.repo, target.composeFile)
  if (rel === '' || isAbsolute(rel) || rel === '..' || rel.startsWith(`..${sep}`))
    throw new SeedCliUsageError(
      `--compose-file must live under --repo (got ${target.composeFile}).`,
    )
  return rel
}

async function fileDigest(path: string): Promise<string> {
  const hash = createHash('sha256')
  for await (const chunk of createReadStream(path)) hash.update(chunk as Buffer)
  return hash.digest('hex')
}

/** One pin row per git-listed path: its on-disk kind and content digest (a listed-but-deleted path pins as absent). */
async function treeEntryDigest(repo: string, path: string): Promise<string> {
  const abs = join(repo, path)
  const stat = await lstat(abs).catch((err: NodeJS.ErrnoException) =>
    err.code === 'ENOENT' ? null : Promise.reject(err),
  )
  if (stat === null) return 'absent'
  if (stat.isSymbolicLink()) return `link:${await readlink(abs)}`
  if (stat.isFile()) return `file:${(stat.mode & 0o111) !== 0 ? 'x' : '-'}:${await fileDigest(abs)}`
  return 'dir' // a gitlink (submodule) checkout
}

/** sha256 over the git-listed work tree as it is on disk (tracked + untracked-not-ignored, sorted by path). */
export async function observeBaseTreeSha256(repo: string, signal: AbortSignal): Promise<string> {
  const listed = await runHostTool(
    'git',
    ['-C', repo, 'ls-files', '-z', '--cached', '--others', '--exclude-standard', '--deduplicate'],
    { signal, capture: true },
  )
  if (listed.code !== 0)
    throw new Error(
      `seed pin: --repo ${repo} is not a git work tree (git ls-files exit ${listed.code}: ${listed.stderr})`,
    )
  const paths = [
    ...new Set(
      listed.stdout
        .toString('utf8')
        .split('\0')
        .filter(p => p.length > 0),
    ),
  ].sort()
  const tree = createHash('sha256')
  for (const path of paths) {
    signal.throwIfAborted()
    tree.update(`${path}\0${await treeEntryDigest(repo, path)}\n`)
  }
  return tree.digest('hex')
}

const imageInspectSchema = z.tuple([z.array(z.string()).nullable(), z.string()])

/**
 * The local image's registry digest (sorted `RepoDigests`), else its content id. An image absent from the local store
 * is pulled once through the SANDBOX-RULE-admitted engine runner (the lab boot itself stays `--pull=never`) and then
 * re-inspected; a failed pull throws with both the inspect and pull errors.
 */
async function localImageDigest(
  docker: SeedDockerCli,
  image: string,
  signal: AbortSignal,
): Promise<string> {
  const inspect = ['image', 'inspect', '--format', '[{{json .RepoDigests}},{{json .Id}}]', image]
  let raw: string
  try {
    raw = await docker.output(inspect, signal)
  } catch (inspectErr) {
    signal.throwIfAborted()
    try {
      await docker.output(['pull', '--quiet', image], signal)
    } catch (pullErr) {
      const why = (err: unknown): string => (err instanceof Error ? err.message : String(err))
      throw new Error(
        `seed pin: image ${image} is not in the local store (${why(inspectErr)}) and pulling it failed: ${why(pullErr)}`,
        { cause: pullErr },
      )
    }
    raw = await docker.output(inspect, signal)
  }
  const [repoDigests, id] = imageInspectSchema.parse(JSON.parse(raw.trim()) as unknown)
  const registry = [...(repoDigests ?? [])]
    .sort()
    .map(ref => ref.slice(ref.lastIndexOf('@') + 1))
    .find(digest => IMAGE_DIGEST_RE.test(digest))
  const digest = registry ?? id
  if (!IMAGE_DIGEST_RE.test(digest))
    throw new Error(`seed pin: image ${image} has no sha256 digest`)
  return digest
}

async function observePin(
  docker: SeedDockerCli,
  target: SeedComposeTarget,
  signal: AbortSignal,
): Promise<SeedRecipePin> {
  const rel = composeRelativePath(target)
  const composeSha256 = createHash('sha256')
    .update(await readFile(target.composeFile))
    .digest('hex')
  const compose = await parseLabCompose(
    { runId: randomUUID(), environment: 'local-lab', repoDir: target.repo, signal },
    { dockerComposeFile: rel },
    {},
  )
  const images = [
    ...new Set(
      (compose?.services ?? []).flatMap(s => (s.normalized.image ? [s.normalized.image] : [])),
    ),
  ]
  const registryBaseImageDigests: Record<string, string> = {}
  for (const image of images.sort())
    registryBaseImageDigests[image] = await localImageDigest(docker, image, signal)
  return {
    baseTreeSha256: await observeBaseTreeSha256(target.repo, signal),
    composeSha256,
    registryBaseImageDigests,
  }
}

// ------------------------------------------------------------------------------------------------ stacks

type ContainerSelector =
  | { readonly kind: 'kovo_lab'; readonly runId: string }
  | { readonly kind: 'compose_project'; readonly project: string }

function selectorFilters(selector: ContainerSelector, service: string): string[] {
  switch (selector.kind) {
    case 'kovo_lab':
      return [
        '--filter',
        `label=${LAB_LABELS.run}=${selector.runId}`,
        '--filter',
        `label=${LAB_LABELS.service}=${service}`,
      ]
    case 'compose_project':
      return [
        '--filter',
        `label=${COMPOSE_PROJECT_LABEL}=${selector.project}`,
        '--filter',
        `label=${COMPOSE_SERVICE_LABEL}=${service}`,
      ]
    default:
      return assertNever(selector, 'Unhandled seed lab container selector')
  }
}

async function exactlyOneContainer(
  docker: SeedDockerCli,
  filters: readonly string[],
  what: string,
  signal: AbortSignal,
): Promise<string> {
  const ids = (await docker.output(['ps', '-q', '--no-trunc', ...filters], signal))
    .split('\n')
    .filter(Boolean)
  if (ids.length !== 1)
    throw new Error(`seed lab: ${what} matches ${ids.length} running containers (expected 1)`)
  return ids[0] ?? ''
}

/** Structured `docker exec` (argv, no shell) into the one running container of `service`. */
function labExec(docker: SeedDockerCli, selector: ContainerSelector | null): SeedLabExec {
  return {
    run: async ({ service, argv, signal }) => {
      if (selector === null)
        throw new Error(
          `seed lab: the attached origin is not a compose service; cannot exec into ${service}`,
        )
      const id = await exactlyOneContainer(
        docker,
        selectorFilters(selector, service),
        `service ${service}`,
        signal,
      )
      return { exitCode: await docker.status(['exec', id, ...argv], signal) }
    },
  }
}

function refuseFreshBootNetwork(target: SeedComposeTarget): void {
  if (target.composeNetwork !== null)
    throw new SeedCliUsageError(
      `SEED_COMPOSE_NETWORK_FRESH_BOOT: --compose-network ${target.composeNetwork} bridges the lab mocks onto a running ` +
        "operator stack (apply --origin); a fresh boot's containers run on its own lab network, never on that one.",
    )
}

/** Runs every step in order (all of them); `prior` failures lead. Throws the one failure, else an AggregateError. */
async function runSteps(
  steps: ReadonlyArray<() => Promise<void>>,
  prior: readonly unknown[],
): Promise<void> {
  const errors = [...prior]
  for (const step of steps) {
    try {
      await step()
    } catch (err) {
      errors.push(err)
    }
  }
  if (errors.length === 1) throw errors[0]
  if (errors.length > 1) throw new AggregateError(errors, 'seed lab: teardown failed')
}

/**
 * Bridge the ext host onto an operator network: start the real `kovo-ext` sidecar there (`owned: false`: detached on
 * teardown, never removed) under the supervisor's owner labels, then hard-link the ext host's sockets into the
 * sidecar's own socket dir (same DooD-shared base, so same filesystem). A link names the SAME `0666` socket inode, so
 * the sidecar's uid dials the in-process listeners directly. Returns the teardown: detach + remove the sidecar and its
 * dir (links included); the ext host keeps, and later removes, its own socket paths.
 */
async function bridgeExtOntoNetwork(
  supervisor: SeedSidecarSupervisor,
  input: { network: string; ext: LabExternalEndpoints; runId: string; signal: AbortSignal },
): Promise<() => Promise<void>> {
  const sockets = [input.ext.oidc, input.ext.smtp, input.ext.http].map(e => e.socketPath)
  const extDir = dirname(input.ext.oidc.socketPath)
  if (sockets.some(path => dirname(path) !== extDir))
    throw new Error('seed lab: the ext host sockets must share one socket dir to bridge them')
  const sidecar = await startLabExternalSidecar(supervisor.docker, {
    runId: input.runId,
    network: { name: input.network, owned: false },
    socketBaseDir: dirname(extDir),
    image: LAB_PROXY_IMAGE_DEFAULT,
    ownerLabels: supervisor.ownerExtraLabels(),
    signal: input.signal,
  })
  const teardown = async (): Promise<void> => {
    const out = await supervisor.teardownExternalSidecar(input.runId, sidecar, undefined)
    if (out.container === 'retained' || out.socketDirLeft)
      throw new Error(
        `seed lab: kovo-ext sidecar ${sidecar.containerName} teardown left ` +
          (out.container === 'retained' ? 'its container' : `socket dir ${sidecar.socketDir}`),
      )
  }
  try {
    for (const path of sockets) await link(path, join(sidecar.socketDir, basename(path)))
  } catch (err) {
    await runSteps([teardown], [err])
  }
  return teardown
}

function recipeBootEnv(recipeText: string): Record<string, string> {
  let raw: unknown
  try {
    raw = JSON.parse(recipeText) as unknown
  } catch {
    throw seedDrift('pin', 'RECIPE_JSON_INVALID', '$', 'seed-recipe.json is not valid JSON')
  }
  return { ...parseSeedRecipe(raw).boot.env }
}

const inspectSchema = z.tuple([
  z.string().min(1),
  z.string().min(1),
  z.record(z.string(), z.string()).nullable(),
])

/** Live boot generation of a loopback origin: the one Docker container publishing its port (id + start time). */
export interface SeedOriginBoot {
  readonly bootGenerationId: string
  readonly composeProject: string | null
  readonly composeService: string | null
}

/**
 * Read the live boot generation of a running loopback lab origin from Docker (never from a published generation):
 * exactly one running container must publish the origin's port; its id + `StartedAt` name the boot, so a restart or a
 * recreate yields a new id. A non-loopback origin or an ambiguous / absent publisher fails closed.
 */
export async function observeSeedOriginBootGeneration(
  docker: SeedDockerCli,
  origin: string,
  signal: AbortSignal,
): Promise<SeedOriginBoot> {
  const url = new URL(origin)
  if (!Object.hasOwn(LOOPBACK_HOSTS, url.hostname))
    throw new Error(
      `SEED_LAB_BOOT_UNATTESTED: ${url.origin} is not a loopback lab origin; its boot generation cannot be observed.`,
    )
  const port = url.port || (url.protocol === 'https:' ? '443' : '80')
  const id = await exactlyOneContainer(
    docker,
    ['--filter', `publish=${port}`],
    `origin ${url.origin}`,
    signal,
  )
  const raw = await docker.output(
    ['inspect', '--format', '[{{json .Id}},{{json .State.StartedAt}},{{json .Config.Labels}}]', id],
    signal,
  )
  const [containerId, startedAt, labels] = inspectSchema.parse(JSON.parse(raw.trim()) as unknown)
  return {
    bootGenerationId: `docker-boot:${createHash('sha256').update(`${containerId}\0${startedAt}`).digest('hex')}`,
    composeProject: labels?.[COMPOSE_PROJECT_LABEL] ?? null,
    composeService: labels?.[COMPOSE_SERVICE_LABEL] ?? null,
  }
}

/** The production seed lab port over the shared `LabRunner` and the host Docker CLI. */
export function createSeedLabPort(input: {
  runner: SeedLabRunner
  docker: SeedDockerCli
  /** Operator env; its `KOVO_LAB_SENSORS_FILE` entry (the attached stack's attested sidecars) is consumed. */
  env: NodeJS.ProcessEnv
}): SeedLabPort {
  const { runner, docker } = input
  const sensorsFile = takeLabSensorsFile(input.env)
  return {
    observePin: ({ target, signal }) => observePin(docker, target, signal),
    bootFresh: async ({ target, recipe, discoveryTimeoutMs, signal }): Promise<SeedLabStack> => {
      refuseFreshBootNetwork(target)
      const env = recipe.kind === 'recipe' ? recipeBootEnv(recipe.recipeText) : {}
      const bootGenerationId = randomUUID()
      const handle = await runner.startLabTarget({
        runId: bootGenerationId,
        environment: 'local-lab',
        repoDir: target.repo,
        labConfig: {
          enabled: true,
          dockerComposeFile: composeRelativePath(target),
          env,
          healthTimeoutMs: discoveryTimeoutMs,
        },
        signal,
      })
      return {
        baseOrigin: handle.origin,
        // Host-reachable `$ref(origin:<service>)` targets: the primary (sidecar URLs live on the lab network only).
        origins: new Map(
          Object.entries(handle.baseUrls).filter(([, url]) => url === handle.origin),
        ),
        bootGenerationId,
        exec: labExec(docker, { kind: 'kovo_lab', runId: bootGenerationId }),
        browser: SEED_BROWSER_UNAVAILABLE,
        dbPlant: SEED_FRESH_BOOT_DB_PLANT,
        dispose: () => handle.stop(),
      }
    },
    attach: async ({ target, origin, ext, signal }): Promise<SeedLabStack> => {
      const boot = await observeSeedOriginBootGeneration(docker, origin, signal)
      const baseOrigin = new URL(origin).origin
      const bridgePeers = attestedBridgePeersOf(sensorsFile, baseOrigin)
      // Attached: the operator's lab keeps running; dispose only removes the sidecar this port started.
      const dispose =
        target.composeNetwork === null
          ? async (): Promise<void> => undefined
          : await bridgeExtOntoNetwork(runner.supervisor, {
              network: target.composeNetwork,
              ext,
              runId: boot.bootGenerationId,
              signal,
            })
      return {
        baseOrigin,
        origins: new Map([[boot.composeService ?? 'primary', baseOrigin]]),
        bootGenerationId: boot.bootGenerationId,
        exec: labExec(
          docker,
          boot.composeProject === null
            ? null
            : { kind: 'compose_project', project: boot.composeProject },
        ),
        browser: SEED_BROWSER_UNAVAILABLE,
        dbPlant: composeLabDbPlantPort(
          { run: (argv, s) => docker.output([...argv], s) },
          boot.composeProject,
          'docker',
          bridgePeers,
        ),
        dispose,
      }
    },
  }
}

// ------------------------------------------------------------------------------------------------ synthesize

/** What the production synthesize port drives: the store holding the model profiles and the synthesis spend run. */
export interface SeedSynthModelHost {
  /** Opened on the first model turn only (`apply` / `verify` never touch the model store). */
  readonly openStore: () => Store
  /** Every model profile the store holds (production: the operator's private profiles). */
  readonly profiles: (storage: Store) => readonly ResolvedModelProfile[]
  /** Operator abort (SIGINT / SIGTERM): stops every provider attempt. */
  readonly signal: AbortSignal
  /** The pin the host observed for the explored lab (production: the lab port's last `observePin`). */
  readonly observedPin: () => SeedRecipePin
}

interface SeedSynthSession {
  readonly driver: ReturnType<typeof createV9TurnDriver>
  readonly metrics: V9LiveMetrics
  readonly asset: CrownJewelAsset
}

/**
 * One synthesis run in the store (project seeded with the explored lab origin, run budget = operator budget) and the
 * shared live turn driver bound to it with the synthesizer's tool schemas. No tactical profile fails closed first.
 */
function openSeedSynthSession(
  host: SeedSynthModelHost,
  origin: string,
  req: SeedSynthTurnRequest,
): SeedSynthSession {
  const storage = host.openStore()
  const pool = resolveProfilePoolForRole('tactical', host.profiles(storage))
  // Fail closed before any store write: no orphan synthesis run row without a model to drive it.
  if (pool.length === 0)
    throw new Error(
      'SEED_SYNTH_MODEL_REQUIRED: kovo seed synthesize needs an enabled model profile (tactical role); ' +
        'save one with `kovo model save`.',
    )
  const name = 'kovo seed synthesize'
  const project = storage.createProject({
    requestId: randomUUID(),
    name,
    seeds: [origin],
    environment: 'local-lab',
  })
  const { id: runId } = storage.createRun({
    requestId: randomUUID(),
    projectId: project.id,
    goal: `${name}: clean-room seed recipe synthesis for ${origin}`,
    sourceMode: 'public',
    capabilityTier: 1,
    budgetUsd: req.budgetUsd,
    budgetRequests: 0,
    maxRpsPerOrigin: 10,
    workerConcurrency: 1,
    workerMaxTurns: 1,
  })
  const run = storage.run(runId)
  const { signal } = host
  const runtime = liveHostRuntime
  const maxDurationMs = Math.max(0, req.deadlineMs - runtime.wallNow())
  const horizon = createStallCreditedRunTimeHorizon({
    baseDeadlineMs: req.deadlineMs,
    maxDurationMs,
    signal,
    runtime,
  })
  const metrics: V9LiveMetrics = {
    probesSent: 0,
    costUsd: 0,
    tokens: 0,
    confirmedPersisted: 0,
    startedAt: runtime.wallNow(),
    terminationReason: 'completed',
  }
  const limits = { signal, storage, runtime }
  const deadline = (): number => horizon.deadlineMs
  const driver = createV9TurnDriver({
    storage,
    runtime,
    signal,
    run,
    pool,
    secrets: [],
    metrics,
    horizon,
    maxDurationMs,
    budgetUsd: req.budgetUsd,
    checkRunLimit: () => checkRunLimit(limits, runId, metrics, deadline),
    assertRunLimit: () => assertRunLimit(limits, runId, metrics, deadline),
    tools: SEED_SYNTH_TOOL_SCHEMAS,
  })
  const asset: CrownJewelAsset = {
    assetId: `seed-synth-${runId}`,
    category: 'seed_synthesis',
    title: name,
    origins: [origin],
    routes: [],
    principals: [],
    invariants: [],
    crossServiceSecretFlows: [],
    asymmetryCount: 0,
    score: 0,
  }
  return { driver, metrics, asset }
}

/** One served tool call -> the synthesizer's call (a provider-flagged malformed argument stays malformed). */
function seedToolCall(action: InvestigatorAction, turn: number, index: number): SeedSynthToolCall {
  const { tool, callId, argumentsError, ...args } = action
  const id = callId ?? `seed-synth-${turn}-${index}`
  return argumentsError === undefined
    ? { kind: 'call', callId: id, tool, arguments: args }
    : { kind: 'malformed', callId: id, tool, error: argumentsError }
}

/**
 * The production `synthesize` port: `explore` opens the dirty-stack session over the shared step executor; each model
 * turn goes through the run's shared live turn driver (opened on the first turn, once exploration is bound). A turn the
 * driver refuses (operator limit, abort) throws, so the synthesizer reports the limit or surfaces the failure.
 */
export function createSeedSynthPort(host: SeedSynthModelHost): SeedSynthPort {
  let origin: string | null = null
  let session: SeedSynthSession | null = null
  const driver: SeedSynthTurnDriver = async req => {
    if (origin === null)
      throw new Error('SEED_SYNTH_EXPLORE_UNBOUND: a synthesis turn ran before its explore session')
    session ??= openSeedSynthSession(host, origin, req)
    const { metrics } = session
    const spentBefore = metrics.costUsd
    const actions = await session.driver({
      asset: session.asset,
      branchId: req.branchId,
      turn: req.turn,
      messages: req.messages,
      toolNames: req.toolNames,
      signal: req.signal,
    })
    const spendUsd = metrics.costUsd - spentBefore
    if (actions.length === 0)
      throw new Error(
        `SEED_SYNTH_TURN_UNSERVED: the live turn driver stopped (${metrics.terminationReason}, $${spendUsd})`,
      )
    const calls = actions
      .filter(action => !isTextOnlySettle(action))
      .map((action, i) => seedToolCall(action, req.turn, i))
    return { text: readAssistantOutput(actions)?.text ?? '', calls, spendUsd }
  }
  return {
    kind: 'available',
    driver,
    explore: lab => {
      origin = lab.baseOrigin
      return createSeedExploreSession({ ...lab, observedPin: host.observedPin() })
    },
  }
}

/** Production `kovo seed` deps: shared lab runner + Docker, the lab mock IdP seed, operator abort and stdio. */
export function createSeedCliDeps(input: {
  readonly lab: SeedLabPort
  readonly signal: AbortSignal
  readonly stdout: (line: string) => void
  readonly stderr: (line: string) => void
}): SeedCliDeps {
  // `synthesize` observes the pin before it explores: the explore session runs under that host-observed pin.
  let observed: SeedRecipePin | null = null
  const withBrowser = async (stack: SeedLabStack): Promise<SeedLabStack> => {
    try {
      return {
        ...stack,
        browser: await resolveSeedBrowserPort(SEED_BROWSER_HOST, stack.baseOrigin),
      }
    } catch (err) {
      await stack.dispose()
      throw err
    }
  }
  const lab: SeedLabPort = {
    observePin: async req => (observed = await input.lab.observePin(req)),
    bootFresh: async req => withBrowser(await input.lab.bootFresh(req)),
    attach: async req => withBrowser(await input.lab.attach(req)),
  }
  const observedPin = (): SeedRecipePin => {
    if (observed === null)
      throw new Error('SEED_SYNTH_PIN_UNOBSERVED: explore ran before the lab pin was observed')
    return observed
  }
  return {
    lab,
    synth: createSeedSynthPort({
      openStore: operatorStore,
      profiles: privateModelProfiles,
      signal: input.signal,
      observedPin,
    }),
    ext: {
      seed: {
        issuer: 'http://mock-idp:8080/',
        tokenLifetimeSec: SEED_LAB_MOCK_IDP_TOKEN_LIFETIME_MS / 1000,
        captureBudgetBytes: CAPTURED_WIRE_VAULT_MAX_BYTES,
      },
      socketBaseDir: tmpdir(),
      socketAccess: { kind: 'owner_only' },
    },
    signal: input.signal,
    nowMs: liveHostRuntime.wallNow,
    stdout: input.stdout,
    stderr: input.stderr,
  }
}

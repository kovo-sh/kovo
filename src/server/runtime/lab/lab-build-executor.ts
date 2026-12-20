/**
 * c58 M3 `LabBuildExecutor`: the ONE owner of lab image builds. Every `LabRunner` build (a target Dockerfile or the
 * generated repo overlay) is planned here by {@link planLabImageBuild}:
 *
 * - Builds are air-gapped (`--network none`) behind the fail-closed Dockerfile host-fetch boundary.
 * - Every build reads a sanitized staging tree: `isSensitiveRepoPath` entries (`.env*`, `.git`, keys, credential
 *   files) and symlinks are stripped by `stageSanitizedRepo` and re-verified here before any argv is minted —
 *   `.dockerignore` is never trusted.
 * - Base images are pulled anonymously (credential-free `DOCKER_CONFIG`) and every explicit registry host must be
 *   public: IP literals / `localhost` through the shared egress classifier, DNS names via every resolved answer.
 * - Every pulled base image is vetoed when its `.Config.OnBuild` is non-empty: inherited triggers run in this build
 *   (an `ONBUILD ADD http://10.x/...` fetches daemon-side on the host network despite `--network none`).
 */
import {
  chmodSync,
  existsSync,
  lstatSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { join, relative, resolve, sep } from 'node:path'
import { z } from 'zod'
import { classifyHostLiteral, isPublicIpAddress } from '../../boundary/egress/gateway-address.ts'
import { isSensitiveRepoPath } from '../../core/repo-sensitive-filter.ts'
import { LAB_CACHE_LABEL } from '../sandbox/container-supervisor-contract.ts'
import { validateLabRunId } from './lab-proxy-relay.ts'
import {
  forEachFromRef,
  registryHostOf,
  validateLabDockerfileForAirgappedBuild,
} from './lab-dockerfile-airgap.ts'
import { LAB_LABELS } from './lab-proxy-spec.ts'
import type { DockerRunner } from './lab-proxy-spec.ts'

export { validateLabDockerfileForAirgappedBuild } from './lab-dockerfile-airgap.ts'

// ---------------------------------------------------------------------------
// Sanitized build context
// ---------------------------------------------------------------------------

/**
 * Fail closed unless `contextDir` is a sanitized staging tree: no symlink and no `isSensitiveRepoPath` entry anywhere
 * (the daemon would ship it into the build; `.dockerignore` is the target's own file and is never trusted).
 */
export function assertSanitizedLabBuildContext(contextDir: string): void {
  const offending = findUnsanitizedEntry(contextDir, '')
  if (offending !== null) {
    throw new Error(
      `Lab build context is not a sanitized staging tree: "${offending}" must be stripped before building.`,
    )
  }
}

function findUnsanitizedEntry(dir: string, relDir: string): string | null {
  for (const entry of readdirSync(dir)) {
    const relPath = relDir ? `${relDir}/${entry}` : entry
    const st = lstatSync(join(dir, entry))
    if (st.isSymbolicLink() || isSensitiveRepoPath(relPath)) return relPath
    if (st.isDirectory()) {
      const nested = findUnsanitizedEntry(join(dir, entry), relPath)
      if (nested !== null) return nested
    }
  }
  return null
}

function assertDockerfileInsideContext(dockerfile: string, contextDir: string): void {
  const rel = relative(resolve(contextDir), resolve(dockerfile))
  if (rel === '' || rel.startsWith(`..${sep}`) || rel === '..' || rel.startsWith(sep)) {
    throw new Error('Lab Dockerfile must live inside the sanitized build context.')
  }
}

// ---------------------------------------------------------------------------
// Base-image registry boundary (anonymous pulls from public registries only)
// ---------------------------------------------------------------------------

/** Every explicit, non-stage `FROM` registry host the Dockerfile names (deduplicated, in order). */
export function labBaseImageRegistryHosts(dockerfileText: string): string[] {
  const hosts = new Set<string>()
  forEachFromRef(dockerfileText, ref => {
    const host = registryHostOf(ref)
    if (host !== null) hosts.add(host)
  })
  return [...hosts]
}

/**
 * Async half of the registry boundary: every DNS-named registry host must resolve, and EVERY answer must classify as
 * public (one private answer refuses the host, like the egress proxy). Literal hosts were already refused statically.
 */
export async function assertPublicLabBaseImageRegistries(
  dockerfileText: string,
  resolveHost: (hostname: string) => Promise<string[]>,
): Promise<void> {
  for (const host of labBaseImageRegistryHosts(dockerfileText)) {
    if (classifyHostLiteral(host) !== null) continue
    const addresses = await resolveHost(host)
    if (addresses.length === 0) {
      throw new Error(`Lab base-image registry "${host}" did not resolve.`)
    }
    const nonPublic = addresses.find(address => !isPublicIpAddress(address))
    if (nonPublic !== undefined) {
      throw new Error(
        `Lab base-image registry "${host}" resolves to non-public address ${nonPublic}; only public registries are pulled.`,
      )
    }
  }
}

/** Every external `FROM` base ref (earlier stage aliases and `scratch` excluded), global `ARG` defaults expanded. */
function labBaseImageRefs(dockerfileText: string): string[] {
  const refs = new Set<string>()
  forEachFromRef(dockerfileText, (ref, stages) => {
    const key = ref.toLowerCase()
    if (key !== 'scratch' && !stages.aliases.has(key)) refs.add(ref)
  })
  return [...refs]
}

const onBuildTriggersSchema = z.array(z.string()).nullable()

/**
 * ONBUILD veto: inspect the exact base image the air-gapped build will use (`--pull=false` builds from the local copy
 * when one exists; otherwise it is pulled anonymously first), then refuse the build when its `.Config.OnBuild` is
 * non-empty. Inherited triggers execute inside THIS build, where the Dockerfile boundary never saw them, so the only
 * safe answer is to refuse. A ref still variable after global `ARG` defaults cannot be inspected and fails closed.
 */
async function assertLabBaseImagesHaveNoOnBuild(
  dockerfileText: string,
  docker: DockerRunner,
  signal: AbortSignal,
): Promise<void> {
  for (const ref of labBaseImageRefs(dockerfileText)) {
    if (ref.includes('$')) {
      throw new Error(
        `Lab base image "${ref}" is variable; its ONBUILD triggers cannot be inspected.`,
      )
    }
    const triggers = parseLabBaseImageOnBuild(
      ref,
      await inspectLabBaseImageOnBuild(ref, docker, signal),
    )
    if (triggers.length > 0) {
      throw new Error(
        `Lab base image "${ref}" declares ${triggers.length} ONBUILD trigger(s); inherited triggers run outside ` +
          'the Dockerfile boundary, so the build is refused.',
      )
    }
  }
}

/**
 * Decodes the `{{json .Config.OnBuild}}` inspect output. Empty or non-JSON stdout never proves the absence of
 * triggers, so it fails closed with the base ref and the decode cause instead of a bare `SyntaxError`.
 */
function parseLabBaseImageOnBuild(ref: string, raw: string): readonly string[] {
  const text = raw.trim()
  if (text === '') {
    throw new Error(
      `Lab base image "${ref}" inspect returned empty .Config.OnBuild output; ONBUILD triggers cannot be ruled ` +
        'out, so the build is refused.',
    )
  }
  let decoded: unknown
  try {
    decoded = JSON.parse(text)
  } catch (err) {
    throw new Error(
      `Lab base image "${ref}" inspect returned undecodable .Config.OnBuild output; the build is refused.`,
      { cause: err },
    )
  }
  return onBuildTriggersSchema.parse(decoded) ?? []
}

/** `.Config.OnBuild` of the local base image; a base absent locally is pulled anonymously and then inspected. */
async function inspectLabBaseImageOnBuild(
  ref: string,
  docker: DockerRunner,
  signal: AbortSignal,
): Promise<string> {
  const config = anonymousBuildDockerConfigDir()
  const inspectArgv = [
    '--config',
    config,
    'image',
    'inspect',
    '--format',
    '{{json .Config.OnBuild}}',
    ref,
  ]
  try {
    return await docker(inspectArgv, signal, 'lab')
  } catch (localMiss) {
    if (signal.aborted) throw localMiss
    try {
      await docker(['--config', config, 'pull', '--quiet', ref], signal, 'lab')
    } catch (pullErr) {
      throw new Error(
        `Lab base image "${ref}" is not present locally (${messageOf(localMiss)}) and its anonymous pull failed: ` +
          messageOf(pullErr),
        { cause: pullErr },
      )
    }
    return docker(inspectArgv, signal, 'lab')
  }
}

function messageOf(err: unknown): string {
  return err instanceof Error ? err.message : String(err)
}

// ---------------------------------------------------------------------------
// Build plans
// ---------------------------------------------------------------------------

export interface LabImageBuildInput {
  readonly dockerfile: string
  readonly imageName: string
  /** Sanitized staging tree (`stageSanitizedRepo`); re-verified before any argv is minted. */
  readonly contextDir: string
  readonly runId: string
}

/**
 * Air-gapped image build argv. Builds run under an anonymous Docker CLI config (`--config`), read only a verified
 * sanitized context, and the Dockerfile must first pass {@link validateLabDockerfileForAirgappedBuild}: `--network
 * none` only isolates `RUN` steps, while frontend images, remote `ADD` sources, and `--from` / `FROM` images are
 * fetched daemon-side on the host network.
 *
 * The image is stamped with the owning run's `dev.kovo.run` label at build time, so crash recovery can discover an
 * image built before the supervisor recorded it (a mid-boot crash has no `builtImages` yet). `dev.kovo.cache` is
 * pinned to `0`: CLI labels override Dockerfile/base-image `LABEL`s, so a target Dockerfile cannot mark its own
 * ephemeral image as a spared cache image.
 */
export function buildLabImageBuildArgs(input: LabImageBuildInput): string[] {
  const runId = validateLabRunId(input.runId)
  assertDockerfileAdmitted(input)
  return [
    '--config',
    anonymousBuildDockerConfigDir(),
    'build',
    '--pull=false',
    '--network',
    'none',
    ...buildLabels(runId),
    '-f',
    input.dockerfile,
    '-t',
    input.imageName,
    '--',
    input.contextDir,
  ]
}

/**
 * Plan one lab image build: verify the sanitized context and Dockerfile statically, refuse non-public base-image
 * registries (DNS answers included), then pull every base anonymously and veto any with inherited `ONBUILD`
 * triggers. Resolves to the air-gapped `docker build` argv the caller runs under its build deadline.
 */
export async function planLabImageBuild(input: {
  readonly build: LabImageBuildInput
  readonly resolveHost: (hostname: string) => Promise<string[]>
  /** SANDBOX-RULE engine port for the anonymous base pulls + `.Config.OnBuild` inspection. */
  readonly docker: DockerRunner
  readonly signal: AbortSignal
}): Promise<string[]> {
  const buildArgv = buildLabImageBuildArgs(input.build)
  const dockerfileText = readFileSync(input.build.dockerfile, 'utf8')
  await assertPublicLabBaseImageRegistries(dockerfileText, input.resolveHost)
  await assertLabBaseImagesHaveNoOnBuild(dockerfileText, input.docker, input.signal)
  return buildArgv
}

function buildLabels(runId: string): string[] {
  return [
    '--label',
    `${LAB_LABELS.lab}=1`,
    '--label',
    `${LAB_LABELS.run}=${runId}`,
    '--label',
    `${LAB_CACHE_LABEL}=0`,
  ]
}

/** Admission: sanitized context, Dockerfile inside it, and a Dockerfile clean of every host-fetch violation. */
function assertDockerfileAdmitted(input: LabImageBuildInput): void {
  assertSanitizedLabBuildContext(input.contextDir)
  assertDockerfileInsideContext(input.dockerfile, input.contextDir)
  const violations = validateLabDockerfileForAirgappedBuild(readFileSync(input.dockerfile, 'utf8'))
  if (violations.length > 0) {
    const detail = violations.map(v => `line ${v.line}: ${v.rule}`).join('; ')
    throw new Error(`Lab Dockerfile rejected for an air-gapped build (${detail}).`)
  }
}

// ---------------------------------------------------------------------------
// Anonymous Docker CLI config
// ---------------------------------------------------------------------------

const ANONYMOUS_DOCKER_CONFIG_JSON = `${JSON.stringify({ auths: {} })}\n`

export interface AnonymousDockerConfig {
  /** Mode-0700 `DOCKER_CONFIG` directory whose `config.json` is exactly `{"auths":{}}`. */
  readonly dir: string
  readonly dispose: () => void
}

/**
 * Ephemeral, credential-free Docker CLI config dir: untrusted builds never see the operator's `~/.docker/config.json`
 * (registry auths, credential helpers), so daemon-side pulls they trigger are anonymous.
 */
export function createAnonymousDockerConfig(): AnonymousDockerConfig {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-anon-docker-config-'))
  chmodSync(dir, 0o700)
  writeFileSync(join(dir, 'config.json'), ANONYMOUS_DOCKER_CONFIG_JSON, { mode: 0o600 })
  return { dir, dispose: () => rmSync(dir, { recursive: true, force: true }) }
}

let buildDockerConfig: AnonymousDockerConfig | undefined

/**
 * The anonymous config every lab build runs under. One process-scoped dir (the `DockerRunner` port takes argv only,
 * so a per-build `finally` cannot wrap the spawn here); it is re-verified pristine before each build, re-minted when
 * anything (a `docker login`, a swapped symlink) changed it, and removed on process exit.
 */
function anonymousBuildDockerConfigDir(): string {
  if (buildDockerConfig !== undefined && isPristineAnonymousDockerConfig(buildDockerConfig.dir)) {
    return buildDockerConfig.dir
  }
  if (buildDockerConfig === undefined) process.once('exit', () => buildDockerConfig?.dispose())
  buildDockerConfig?.dispose()
  buildDockerConfig = createAnonymousDockerConfig()
  return buildDockerConfig.dir
}

function isPristineAnonymousDockerConfig(dir: string): boolean {
  const configPath = join(dir, 'config.json')
  if (!existsSync(dir) || !existsSync(configPath)) return false
  const dirStat = lstatSync(dir)
  const fileStat = lstatSync(configPath)
  return (
    dirStat.isDirectory() &&
    (dirStat.mode & 0o777) === 0o700 &&
    fileStat.isFile() &&
    readFileSync(configPath, 'utf8') === ANONYMOUS_DOCKER_CONFIG_JSON
  )
}

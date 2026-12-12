/**
 * c58 M3 `LabBuildExecutor`: the ONE owner of lab image builds, with phase-separated build egress (`Secret ⟂ Egress`).
 *
 * - `buildEgress` is `'none'` unless the repo's `.kovo/lab-boot.json` asks for `'egress_proxy'` AND the operator
 *   passed the explicit `--allow-build-egress` flag ({@link resolveLabBuildEgressGrant}); a spec alone never widens.
 * - `'none'` builds are air-gapped (`--network none`) behind the fail-closed Dockerfile host-fetch boundary.
 * - `'egress_proxy'` builds are Stage-1 builds: a one-shot rootless BuildKit container (non-root `--user`,
 *   `--cap-drop ALL`, `no-new-privileges`, the dedicated `docker/buildkit-rootless-seccomp.json`) on a per-build
 *   `--internal` bridge whose ONLY way out is a build-role relay; the relay's `OPEN_EGRESS` streams ride the
 *   `LabStdioMuxBridge` (build role) into the host `PublicEgressProxy` (public-IP DNS pinning, web ports only).
 *   The privileged `docker-container` buildx driver, `--privileged` and unconfined seccomp are refused outright.
 * - Every build reads a sanitized staging tree: `isSensitiveRepoPath` entries (`.env*`, `.git`, keys, credential
 *   files) and symlinks are stripped by {@link stageLabBuildContext} and re-verified before any argv is minted —
 *   `.dockerignore` is never trusted. No build ever sees a secret, so the egress phase has nothing to leak.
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
import { assertNever } from '../../../shared/run-status.ts'
import type { LabBuildEgress } from '../../../shared/agent-contract/lab-boot.ts'
import { classifyHostLiteral, isPublicIpAddress } from '../../boundary/egress/gateway-address.ts'
import { isSensitiveRepoPath } from '../../core/repo-sensitive-filter.ts'
import { LAB_CACHE_LABEL } from '../sandbox/container-supervisor-contract.ts'
import type { PublicEgressProxy } from '../sandbox/public-egress-proxy.ts'
import { validateLabRunId } from './lab-proxy-relay.ts'
import { LAB_LABELS } from './lab-proxy-spec.ts'
import type { DockerRunner } from './lab-proxy-spec.ts'
import { copyTreeCow, resolveKovoTmpDir } from './lab-runner-repo-sandbox.ts'
import { LAB_RELAY_SCRIPT_HOST_PATH, labRelayCommand } from './lab-stdio-mux.ts'
import type { LabStdioMuxRoleSpec } from './lab-stdio-mux.ts'
import { LAB_BUILDKIT_SECCOMP_PROFILE_PATH } from './sandbox-rule.ts'

/** In-network alias + port of the build relay's egress listener (the build's `HTTP(S)_PROXY`). */
const BUILD_EGRESS_ALIAS = 'kovo-build-egress'
const BUILD_EGRESS_PORT = 3128
/** Non-root ids: rootless BuildKit images run as uid 1000; the relay runs as `nobody`. */
const BUILDKIT_USER = '1000:1000'
const RELAY_USER = '65534:65534'
const CONTAINER_CONTEXT = '/kovo/context'
const CONTAINER_OUT = '/kovo/out'
const CONTAINER_DOCKER_CONFIG = '/kovo/docker-config'
const CONTAINER_RELAY_SCRIPT = '/kovo/relay/lab-relay-script.ts'

// ---------------------------------------------------------------------------
// Build egress grant (opt-in only via the explicit operator flag)
// ---------------------------------------------------------------------------

/** What a build may reach: nothing, or the host `PublicEgressProxy` over a build-role stdio mux. */
export type LabBuildEgressGrant =
  | { readonly kind: 'none' }
  | {
      readonly kind: 'egress_proxy'
      /** Provenance of the widening: only the operator's `--allow-build-egress` flag can mint this grant. */
      readonly optIn: 'allow_build_egress_flag'
      readonly proxy: Pick<PublicEgressProxy, 'acceptStream'>
    }

/** Operator side of the opt-in: the CLI flag and (only when granted) the host egress proxy. */
export type LabBuildEgressOperator =
  | { readonly allowBuildEgress: false }
  | { readonly allowBuildEgress: true; readonly proxy: Pick<PublicEgressProxy, 'acceptStream'> }

/**
 * Resolve the effective build egress: `'none'` by default; `'egress_proxy'` needs BOTH the spec request and the
 * operator's `--allow-build-egress` flag (a spec asking without the flag fails closed instead of silently downgrading,
 * so the operator sees the build would otherwise need network).
 */
export function resolveLabBuildEgressGrant(
  spec: LabBuildEgress,
  operator: LabBuildEgressOperator,
): LabBuildEgressGrant {
  switch (spec) {
    case 'none':
      return { kind: 'none' }
    case 'egress_proxy':
      if (!operator.allowBuildEgress) {
        throw new Error(
          'Lab build requests buildEgress "egress_proxy"; re-run with --allow-build-egress to route the build ' +
            'through the public egress proxy (builds are air-gapped by default).',
        )
      }
      return { kind: 'egress_proxy', optIn: 'allow_build_egress_flag', proxy: operator.proxy }
    default:
      return assertNever(spec)
  }
}

// ---------------------------------------------------------------------------
// Sanitized repo staging
// ---------------------------------------------------------------------------

export interface LabBuildContextStage {
  /** Sanitized, symlink-free copy of the build context (disk-backed scratch, never `/tmp`). */
  readonly dir: string
  readonly dispose: () => void
}

/** Stage `contextDir` for a build: `isSensitiveRepoPath` entries and symlinks never reach the build context. */
export function stageLabBuildContext(
  contextDir: string,
  scratchRoot: string = resolveKovoTmpDir(),
): LabBuildContextStage {
  const dir = mkdtempSync(join(scratchRoot, 'kovo-lab-build-ctx-'))
  copyTreeCow(contextDir, dir, { sanitize: true })
  return { dir, dispose: () => rmSync(dir, { recursive: true, force: true }) }
}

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

function dockerfileInsideContext(dockerfile: string, contextDir: string): string {
  const rel = relative(resolve(contextDir), resolve(dockerfile))
  if (rel === '' || rel.startsWith(`..${sep}`) || rel === '..' || rel.startsWith(sep)) {
    throw new Error('Lab Dockerfile must live inside the sanitized build context.')
  }
  return rel.split(sep).join('/')
}

// ---------------------------------------------------------------------------
// Base-image registry boundary (anonymous pulls from public registries only)
// ---------------------------------------------------------------------------

/**
 * Explicit registry host of an image reference, or null for the default registry. Mirrors the reference grammar:
 * the first `/`-component names a registry only when it holds a `.` or `:` or is `localhost`.
 */
function registryHostOf(imageRef: string): string | null {
  const slash = imageRef.indexOf('/')
  if (slash === -1) return null
  const first = imageRef.slice(0, slash)
  if (!first.includes('.') && !first.includes(':') && first.toLowerCase() !== 'localhost') {
    return null
  }
  const bracketed = /^\[([^\]]+)\](?::\d+)?$/.exec(first)
  if (bracketed) return bracketed[1] ?? ''
  return first.replace(/:\d+$/, '').toLowerCase()
}

/** Every explicit, non-stage `FROM` registry host the Dockerfile names (deduplicated, in order). */
export function labBaseImageRegistryHosts(dockerfileText: string): string[] {
  const hosts = new Set<string>()
  forEachLogicalInstruction(dockerfileText, (_line, text, stages) => {
    const ref = fromImageRef(text, stages)
    const host = ref === null ? null : registryHostOf(ref)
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
  forEachLogicalInstruction(dockerfileText, (_line, text, stages) => {
    const ref = fromImageRef(text, stages)
    if (ref === null) return
    const key = ref.toLowerCase()
    if (key !== 'scratch' && !stages.aliases.has(key)) refs.add(ref)
  })
  return [...refs]
}

const onBuildTriggersSchema = z.array(z.string()).nullable()

/**
 * ONBUILD veto: pull every base image anonymously, then refuse the build when its `.Config.OnBuild` is non-empty.
 * Inherited triggers execute inside THIS build, where the Dockerfile boundary never saw them, so the only safe answer
 * is to refuse. A ref still variable after global `ARG` defaults cannot be inspected and fails closed as well.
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
    const config = anonymousBuildDockerConfigDir()
    await docker(['--config', config, 'pull', '--quiet', ref], signal, 'lab')
    const raw = await docker(
      ['--config', config, 'image', 'inspect', '--format', '{{json .Config.OnBuild}}', ref],
      signal,
      'lab',
    )
    const triggers = onBuildTriggersSchema.parse(JSON.parse(raw.trim()) as unknown) ?? []
    if (triggers.length > 0) {
      throw new Error(
        `Lab base image "${ref}" declares ${triggers.length} ONBUILD trigger(s); inherited triggers run outside ` +
          'the Dockerfile boundary, so the build is refused.',
      )
    }
  }
}

// ---------------------------------------------------------------------------
// Build plans
// ---------------------------------------------------------------------------

export interface LabImageBuildInput {
  readonly dockerfile: string
  readonly imageName: string
  /** Sanitized staging tree ({@link stageLabBuildContext}); re-verified before any argv is minted. */
  readonly contextDir: string
  readonly runId: string
}

/**
 * Air-gapped image build argv (`buildEgress: 'none'`). Builds run under an anonymous Docker CLI config (`--config`),
 * read only a verified sanitized context, and the Dockerfile must first pass
 * {@link validateLabDockerfileForAirgappedBuild}: `--network none` only isolates `RUN` steps, while frontend images,
 * remote `ADD` sources, and `--from` / `FROM` images are fetched daemon-side on the host network.
 *
 * The image is stamped with the owning run's `dev.kovo.run` label at build time, so crash recovery can discover an
 * image built before the supervisor recorded it (a mid-boot crash has no `builtImages` yet). `dev.kovo.cache` is
 * pinned to `0`: CLI labels override Dockerfile/base-image `LABEL`s, so a target Dockerfile cannot mark its own
 * ephemeral image as a spared cache image.
 */
export function buildLabImageBuildArgs(input: LabImageBuildInput): string[] {
  const runId = validateLabRunId(input.runId)
  assertDockerfileAdmitted(input, 'none')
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

export interface LabEgressBuildImages {
  /** Rootless BuildKit image whose entrypoint ships `buildctl-daemonless.sh`. */
  readonly buildkit: string
  /** Image that runs the self-contained relay script with `node`. */
  readonly relay: string
}

/** Stage-1 egress build: every argv the build needs, in order, plus the build-role mux spec for the relay attach. */
export interface LabEgressBuildPlan {
  readonly kind: 'egress_proxy'
  readonly networkCreateArgv: readonly string[]
  /** Started with attached stdio; the host attaches {@link relayBridgeSpec} to it before the build starts. */
  readonly relayRunArgv: readonly string[]
  readonly relayBridgeSpec: Extract<LabStdioMuxRoleSpec, { role: 'build' }>
  readonly buildkitRunArgv: readonly string[]
  readonly imageLoadArgv: readonly string[]
  readonly teardownArgv: readonly (readonly string[])[]
}

export type LabImageBuildPlan =
  | { readonly kind: 'none'; readonly buildArgv: readonly string[] }
  | LabEgressBuildPlan

/**
 * Plan one lab image build under its resolved egress grant. Both modes verify the sanitized context and Dockerfile
 * statically first, then refuse non-public base-image registries (DNS answers included), then pull every base
 * anonymously and veto any with inherited `ONBUILD` triggers; only an `egress_proxy` grant yields the Stage-1
 * rootless BuildKit plan routed through the host `PublicEgressProxy`.
 */
export async function planLabImageBuild(input: {
  readonly build: LabImageBuildInput
  readonly egress: LabBuildEgressGrant
  readonly resolveHost: (hostname: string) => Promise<string[]>
  readonly images: LabEgressBuildImages
  /** Writable host dir receiving the Stage-1 image tarball (ignored by air-gapped builds). */
  readonly outDir: string
  /** SANDBOX-RULE engine port for the anonymous base pulls + `.Config.OnBuild` inspection. */
  readonly docker: DockerRunner
  readonly signal: AbortSignal
}): Promise<LabImageBuildPlan> {
  const plan = planForGrant(input)
  const dockerfileText = readFileSync(input.build.dockerfile, 'utf8')
  await assertPublicLabBaseImageRegistries(dockerfileText, input.resolveHost)
  await assertLabBaseImagesHaveNoOnBuild(dockerfileText, input.docker, input.signal)
  return plan
}

function planForGrant(input: Parameters<typeof planLabImageBuild>[0]): LabImageBuildPlan {
  const { egress } = input
  switch (egress.kind) {
    case 'none':
      return { kind: 'none', buildArgv: buildLabImageBuildArgs(input.build) }
    case 'egress_proxy':
      return planEgressProxyBuild(input.build, egress, input.images, input.outDir)
    default:
      return assertNever(egress)
  }
}

function planEgressProxyBuild(
  build: LabImageBuildInput,
  egress: Extract<LabBuildEgressGrant, { kind: 'egress_proxy' }>,
  images: LabEgressBuildImages,
  outDir: string,
): LabEgressBuildPlan {
  const runId = validateLabRunId(build.runId)
  const dockerfileRel = assertDockerfileAdmitted(build, 'egress_proxy')
  if (!outDir.startsWith('/') || outDir.includes(',')) {
    throw new Error('Lab build output dir must be an absolute host path without commas.')
  }
  const network = `kovo-lab-build-${runId}`
  const relayName = `kovo-lab-build-relay-${runId}`
  const buildkitName = `kovo-lab-buildkit-${runId}`
  const proxyUrl = `http://${BUILD_EGRESS_ALIAS}:${BUILD_EGRESS_PORT}`
  const labels = ['--label', `${LAB_LABELS.lab}=1`, '--label', `${LAB_LABELS.run}=${runId}`]
  const hardening = ['--cap-drop', 'ALL', '--security-opt', 'no-new-privileges']
  const relayCommand = labRelayCommand(CONTAINER_RELAY_SCRIPT, {
    listeners: { role: 'build', egressPort: BUILD_EGRESS_PORT },
    listenHost: '0.0.0.0',
  })
  const proxyEnv = ['HTTP_PROXY', 'HTTPS_PROXY', 'http_proxy', 'https_proxy'].flatMap(key => [
    '--env',
    `${key}=${proxyUrl}`,
  ])
  const plan: LabEgressBuildPlan = {
    kind: 'egress_proxy',
    networkCreateArgv: [
      'network',
      'create',
      '--driver',
      'bridge',
      '--internal',
      ...labels,
      network,
    ],
    relayRunArgv: [
      'run',
      '--rm',
      '--interactive',
      '--name',
      relayName,
      '--network',
      network,
      '--network-alias',
      BUILD_EGRESS_ALIAS,
      '--user',
      RELAY_USER,
      ...hardening,
      '--read-only',
      '--log-driver',
      'none',
      ...labels,
      '--mount',
      `type=bind,source=${LAB_RELAY_SCRIPT_HOST_PATH},target=${CONTAINER_RELAY_SCRIPT},readonly`,
      '--pull',
      'never',
      images.relay,
      ...relayCommand,
    ],
    relayBridgeSpec: { role: 'build', egress: egress.proxy },
    buildkitRunArgv: [
      'run',
      '--rm',
      '--name',
      buildkitName,
      '--network',
      network,
      '--user',
      BUILDKIT_USER,
      ...hardening,
      '--security-opt',
      `seccomp=${LAB_BUILDKIT_SECCOMP_PROFILE_PATH}`,
      ...labels,
      '--env',
      'BUILDKITD_FLAGS=--oci-worker-no-process-sandbox',
      '--env',
      `DOCKER_CONFIG=${CONTAINER_DOCKER_CONFIG}`,
      ...proxyEnv,
      '--mount',
      `type=bind,source=${build.contextDir},target=${CONTAINER_CONTEXT},readonly`,
      '--mount',
      `type=bind,source=${anonymousBuildDockerConfigDir()},target=${CONTAINER_DOCKER_CONFIG},readonly`,
      '--mount',
      `type=bind,source=${outDir},target=${CONTAINER_OUT}`,
      '--entrypoint',
      'buildctl-daemonless.sh',
      '--pull',
      'missing',
      images.buildkit,
      'build',
      '--frontend',
      'dockerfile.v0',
      '--local',
      `context=${CONTAINER_CONTEXT}`,
      '--local',
      `dockerfile=${CONTAINER_CONTEXT}`,
      '--opt',
      `filename=${dockerfileRel}`,
      ...['HTTP_PROXY', 'HTTPS_PROXY'].flatMap(key => ['--opt', `build-arg:${key}=${proxyUrl}`]),
      ...buildLabels(runId).flatMap((value, i, all) =>
        all[i - 1] === '--label' ? ['--opt', `label:${value}`] : [],
      ),
      '--output',
      `type=docker,name=${build.imageName},dest=${CONTAINER_OUT}/image.tar`,
    ],
    imageLoadArgv: [
      '--config',
      anonymousBuildDockerConfigDir(),
      'image',
      'load',
      '--input',
      join(outDir, 'image.tar'),
    ],
    teardownArgv: [
      ['rm', '--force', buildkitName, relayName],
      ['network', 'rm', network],
    ],
  }
  for (const argv of [plan.networkCreateArgv, plan.relayRunArgv, plan.buildkitRunArgv]) {
    assertUnprivilegedBuildArgv(argv)
  }
  return plan
}

/**
 * Structural ban on the privileged build paths: the `buildx` verb (its `docker-container` driver runs BuildKit
 * `--privileged`), `--privileged`, added capabilities, unconfined seccomp/AppArmor and host networking.
 */
export function assertUnprivilegedBuildArgv(argv: readonly string[]): void {
  for (const [i, word] of argv.entries()) {
    const value =
      word.includes('=') && word.startsWith('--') ? word.slice(word.indexOf('=') + 1) : word
    const flag = word.startsWith('--') ? word.split('=')[0] : argv[i - 1]
    if (word === 'buildx' || value === 'docker-container') {
      throw new Error('Lab builds never use buildx / the privileged docker-container driver.')
    }
    if (flag === '--privileged' || word === '--privileged' || flag === '--cap-add') {
      throw new Error(`Lab build argv refused: ${word} grants privileges.`)
    }
    if (flag === '--security-opt' && /^(?:seccomp|apparmor)[=:]unconfined$/.test(value)) {
      throw new Error(`Lab build argv refused: --security-opt ${value}.`)
    }
    if (flag === '--network' && value === 'host') {
      throw new Error('Lab build argv refused: host networking.')
    }
  }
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

/** Shared admission for both modes: sanitized context, Dockerfile inside it, and a clean Dockerfile for the mode. */
function assertDockerfileAdmitted(input: LabImageBuildInput, mode: LabBuildEgress): string {
  assertSanitizedLabBuildContext(input.contextDir)
  const dockerfileRel = dockerfileInsideContext(input.dockerfile, input.contextDir)
  const violations = validateLabDockerfileForBuild(readFileSync(input.dockerfile, 'utf8'), mode)
  if (violations.length > 0) {
    const detail = violations.map(v => `line ${v.line}: ${v.rule}`).join('; ')
    throw new Error(`Lab Dockerfile rejected for a "${mode}" build (${detail}).`)
  }
  return dockerfileRel
}

/**
 * Rules that hold even when the build may reach the public egress proxy: host credentials (`secret` / `ssh` mounts)
 * never enter a networked build (Secret ⟂ Egress), `RUN --network` never escapes the build namespace, the escape
 * directive never desyncs the parser, and base images come only from public registries.
 */
const EGRESS_BUILD_RULES: ReadonlySet<LabDockerfileRule> = new Set<LabDockerfileRule>([
  'escape_directive',
  'credential_mount',
  'non_isolated_run_network',
  'non_public_registry',
])

function validateLabDockerfileForBuild(
  text: string,
  mode: LabBuildEgress,
): LabDockerfileViolation[] {
  const violations = validateLabDockerfileForAirgappedBuild(text)
  switch (mode) {
    case 'none':
      return violations
    case 'egress_proxy':
      return violations.filter(v => EGRESS_BUILD_RULES.has(v.rule))
    default:
      return assertNever(mode)
  }
}

// ---------------------------------------------------------------------------
// Dockerfile host-fetch boundary
// ---------------------------------------------------------------------------

export type LabDockerfileRule =
  | 'syntax_directive'
  | 'escape_directive'
  | 'remote_add_source'
  | 'variable_add_source'
  | 'non_local_from_ref'
  | 'credential_mount'
  | 'non_isolated_run_network'
  | 'non_public_registry'

export interface LabDockerfileViolation {
  /** 1-based physical line where the offending directive / instruction starts. */
  readonly line: number
  readonly rule: LabDockerfileRule
}

interface BuildStages {
  count: number
  readonly aliases: Set<string>
  /** `ARG NAME=default` declared before the first `FROM` (no build args are ever passed to lab builds). */
  readonly globalArgs: Map<string, string>
}

/** Trailing `\` (plus optional blanks) continues an instruction onto the next physical line. */
const LINE_CONTINUATION = /\\[ \t]*$/
/** Lenient parser-directive shape (`# key = value`); stricter than the daemon is fail-closed here. */
const PARSER_DIRECTIVE = /^#\s*([A-Za-z][A-Za-z0-9]*)\s*=\s*(.*?)\s*$/
/** Any URL scheme (`http`, `https`, `ftp`, `git`, `ssh`, ...): the daemon fetches it on the host network. */
const URL_SCHEME_SOURCE = /^[A-Za-z][A-Za-z0-9+.-]*:\/\//
/** scp-like git remote (`git@host:repo`, `user@host:path`). */
const SCP_LIKE_SOURCE = /^[^/]*@[^/]*:/
const GIT_REPO_SOURCE = /\.git(?:#.*)?$/i
const GITHUB_SHORTHAND_SOURCE = /^github\.com\//i
const STAGE_INDEX = /^\d+$/

/**
 * Fail-closed pre-build boundary for an untrusted Dockerfile: every directive or instruction that makes the daemon
 * fetch on the HOST network (bypassing the build's `--network none`) or mounts host credentials is a violation.
 * Continuation-joined logical instructions are checked (a split `ADD \` + URL cannot hide), as are `ONBUILD` payloads.
 * `FROM` bases stay allowed (pulled anonymously) only from public registries: an explicit registry host that is
 * `localhost` / a non-public IP literal, or that a variable could choose, is `non_public_registry` (DNS-named hosts
 * are resolved by {@link assertPublicLabBaseImageRegistries}); every `--from` must name an earlier-declared stage.
 */
export function validateLabDockerfileForAirgappedBuild(text: string): LabDockerfileViolation[] {
  const violations: LabDockerfileViolation[] = []
  forEachLogicalInstruction(
    text,
    (line, instruction, stages) => checkInstruction(line, instruction, stages, violations),
    (comment, line) => checkParserDirective(comment, line, violations),
  )
  return violations
}

/** Logical-instruction scan shared by the boundary and the registry walk (stages track declared `FROM`s). */
function forEachLogicalInstruction(
  text: string,
  onInstruction: (line: number, instruction: string, stages: BuildStages) => void,
  onDirective: (comment: string, line: number) => void = () => undefined,
): void {
  const stages: BuildStages = { count: 0, aliases: new Set(), globalArgs: new Map() }
  let pending: { line: number; text: string } | null = null
  let seenInstruction = false
  const lines = text.replace(/^\uFEFF/, '').split('\n')
  for (const [index, rawLine] of lines.entries()) {
    const raw = rawLine.endsWith('\r') ? rawLine.slice(0, -1) : rawLine
    const trimmed = raw.trim()
    // Blank and comment lines never terminate (nor join into) a continued instruction.
    if (trimmed === '') continue
    if (trimmed.startsWith('#')) {
      if (!seenInstruction) onDirective(trimmed, index + 1)
      continue
    }
    seenInstruction = true
    pending ??= { line: index + 1, text: '' }
    if (LINE_CONTINUATION.test(raw)) {
      pending.text += raw.replace(LINE_CONTINUATION, '')
      continue
    }
    onInstruction(pending.line, pending.text + raw, stages)
    trackStages(pending.text + raw, stages)
    pending = null
  }
  if (pending !== null) {
    onInstruction(pending.line, pending.text, stages)
    trackStages(pending.text, stages)
  }
}

function splitInstruction(text: string): { keyword: string; rest: string } | null {
  const match = /^\s*([A-Za-z]+)(?:\s+([\s\S]*))?$/.exec(text)
  return match ? { keyword: (match[1] ?? '').toUpperCase(), rest: match[2] ?? '' } : null
}

/** Declares `FROM` stages / aliases and records global `ARG` defaults (the only values a `FROM` can expand). */
function trackStages(text: string, stages: BuildStages): void {
  const parsed = splitInstruction(text)
  if (parsed === null) return
  const { args } = lexInstructionWords(parsed.rest)
  if (parsed.keyword === 'ARG' && stages.count === 0) {
    for (const arg of args) {
      const eq = arg.indexOf('=')
      if (eq > 0) stages.globalArgs.set(arg.slice(0, eq), arg.slice(eq + 1))
    }
  }
  if (parsed.keyword !== 'FROM') return
  stages.count += 1
  const alias = args[1]?.toLowerCase() === 'as' ? args[2] : undefined
  if (alias !== undefined) stages.aliases.add(alias.toLowerCase())
}

/** The `FROM` image reference with global `ARG` defaults expanded (null when not a `FROM`). */
function fromImageRef(text: string, stages: BuildStages): string | null {
  const parsed = splitInstruction(text)
  if (parsed === null || parsed.keyword !== 'FROM') return null
  const ref = lexInstructionWords(parsed.rest).args[0]
  if (ref === undefined) return null
  return ref.replace(
    /\$\{([A-Za-z_][A-Za-z0-9_]*)\}|\$([A-Za-z_][A-Za-z0-9_]*)/g,
    (whole, braced, bare) => {
      const value = stages.globalArgs.get(String(braced ?? bare))
      return value ?? whole
    },
  )
}

/** A `FROM` whose registry is local/private, or still variable after expanding global `ARG` defaults. */
function isNonPublicRegistryRef(ref: string, stages: BuildStages): boolean {
  if (stages.aliases.has(ref.toLowerCase())) return false
  const registryPart = ref.includes('/') ? ref.slice(0, ref.indexOf('/')) : ref
  if (registryPart.includes('$')) return true
  const host = registryHostOf(ref)
  if (host === null) return false
  const literal = classifyHostLiteral(host)
  return literal !== null && literal !== 'public'
}

function checkParserDirective(
  comment: string,
  line: number,
  violations: LabDockerfileViolation[],
): void {
  const match = PARSER_DIRECTIVE.exec(comment)
  if (!match) return
  const key = (match[1] ?? '').toLowerCase()
  // `# syntax=` makes the daemon pull a frontend image; a non-`\` escape would desync continuation parsing.
  if (key === 'syntax') violations.push({ line, rule: 'syntax_directive' })
  else if (key === 'escape' && match[2] !== '\\')
    violations.push({ line, rule: 'escape_directive' })
}

function checkInstruction(
  line: number,
  text: string,
  stages: BuildStages,
  violations: LabDockerfileViolation[],
): void {
  const parsed = splitInstruction(text)
  if (parsed === null) return
  const { keyword, rest } = parsed
  if (keyword === 'ONBUILD') {
    // The trigger runs in a child build; it is checked too but never declares a stage of THIS build.
    const snapshot = {
      count: stages.count,
      aliases: new Set(stages.aliases),
      globalArgs: new Map(stages.globalArgs),
    }
    checkInstruction(line, rest, snapshot, violations)
    return
  }
  if (keyword === 'FROM') {
    const ref = fromImageRef(text, stages)
    if (ref !== null && isNonPublicRegistryRef(ref, stages)) {
      violations.push({ line, rule: 'non_public_registry' })
    }
    return
  }
  // Union of the quote-aware lex and a naive whitespace split: a lexer divergence can only over-reject.
  for (const words of [lexInstructionWords(rest), naiveInstructionWords(rest)]) {
    checkFetchingWords(keyword, words, line, stages, violations)
  }
}

interface InstructionWords {
  readonly flags: ReadonlyArray<{ readonly name: string; readonly value: string }>
  readonly args: readonly string[]
  /** Raw text from the first non-flag word (exec-form JSON detection). */
  readonly argsText: string
}

function checkFetchingWords(
  keyword: string,
  words: InstructionWords,
  line: number,
  stages: BuildStages,
  violations: LabDockerfileViolation[],
): void {
  const push = (rule: LabDockerfileRule) => {
    if (!violations.some(v => v.line === line && v.rule === rule)) violations.push({ line, rule })
  }
  if (keyword === 'COPY' || keyword === 'ADD') {
    for (const flag of words.flags) {
      if (flag.name === 'from' && !isLocalStageRef(flag.value, stages)) push('non_local_from_ref')
    }
  }
  if (keyword === 'ADD') {
    const sources = words.argsText.startsWith('[')
      ? jsonFormWords(words.argsText, words.args)
      : words.args
    for (const source of sources) {
      if (source.includes('$')) push('variable_add_source')
      else if (isRemoteAddSource(source)) push('remote_add_source')
    }
  }
  if (keyword === 'RUN') {
    for (const flag of words.flags) {
      if (flag.name === 'mount') {
        for (const rule of runMountViolations(flag.value, stages)) push(rule)
      }
      const network = flag.value.toLowerCase()
      if (flag.name === 'network' && network !== 'none' && network !== 'default')
        push('non_isolated_run_network')
    }
  }
}

/**
 * Quote-aware word lex (quotes removed, `\` escapes the next char, like the daemon's word lexer: `h"ttps"://` is
 * `https://`, `--mount="id=x, type=secret"` is ONE flag word).
 */
function lexInstructionWords(rest: string): InstructionWords {
  const words: Array<{ word: string; start: number }> = []
  let current: { word: string; start: number } | null = null
  let quote: string | null = null
  for (let i = 0; i < rest.length; i += 1) {
    const ch = rest.charAt(i)
    if (quote === null && /\s/.test(ch)) {
      if (current !== null) words.push(current)
      current = null
      continue
    }
    current ??= { word: '', start: i }
    if (ch === '\\') {
      i += 1
      current.word += rest.charAt(i)
    } else if (quote === null && (ch === '"' || ch === "'")) quote = ch
    else if (ch === quote) quote = null
    else current.word += ch
  }
  if (current !== null) words.push(current)
  return toInstructionWords(rest, words)
}

/** Plain whitespace split with every quote / backslash dropped. */
function naiveInstructionWords(rest: string): InstructionWords {
  const words: Array<{ word: string; start: number }> = []
  for (const match of rest.matchAll(/\S+/g)) {
    words.push({ word: match[0].replace(/["'\\]/g, ''), start: match.index })
  }
  return toInstructionWords(rest, words)
}

/** Leading `--name[=value]` words become flags (lower-cased names); the rest are args. */
function toInstructionWords(
  rest: string,
  words: ReadonlyArray<{ word: string; start: number }>,
): InstructionWords {
  const flags: Array<{ name: string; value: string }> = []
  let index = 0
  for (; index < words.length; index += 1) {
    const word = words[index]?.word ?? ''
    if (!word.startsWith('--')) break
    const eq = word.indexOf('=')
    flags.push({
      name: (eq === -1 ? word.slice(2) : word.slice(2, eq)).toLowerCase(),
      value: eq === -1 ? '' : word.slice(eq + 1),
    })
  }
  const firstArg = words[index]
  return {
    flags,
    args: words.slice(index).map(w => w.word),
    argsText: firstArg === undefined ? '' : rest.slice(firstArg.start).trim(),
  }
}

/** Exec-form words decoded like the daemon (`\u003a` escapes included); invalid JSON is shell form to it too. */
function jsonFormWords(argsText: string, shellWords: readonly string[]): readonly string[] {
  try {
    const parsed: unknown = JSON.parse(argsText)
    if (Array.isArray(parsed) && parsed.every(item => typeof item === 'string')) return parsed
    return shellWords
  } catch (err) {
    if (!(err instanceof SyntaxError)) throw err
    return shellWords
  }
}

function isRemoteAddSource(source: string): boolean {
  return (
    URL_SCHEME_SOURCE.test(source) ||
    SCP_LIKE_SOURCE.test(source) ||
    GIT_REPO_SOURCE.test(source) ||
    GITHUB_SHORTHAND_SOURCE.test(source)
  )
}

/** A `--from` / mount `from=` ref is local only when it names an already-declared stage alias or stage index. */
function isLocalStageRef(rawRef: string, stages: BuildStages): boolean {
  const ref = rawRef.toLowerCase()
  if (ref === '') return false
  if (STAGE_INDEX.test(ref)) return Number(ref) < stages.count
  return stages.aliases.has(ref)
}

function runMountViolations(spec: string, stages: BuildStages): LabDockerfileRule[] {
  const rules: LabDockerfileRule[] = []
  for (const field of spec.split(',')) {
    const eq = field.indexOf('=')
    const key = (eq === -1 ? field : field.slice(0, eq)).trim().toLowerCase()
    const value = eq === -1 ? '' : field.slice(eq + 1).trim()
    // ssh / secret mounts hand host credentials to the build; `from=` on bind/cache mounts pulls like `--from`.
    if (key === 'type' && (value.toLowerCase() === 'ssh' || value.toLowerCase() === 'secret')) {
      rules.push('credential_mount')
    }
    if (key === 'from' && !isLocalStageRef(value, stages)) rules.push('non_local_from_ref')
  }
  return rules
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

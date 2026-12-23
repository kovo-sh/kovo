import { chmodSync, chownSync, mkdirSync, mkdtempSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { isAbsolute, join } from 'node:path'
import { awaitOriginRecovery, recordOriginBootFacts } from './boundary/transport/origin-recovery-probe.ts'
import { parseComposeDocument } from './compose-parse.ts'
import { runEngineArgv, runEngineArgvSync } from './runtime/lab/container-engine-runner.ts'
import type { SandboxRuleRole } from './runtime/lab/sandbox-rule.ts'
import { MAX_SERVICE_COUNT } from './core/compose/compose-parse-limits.ts'
import type { ComposeHealthcheckSpec, ParsedComposeDocument } from './compose-parse.ts'
import { choosePrimaryService, validateComposeServiceSource } from './runtime/lab/lab-proxy-compose.ts'
import { LAB_FORK_SOCKET_FILE } from './runtime/lab/lab-proxy-relay.ts'
import type { LabProxyRunArgsInput } from './runtime/lab/lab-proxy-relay.ts'
import {
  LAB_EGRESS_PREAMBLE_HOST,
  LAB_EGRESS_SINK_ALIAS,
  LAB_EGRESS_SINK_PORT,
  LAB_EGRESS_SINK_SOCKET_FILE,
} from './runtime/lab/lab-proxy-egress-sink.ts'
import { labOwnerLabelArgs } from './runtime/lab/lab-proxy-container-args.ts'
import {
  isForbiddenComposeKey,
  LAB_CONTAINER_USER_ENV,
  LAB_LABELS,
  LAB_PROXY_DIR_PREFIX,
  LAB_RELAY_ROLES,
  SAFE_SERVICE_NAME,
  assertSafeLabImageReference,
  assertValidNonRootNumericUser,
  composeHealthcheckToSpec,
  validateEnvMap,
} from './runtime/lab/lab-proxy-spec.ts'
import type { LabConfig, LabServiceSpec } from './runtime/lab/lab-proxy-spec.ts'

// Backward-compatible facade: cohesive lab helpers live in `./runtime/lab/lab-proxy-*.ts`. Code that
// reads `process.env`, holds a baselined cap/slice, or dials raw `fetch` stays pinned here.
export {
  LAB_CONTAINER_USER_ENV,
  LAB_DB_VOLUMES_ENV,
  LAB_LABELS,
  LAB_PATHS,
  LAB_PROXY_IMAGE_ENV,
  SAFE_ENV_KEY,
  SAFE_SERVICE_NAME,
  assertSafeLabImageReference,
  deriveHealthPathFromHealthcheck,
  validateEnvMap,
} from './runtime/lab/lab-proxy-spec.ts'
export type { DockerRunner, LabConfig, LabServiceHealthcheck, LabServiceSpec } from './runtime/lab/lab-proxy-spec.ts'
export { choosePrimaryService } from './runtime/lab/lab-proxy-compose.ts'
export {
  buildLabContainerRunArgs,
  buildLabNetworkCreateArgs,
  buildSyntheticEnvArgs,
  buildWritableDataOverlay,
  defaultLabDatabasePort,
  detectLabDatabaseKind,
  labDataVolumeName,
  normalizeImageRepository,
  rewriteSqliteDatabaseUrl,
} from './runtime/lab/lab-proxy-container-args.ts'
export type {
  LabContainerRunArgsInput,
  LabDatabaseKind,
  LabWritableOverlay,
  LabWritableOverlayInput,
} from './runtime/lab/lab-proxy-container-args.ts'
export {
  createLoopbackSocketForwarder,
  labProxySocketMode,
  safeRemoveLabTempDir,
  validateLabRunId,
  waitForContainerPort,
  waitForLabProxySocket,
  writeLabProxyTarget,
} from './runtime/lab/lab-proxy-relay.ts'
export type { LabProxyRunArgsInput } from './runtime/lab/lab-proxy-relay.ts'

/** Lab containers per run share the Compose service cap (one registered limit, `compose-parse-limits.ts`). */
export const MAX_LAB_CONTAINERS = MAX_SERVICE_COUNT

/** Proxy container image: a known-good Node runtime that runs only the trusted relay script. */
export const LAB_PROXY_IMAGE_DEFAULT = 'node:24-bookworm-slim'

/** Dedicated unprivileged uid:gid (`nobody:nogroup`) that owns no Kovo host files. */
export const DEFAULT_UNPRIVILEGED_LAB_USER = '65534:65534'

/**
 * Choose the non-root user lab containers run as. Defaults to the invoking uid:gid so a bind
 * mounted, owner-only IAST telemetry dir or proxy handshake dir stays writable without world
 * permissions; when Kovo itself runs as root the container falls back to nobody:nogroup.
 */
export function resolveLabContainerUser(env: NodeJS.ProcessEnv = process.env): string {
  const override = env[LAB_CONTAINER_USER_ENV]?.trim()
  const candidate = override && override.length > 0
    ? override
    : (() => {
      const uid = typeof process.getuid === 'function' ? process.getuid() : undefined
      if (uid === undefined || uid === 0) return DEFAULT_UNPRIVILEGED_LAB_USER
      const gid = typeof process.getgid === 'function' ? process.getgid() : uid
      return `${uid}:${gid}`
    })()
  return assertValidNonRootNumericUser(candidate, LAB_CONTAINER_USER_ENV)
}

/**
 * Resolve the non-root user for untrusted lab service containers (compose / repo workloads).
 * Runs as the dedicated unprivileged `65534:65534` user (which owns no Kovo host files) by default;
 * falls back to `resolveLabContainerUser(env)` only when `KOVO_LAB_USER` is explicitly set by the
 * operator.
 */
export function resolveLabServiceContainerUser(env: NodeJS.ProcessEnv = process.env): string {
  const override = env[LAB_CONTAINER_USER_ENV]?.trim()
  if (override && override.length > 0) {
    return resolveLabContainerUser(env)
  }
  return DEFAULT_UNPRIVILEGED_LAB_USER
}

// ===========================================================================
// Compose & service spec validation
// ===========================================================================


export function validateRawServiceObject(raw: Record<string, unknown>, fallbackName?: string): LabServiceSpec {
  const name = String(raw.name ?? fallbackName ?? '').trim()
  if (!SAFE_SERVICE_NAME.test(name)) {
    throw new Error(`Invalid lab service name "${name}": must match ${SAFE_SERVICE_NAME.source}.`)
  }

  for (const key of Object.keys(raw)) {
    const lower = key.toLowerCase()
    if (isForbiddenComposeKey(lower)) {
      const val = raw[key]
      const isEmptyList = Array.isArray(val) && val.length === 0
      const isFalseFlag = lower === 'privileged' && (val === false || val === 'false')
      if (!isEmptyList && !isFalseFlag) {
        throw new Error(`Forbidden unsafe compose directive "${key}" rejected on lab service "${name}".`)
      }
    }
    // Explicit service objects have no mount lowering; volumes lower only through the compose LabBootPlan.
    if (lower === 'volumes' && raw[key] !== undefined && raw[key] !== null && !(Array.isArray(raw[key]) && raw[key].length === 0)) {
      throw new Error(`Forbidden unsafe volume directive rejected on lab service "${name}": declare mounts in compose.`)
    }
  }

  const envObj = (raw.env ?? raw.environment) as Record<string, string> | undefined
  if (envObj && typeof envObj === 'object' && !Array.isArray(envObj)) {
    validateEnvMap(envObj, `service "${name}"`)
  }

  const internalPort = raw.internalPort !== undefined ? Number(raw.internalPort) : undefined
  if (internalPort !== undefined && (!Number.isInteger(internalPort) || internalPort < 1 || internalPort > 65_535)) {
    throw new Error(`Invalid internalPort "${raw.internalPort}" on lab service "${name}".`)
  }

  const dockerfile = typeof raw.dockerfile === 'string' && raw.dockerfile.trim()
    ? raw.dockerfile.trim()
    : undefined
  if (dockerfile && (dockerfile.startsWith('/') || dockerfile.includes('..') || dockerfile.includes('\0'))) {
    throw new Error(`Unsafe dockerfile path "${dockerfile}" rejected on lab service "${name}".`)
  }

  const rawCommand = raw.command ?? raw.startCommand
  let command: string | string[] | undefined
  if (Array.isArray(rawCommand)) {
    command = rawCommand.map(v => String(v))
  } else if (typeof rawCommand === 'string' && rawCommand.trim()) {
    command = rawCommand.trim()
  }

  const rawEntrypoint = raw.entrypoint
  let entrypoint: string | string[] | undefined
  if (Array.isArray(rawEntrypoint)) {
    entrypoint = rawEntrypoint.map(v => String(v))
  } else if (typeof rawEntrypoint === 'string' && rawEntrypoint.trim()) {
    entrypoint = rawEntrypoint.trim()
  }

  const rawDeps = raw.dependsOn ?? raw.depends_on
  const dependsOn = Array.isArray(rawDeps)
    ? rawDeps.map(d => String(d).trim()).filter(Boolean)
    : undefined

  const rawAliases = raw.networkAliases
  const networkAliases = Array.isArray(rawAliases)
    ? rawAliases.map(alias => String(alias).trim()).filter(alias => SAFE_SERVICE_NAME.test(alias)).slice(0, 8)
    : undefined

  const rawHealthcheck = raw.healthcheck
  const healthcheck = rawHealthcheck && typeof rawHealthcheck === 'object' && !Array.isArray(rawHealthcheck)
    ? composeHealthcheckToSpec(rawHealthcheck as ComposeHealthcheckSpec)
    : undefined

  let image: string | undefined
  if (raw.image !== undefined && raw.image !== null) {
    if (typeof raw.image !== 'string') {
      throw new Error(`Unsafe lab service "${name}" image reference rejected: image reference must be a string.`)
    }
    if (raw.image.length > 0) {
      image = assertSafeLabImageReference(raw.image, `lab service "${name}"`)
    }
  }

  const startCommand = typeof raw.startCommand === 'string' && raw.startCommand.trim() ? raw.startCommand.trim() : undefined
  const healthPath = typeof raw.healthPath === 'string' && raw.healthPath.trim() ? raw.healthPath.trim() : undefined
  const env = envObj && typeof envObj === 'object' && !Array.isArray(envObj) ? { ...envObj } : undefined
  const memoryLimit = typeof raw.memoryLimit === 'string' && raw.memoryLimit.trim() ? raw.memoryLimit.trim() : undefined
  const cpus = typeof raw.cpus === 'string' && raw.cpus.trim() ? raw.cpus.trim() : undefined
  const pidsLimit = typeof raw.pidsLimit === 'number' && Number.isInteger(raw.pidsLimit) ? raw.pidsLimit : undefined
  return {
    name,
    ...(internalPort !== undefined ? { internalPort } : {}),
    ...(image !== undefined ? { image: image } : {}),
    ...(dockerfile !== undefined ? { dockerfile: dockerfile } : {}),
    ...(startCommand !== undefined ? { startCommand: startCommand } : {}),
    ...(command !== undefined ? { command: command } : {}),
    ...(entrypoint !== undefined ? { entrypoint: entrypoint } : {}),
    ...(healthPath !== undefined ? { healthPath: healthPath } : {}),
    ...(healthcheck !== undefined ? { healthcheck: healthcheck } : {}),
    ...(env !== undefined ? { env: env } : {}),
    ...(memoryLimit !== undefined ? { memoryLimit: memoryLimit } : {}),
    ...(cpus !== undefined ? { cpus: cpus } : {}),
    ...(pidsLimit !== undefined ? { pidsLimit: pidsLimit } : {}),
    ...(dependsOn !== undefined ? { dependsOn: dependsOn } : {}),
    ...(networkAliases !== undefined ? { networkAliases: networkAliases } : {}),
  }
}

/**
 * Validate and sanitize an already-parsed Compose document (e.g. returned by `parseComposeInWorker`).
 * Never touches raw YAML or `process.env` on the main event loop.
 */
export function sanitizeParsedComposeDocument(document: ParsedComposeDocument): LabServiceSpec[] {
  if (document.services.length > MAX_LAB_CONTAINERS) {
    throw new Error(`Lab stack exceeds maximum limit of ${MAX_LAB_CONTAINERS} containers per run (got ${document.services.length}).`)
  }
  return document.services.map(validateComposeServiceSource)
}

/**
 * Parse and sanitize a Docker Compose document. Replaces the v5 indentation-regex parser with the
 * bounded YAML parser in `compose-parse.ts`; every security decision stays in this module.
 * Never defaults to or forwards host `process.env` into `${VAR}` interpolation.
 */
export function parseAndSanitizeComposeYaml(
  yamlText: string,
  options: { env?: Record<string, string | undefined>; maxServices?: number } = {},
): LabServiceSpec[] {
  const safeEnv = options.env && options.env !== process.env ? options.env : {}
  const document = parseComposeDocument(yamlText, {
    env: safeEnv,
    maxServices: options.maxServices ?? MAX_LAB_CONTAINERS,
  })
  return sanitizeParsedComposeDocument(document)
}

// ===========================================================================
// Loopback -> proxy-container relay script & proxy container argv
// ===========================================================================

/**
 * Trusted relay script executed by the proxy container. It has no user input: it binds a Unix
 * socket inside the bind-mounted proxy dir, re-reads the target file for every connection (so a
 * patch rebuild can retarget it without restarting the proxy), and pipes bytes to the service by
 * container DNS name on the internal network. No host TCP port is ever published.
 */
export const LAB_PROXY_SCRIPT = [
  "const net=require('net'),fs=require('fs')",
  "const dir='/kovo-proxy'",
  "const sock=dir+'/proxy.sock'",
  "const targetFile=dir+'/target'",
  "function target(){",
  "  try{",
  "    const raw=fs.readFileSync(targetFile,'utf8').trim()",
  "    const idx=raw.lastIndexOf(':')",
  "    if(idx>0){",
  "      const host=raw.slice(0,idx)",
  "      const port=Number(raw.slice(idx+1))",
  "      if(/^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$/.test(host)&&Number.isInteger(port)&&port>0&&port<65536)return{host,port}",
  "    }",
  "  }catch{}",
  "  return{host:process.env.KOVO_PROXY_TARGET_HOST||'127.0.0.1',port:Number(process.env.KOVO_PROXY_TARGET_PORT||'8080')}",
  "}",
  "const sockMode=process.env.KOVO_PROXY_SOCKET_MODE==='666'?0o666:0o600",
  "try{fs.unlinkSync(sock)}catch{}",
  "net.createServer(client=>{",
  "  const {host,port}=target()",
  "  const upstream=net.connect({host,port})",
  "  const teardown=()=>{try{client.destroy()}catch{};try{upstream.destroy()}catch{}}",
  "  client.pipe(upstream)",
  "  upstream.pipe(client)",
  "  client.on('error',teardown)",
  "  upstream.on('error',teardown)",
  "  client.on('close',()=>{try{upstream.destroy()}catch{}})",
  "  upstream.on('close',()=>{try{client.destroy()}catch{}})",
  "  upstream.setTimeout(120000,teardown)",
  "  client.setTimeout(120000,teardown)",
  "}).listen(sock,()=>{",
  "  try{fs.chmodSync(sock,sockMode)}catch{}",
  "  console.log('kovo-lab-proxy-ready')",
  "})",
  // Reverse egress sink: lab peers dial the proxy; the kernel-observed peer IP precedes every relayed byte.
  "const egressPort=Number(process.env.KOVO_PROXY_EGRESS_PORT||'0')",
  "if(Number.isInteger(egressPort)&&egressPort>0)net.createServer(client=>{",
  "  const upstream=net.connect({path:dir+'/" + LAB_EGRESS_SINK_SOCKET_FILE + "'})",
  "  upstream.write('CONNECT '+String(client.remoteAddress||'')+':'+egressPort+' HTTP/1.1\\r\\nHost: " +
    LAB_EGRESS_PREAMBLE_HOST + "\\r\\n\\r\\n')",
  "  const teardown=()=>{try{client.destroy()}catch{};try{upstream.destroy()}catch{}}",
  "  client.pipe(upstream)",
  "  upstream.pipe(client)",
  "  for(const s of [client,upstream]){s.on('error',teardown);s.on('close',teardown);s.setTimeout(120000,teardown)}",
  "}).listen(egressPort,'0.0.0.0')",
  // Fork universes: ONE host-written `FORK <id>\n` preamble (<= 70 bytes) names a host-written `fork-<id>.target`;
  // an unknown / malformed id is refused (never the live target, never an env fallback).
  "const forkSock=dir+'/" + LAB_FORK_SOCKET_FILE + "'",
  "function forkTarget(id){",
  "  try{",
  "    const raw=fs.readFileSync(dir+'/fork-'+id+'.target','utf8').trim()",
  "    const idx=raw.lastIndexOf(':'),host=raw.slice(0,idx),port=Number(raw.slice(idx+1))",
  "    if(idx>0&&/^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$/.test(host)&&Number.isInteger(port)&&port>0&&port<65536)return{host,port}",
  "  }catch{}",
  "  return null",
  "}",
  "try{fs.unlinkSync(forkSock)}catch{}",
  "net.createServer(client=>{",
  "  let head=Buffer.alloc(0)",
  "  const refuse=()=>{try{client.destroy()}catch{}}",
  "  client.on('error',refuse)",
  "  client.setTimeout(120000,refuse)",
  "  const onData=chunk=>{",
  "    head=Buffer.concat([head,chunk])",
  "    const nl=head.indexOf(10)",
  "    if(nl<0){if(head.length>70)refuse();return}",
  "    client.removeListener('data',onData)",
  "    client.pause()",
  "    const m=/^FORK ([a-z0-9][a-z0-9_-]{0,63})$/.exec(head.subarray(0,nl).toString('latin1'))",
  "    const t=m?forkTarget(m[1]):null",
  "    if(!t)return refuse()",
  "    const upstream=net.connect({host:t.host,port:t.port})",
  "    const teardown=()=>{try{client.destroy()}catch{};try{upstream.destroy()}catch{}}",
  "    if(nl+1<head.length)upstream.write(head.subarray(nl+1))",
  "    client.pipe(upstream)",
  "    upstream.pipe(client)",
  "    for(const s of [client,upstream]){s.on('error',teardown);s.on('close',teardown);s.setTimeout(120000,teardown)}",
  "  }",
  "  client.on('data',onData)",
  "}).listen(forkSock,()=>{",
  "  try{fs.chmodSync(forkSock,sockMode)}catch{}",
  "})",
].join('\n')

/**
 * Pure builder for the proxy container argv. The proxy is on the same `--internal` user-defined
 * network as the lab services (so it resolves them by container DNS), carries the run label plus
 * the supervisor's owner-identity labels for reaping, runs non-root with all capabilities dropped,
 * and publishes zero ports.
 */
export function buildLabProxyRunArgs(input: LabProxyRunArgsInput): string[] {
  const image = assertSafeLabImageReference(input.image ?? LAB_PROXY_IMAGE_DEFAULT, 'lab proxy')
  const containerUser = assertValidNonRootNumericUser(input.user, LAB_CONTAINER_USER_ENV)
  if (!SAFE_SERVICE_NAME.test(input.targetHost) && !/^\d{1,3}(?:\.\d{1,3}){3}$/.test(input.targetHost)) {
    throw new Error(`Unsafe lab proxy target host "${input.targetHost}" rejected.`)
  }
  if (!Number.isInteger(input.targetPort) || input.targetPort < 1 || input.targetPort > 65_535) {
    throw new Error(`Unsafe lab proxy target port "${input.targetPort}" rejected.`)
  }
  if (!isAbsolute(input.proxyDir) || input.proxyDir.includes(',') || input.proxyDir.includes('\0')) {
    throw new Error('Lab proxy dir must be a clean absolute path.')
  }
  return [
    'run', '-d',
    '--pull=never',
    '--name', input.containerName,
    '--network', input.networkName,
    '--network-alias', LAB_EGRESS_SINK_ALIAS,
    '--user', containerUser,
    '--cap-drop', 'ALL',
    '--security-opt', 'no-new-privileges',
    '--log-driver', 'none',
    '--read-only',
    '--tmpfs', '/tmp:rw,nosuid,nodev,size=16m',
    '--memory', input.memoryLimit ?? '128m',
    '--memory-swap', input.memoryLimit ?? '128m',
    '--cpus', input.cpus ?? '0.5',
    '--pids-limit', String(input.pidsLimit ?? 64),
    '--label', `${LAB_LABELS.lab}=1`,
    '--label', `${LAB_LABELS.run}=${input.runId}`,
    '--label', `${LAB_LABELS.role}=${LAB_RELAY_ROLES.proxy}`,
    ...labOwnerLabelArgs(input.ownerLabels),
    '--mount', `type=bind,source=${input.proxyDir},target=/kovo-proxy`,
    '-e', 'KOVO_PROXY_SOCKET_MODE=' + input.socketMode,
    '-e', 'KOVO_PROXY_TARGET_HOST=' + input.targetHost,
    '-e', 'KOVO_PROXY_TARGET_PORT=' + String(input.targetPort),
    '-e', 'KOVO_PROXY_EGRESS_PORT=' + String(LAB_EGRESS_SINK_PORT),
    '--',
    image,
    'node', '-e', LAB_PROXY_SCRIPT,
  ]
}

/** Create the owner-only proxy handshake dir (socket + target file live here). */
export function createLabProxyDir(
  runId: string,
  containerUser = resolveLabContainerUser(),
  baseDir = tmpdir(),
): string {
  mkdirSync(baseDir, { recursive: true, mode: 0o755 })
  const hostUid = typeof process.getuid === 'function' ? process.getuid() : undefined
  const containerUid = Number(containerUser.split(':')[0])
  if (hostUid !== undefined && hostUid !== 0 && containerUid !== hostUid) {
    throw new Error(
      `Lab proxy handshake dir must be writable by the lab container user (uid ${containerUid}); ` +
      `Kovo runs as uid ${hostUid}. Set ${LAB_CONTAINER_USER_ENV}=${hostUid}:${containerUser.split(':')[1]} ` +
      'or run Kovo as root.',
    )
  }
  const slug = runId.replace(/[^a-z0-9]/gi, '').slice(0, 12).toLowerCase() || 'run'
  const dir = mkdtempSync(join(baseDir, `${LAB_PROXY_DIR_PREFIX}${slug}-`))
  chmodSync(dir, 0o700)
  if (hostUid === 0) {
    const [uidRaw, gidRaw] = containerUser.split(':')
    try { chownSync(dir, Number(uidRaw), Number(gidRaw)) } catch { /* perms stay 0700 */ }
  }
  return dir
}

export async function waitForHealthCheck(
  origin: string,
  healthPath: string,
  timeoutMs: number,
  /** When the caller's first health probe of this boot started: sliced discovery probes share one clock origin. */
  bootStartedAtMs: number,
  signal?: AbortSignal,
): Promise<void> {
  const path = healthPath.startsWith('/') ? healthPath : '/' + healthPath
  const url = `${origin}${path}`
  const outcome = await awaitOriginRecovery(url, timeoutMs, signal)
  if (outcome.kind === 'recovered') {
    // The run's restart grace and recovery probe reuse this measured boot and the path the target answered on.
    recordOriginBootFacts(origin, { healthPath: path, observedColdBootMs: Date.now() - bootStartedAtMs })
    return
  }
  signal?.throwIfAborted()
  const lastError = outcome.kind === 'unrecovered' ? outcome.lastError : 'aborted'
  throw new Error(`Lab target health check timed out after ${timeoutMs}ms at ${url} (${lastError}).`)
}

export function resolveLabStackServices(params: {
  labConfig: LabConfig
  composeYaml?: string
  composeDocument?: ParsedComposeDocument
  env?: NodeJS.ProcessEnv
}): { services: LabServiceSpec[]; primaryService: LabServiceSpec; sidecarServices: LabServiceSpec[] } {
  const { labConfig, composeYaml, composeDocument, env } = params
  validateEnvMap(labConfig.env, 'labConfig.env')
  const validatedLabImage = labConfig.image !== undefined && labConfig.image !== ''
    ? assertSafeLabImageReference(labConfig.image, 'labConfig.image')
    : undefined

  const safeEnv = env && env !== process.env ? env : {}
  const composeServices = composeDocument !== undefined
    ? sanitizeParsedComposeDocument(composeDocument)
    : composeYaml !== undefined
      ? parseAndSanitizeComposeYaml(composeYaml, { env: safeEnv })
      : undefined

  let explicitServices: LabServiceSpec[] | undefined
  if (Array.isArray(labConfig.services) && labConfig.services.length > 0) {
    if (labConfig.services.length > MAX_LAB_CONTAINERS) {
      throw new Error(`Lab stack exceeds maximum limit of ${MAX_LAB_CONTAINERS} containers per run (got ${labConfig.services.length}).`)
    }
    explicitServices = labConfig.services.map(raw =>
      validateRawServiceObject(raw as unknown as Record<string, unknown>),
    )
  }

  const services: LabServiceSpec[] = explicitServices
    ?? composeServices
    ?? [{
      name: 'app',
      internalPort: labConfig.internalPort ?? 8080,
      healthPath: labConfig.healthPath ?? '/health',
      ...(validatedLabImage !== undefined ? { image: validatedLabImage } : {}),
      ...(labConfig.dockerfile !== undefined ? { dockerfile: labConfig.dockerfile } : {}),
      ...(labConfig.startCommand !== undefined ? { startCommand: labConfig.startCommand } : {}),
      ...(labConfig.env !== undefined ? { env: labConfig.env } : {}),
      ...(labConfig.memoryLimit !== undefined ? { memoryLimit: labConfig.memoryLimit } : {}),
      ...(labConfig.cpus !== undefined ? { cpus: labConfig.cpus } : {}),
      ...(labConfig.pidsLimit !== undefined ? { pidsLimit: labConfig.pidsLimit } : {}),
    }]

  if (services.length > MAX_LAB_CONTAINERS) {
    throw new Error(`Lab stack exceeds maximum limit of ${MAX_LAB_CONTAINERS} containers per run (got ${services.length}).`)
  }

  const primaryService = choosePrimaryService(services, labConfig)
  const sidecarServices = services.filter(s => s !== primaryService)
  return { services, primaryService, sidecarServices }
}

export function runDocker(
  args: string[],
  signal?: AbortSignal,
  role: SandboxRuleRole = 'lab',
): Promise<string> {
  return runEngineArgv(args, signal, role, process.env)
}

export function spawnDockerSync(args: string[], timeoutMs = 5_000): string {
  return runEngineArgvSync(args, timeoutMs, process.env)
}

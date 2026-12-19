/**
 * `kovo scan` lab-seed wiring: the published `kovo seed apply` generation a `--seed-manifest` scan consumes, plus the
 * run-boundary fixture primitives around it.
 *
 * - Run-boundary snapshot: {@link openCliLabSeed} clones the generation dir into
 *   `$HOME/.cache/kovo/fixture-snapshots/<token>/` (per-file reflink, else a byte copy; the raw `cloneStrategy` and
 *   `cloneMs` are recorded), writes a sha256 snapshot manifest, and re-verifies the clone against its digest before
 *   the scan reads a byte. The scan reads ONLY the verified clone; at the run boundary the source generation is
 *   re-hashed and every drifted / missing entry is restored from the clone (then re-verified). Nothing lands in `/tmp`.
 * - OIDC survival: the generation's `ext-host-state.json` is rehydrated (`LabExternalServicesHost.load` on a private
 *   0600 copy) and must serve OIDC discovery whose `jwks_uri` sits under the persisted `kovo-ext` issuer origin, and
 *   whose JWKS carries the persisted signing key, before the scan starts (fail closed otherwise).
 * - Every acquisition is released in reverse order on any failure, so a refused open leaves no listener or snapshot.
 */
import { createHash } from 'node:crypto'
import {
  chmodSync,
  closeSync,
  constants as fsConstants,
  copyFileSync,
  fstatSync,
  lstatSync,
  mkdirSync,
  openSync,
  readdirSync,
  readFileSync,
  renameSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { homedir } from 'node:os'
import { join, relative, resolve } from 'node:path'
import { spawnSync } from 'node:child_process'
import { fileURLToPath } from 'node:url'
import { z } from 'zod'
import { projectSeedManifestIntake } from '../../src/server/engine/coding-swarm/seed-manifest-intake.ts'
import type { SeedManifest } from '../../src/server/engine/coding-swarm/shared-plane-surface.ts'
import { createProjectPersona } from '../../src/server/boundary/custody/vault.ts'
import { personaPlantedRow } from '../../src/domain.ts'
import { readSeedManifest } from '../../src/server/runtime/lab/lab-seed-orchestrator.ts'
import { LabExternalServicesHost } from '../../src/server/runtime/lab/lab-external-host.ts'
import { createLabSocketDir } from '../../src/server/runtime/lab/lab-socket-dir.ts'
import type { SeededPersonaSummary } from '../../src/server/runtime/lab/lab-runner-types.ts'
import { labBootTimeoutMs } from '../../src/server/lab-runner.ts'
import type { LabRunner } from '../../src/server/lab-runner.ts'
import type { LabRunExtServicesBinding } from '../../src/server/runtime/lab/lab-run-ext-services.ts'
import type { LabConfig } from '../../src/server/runtime/lab/lab-proxy-spec.ts'
import { resolveLabColdBootDiscoveryMs } from '../../src/server/run-safety-budgets.ts'
import {
  resolveRuntimeModelProfiles,
  RuntimeModelProfileError,
} from '../../src/server/orchestration/resolve-runtime-profiles.ts'
import {
  privateModelProfiles,
  saveModelProfile,
} from '../../src/server/runtime/llm/model-settings.ts'
import type { Store } from '../../src/server/store.ts'
import { validateOriginForCli } from './cli-args.ts'
import { cliPersonaCreateInput, type ParsedStaticPersonaConfig } from './cli-persona-file.ts'

/**
 * Live boot generation of the lab serving a seeded origin, read independently of the published generation (production:
 * the Docker container publishing the origin, `observeSeedOriginBootGeneration`); a restarted lab yields a new id.
 */
export type CliSeedBootObserver = (origin: string) => Promise<string>

/** A verified `kovo seed apply` generation, staged for single-`runId` admission (vault + scope + lab provisioning). */
export interface CliSeedGeneration {
  readonly bootGenerationId: string
  readonly personas: ReadonlyArray<{
    readonly config: ParsedStaticPersonaConfig
    readonly summary: SeededPersonaSummary
  }>
  /** The verified manifest's canary-free plane projection; stamped on the run, published as `/kovo-shared/seed-manifest.json`. */
  readonly manifest: SeedManifest
}

/** `personas.json` custody bytes: opened `O_NOFOLLOW` (a symlink fails), then a regular file of exactly mode 0600. */
function readSeedCustodyFile(custodyPath: string): string {
  let fd: number
  try {
    fd = openSync(custodyPath, fsConstants.O_RDONLY | fsConstants.O_NOFOLLOW)
  } catch (err) {
    const code = (err as NodeJS.ErrnoException).code ?? 'open failed'
    throw new Error(
      `--seed-manifest: ${custodyPath} must be a regular file with mode 0600 (${code}).`,
    )
  }
  try {
    const stat = fstatSync(fd)
    if (!stat.isFile() || (stat.mode & 0o7777) !== 0o600)
      throw new Error(`--seed-manifest: ${custodyPath} must be a regular file with mode 0600.`)
    return readFileSync(fd, 'utf8')
  } finally {
    closeSync(fd)
  }
}

const dbPlantedCanaryEnvelope = z.looseObject({
  provenance: z.literal('db_plant'),
  ownerHandle: z.string(),
  canary: z.string(),
})

const seedCustodySchema = z.object({
  bootGenerationId: z.string().min(1),
  recipeSha256: z.string(),
  personas: z.array(
    z.object({
      handle: z.string().min(1),
      origin: z.string().min(1),
      cookies: z.array(z.object({ name: z.string(), value: z.string() })),
      headers: z.record(z.string(), z.string()),
    }),
  ),
  // A DB-planted canary must carry its host-attested row handle (fail closed otherwise); recipe canaries carry a slug.
  canaries: z.array(
    z.union([
      dbPlantedCanaryEnvelope.transform(dbPlantedCanaryRow),
      z.object({ slug: z.string(), ownerHandle: z.string(), canary: z.string() }),
    ]),
  ),
})

/**
 * C106 W1: a DB-planted custody canary's row handle rides WHOLE into the vault: everything beside the canary envelope
 * (`provenance`, `ownerHandle`, the informational `tenant`, `canary`) is the row, parsed strictly by the domain
 * `personaPlantedRow` (the lossless `PlantedRowCustody`, or a legacy `{ table, pk }`), so a partial row or a stray field
 * fails closed and no column / FK edge is ever dropped.
 */
function dbPlantedCanaryRow(
  {
    provenance,
    ownerHandle,
    canary,
    tenant: _tenant,
    ...row
  }: z.infer<typeof dbPlantedCanaryEnvelope>,
  ctx: z.RefinementCtx,
) {
  const parsed = personaPlantedRow.safeParse({ plaintext: canary, ...row })
  if (parsed.success) return { provenance, ownerHandle, canary, row: parsed.data }
  ctx.addIssue({
    code: 'custom',
    message: `malformed DB-planted row handle: ${parsed.error.message}`,
  })
  return z.NEVER
}

/** The live session the vault replays: the seeded cookie jar, else the first (sorted) resolved header. */
function seededSessionCredential(
  handle: string,
  cookies: ReadonlyArray<{ name: string; value: string }>,
  headers: Readonly<Record<string, string>>,
): Pick<ParsedStaticPersonaConfig, 'authKind' | 'secret' | 'headerName' | 'headers'> {
  if (cookies.length > 0)
    return {
      authKind: 'cookie',
      secret: cookies.map(c => `${c.name}=${c.value}`).join('; '),
      headers: { ...headers },
    }
  const [first, ...rest] = Object.entries(headers).sort(([a], [b]) => a.localeCompare(b))
  if (!first)
    throw new Error(
      `--seed-manifest: persona "${handle}" has no seeded cookie jar or header session.`,
    )
  return {
    authKind: 'header',
    headerName: first[0],
    secret: first[1],
    headers: Object.fromEntries(rest),
  }
}

/**
 * Read a published generation fail-closed: `personas.json` must be a 0600 regular file, every persona must be bound
 * to one scan origin, the manifest must belong to the boot generation `observeBoot` reads LIVE from that origin's lab
 * (`readSeedManifest`; never the generation's own claim), custody and manifest must come from one apply, and an
 * optional recipe must match the seeded `recipeSha256`. Returns 100% of the manifest's verified personas or throws.
 */
export async function loadCliSeedGeneration(input: {
  dir: string
  recipePath?: string
  observeBoot: CliSeedBootObserver
  origins: readonly string[]
  localLab: boolean
}): Promise<CliSeedGeneration> {
  const custodyPath = join(input.dir, 'personas.json')
  const custody = seedCustodySchema.parse(JSON.parse(readSeedCustodyFile(custodyPath)) as unknown)
  const originOf = new Map(
    custody.personas.map(p => {
      const origin = validateOriginForCli(p.origin, input.localLab)
      if (!input.origins.includes(origin))
        throw new Error(
          `--seed-manifest: persona "${p.handle}" was seeded against ${origin}, which is not a scan --origin.`,
        )
      return [p.handle, origin] as const
    }),
  )
  const [labOrigin, ...otherOrigins] = [...new Set(originOf.values())]
  if (labOrigin === undefined || otherOrigins.length > 0)
    throw new Error('--seed-manifest: a generation must be seeded against exactly one lab origin.')
  const manifest = await readSeedManifest(input.dir, await input.observeBoot(labOrigin))
  if (
    manifest.recipeSha256 !== custody.recipeSha256 ||
    manifest.bootGenerationId !== custody.bootGenerationId
  )
    throw new Error(
      '--seed-manifest: personas.json and seed-manifest.json come from different seed applies.',
    )
  if (input.recipePath) {
    const recipeSha256 = createHash('sha256').update(readFileSync(input.recipePath)).digest('hex')
    if (recipeSha256 !== manifest.recipeSha256)
      throw new Error(
        '--seed-recipe: the --seed-manifest generation was seeded from another recipe.',
      )
  }
  const custodyOf = new Map(custody.personas.map(p => [p.handle, p]))
  const personas = manifest.personas.map(m => {
    const held = custodyOf.get(m.handle)
    if (!held)
      throw new Error(
        `--seed-manifest: verified persona "${m.handle}" has no custody entry in personas.json.`,
      )
    const config: ParsedStaticPersonaConfig = {
      handle: m.handle,
      roleLabel: m.roleLabel,
      tenantRef: m.tenantRef,
      privilege: m.privilege,
      originAllowlist: [labOrigin],
      canaryMarkers: custody.canaries.filter(c => c.ownerHandle === m.handle).map(c => c.canary),
      plantedRows: custody.canaries.flatMap(c =>
        'row' in c && c.ownerHandle === m.handle ? [c.row] : [],
      ),
      ...seededSessionCredential(m.handle, held.cookies, held.headers),
    }
    const summary: SeededPersonaSummary = {
      handle: m.handle,
      roleLabel: m.roleLabel,
      authKind: config.authKind,
      tenantRef: m.tenantRef,
      privilege: m.privilege,
    }
    return { config, summary }
  })
  return {
    bootGenerationId: manifest.bootGenerationId,
    personas,
    manifest: projectSeedManifestIntake(manifest),
  }
}

/** Vault every seeded persona into the project; the returned summaries carry the vault ids for the run scope. */
export function admitCliSeedPersonas(
  storage: Store,
  projectId: string,
  generation: CliSeedGeneration,
): SeededPersonaSummary[] {
  return generation.personas.map(({ config, summary }) => {
    const created = createProjectPersona(
      storage,
      cliPersonaCreateInput(config, projectId),
      config.headers,
      undefined,
      config.plantedRows,
    )
    return { ...summary, personaId: created.id }
  })
}

// ---- operator-bounded lab boot ------------------------------------------------------------------------------------

/**
 * Lab boot under an operator wall clock: an undeclared health wait is the registered cold-boot discovery budget
 * (`resolveLabColdBootDiscoveryMs`), and the whole-boot deadline (`labBootTimeoutMs`) never outlives the operator
 * timeout.
 */
export function resolveOperatorLabBoot(
  labConfig: Pick<LabConfig, 'buildTimeoutMs' | 'healthTimeoutMs' | 'services'>,
  operatorTimeoutMs: number,
): { healthTimeoutMs: number; bootTimeoutMs: number } {
  const healthTimeoutMs =
    labConfig.healthTimeoutMs ?? resolveLabColdBootDiscoveryMs(operatorTimeoutMs)
  const bootTimeoutMs = Math.min(
    operatorTimeoutMs,
    labBootTimeoutMs({ ...labConfig, healthTimeoutMs }),
  )
  return { healthTimeoutMs, bootTimeoutMs }
}

// ---- run-boundary fixture snapshot ----------------------------------------------------------------------------------

/** How the snapshot was cloned: `reflink` only when every file was a copy-on-write clone (raw, never inferred). */
export type FixtureCloneStrategy = 'reflink' | 'copy'

interface FixtureEntry {
  readonly path: string
  readonly bytes: number
  readonly mode: number
  readonly sha256: string
}

const snapshotManifestSchema = z.strictObject({
  version: z.literal(1),
  entries: z.array(
    z.strictObject({
      path: z.string().min(1),
      bytes: z.number().int().min(0),
      mode: z.number().int(),
      sha256: z.string().length(64),
    }),
  ),
  digest: z.string().length(64),
  cloneStrategy: z.enum(['reflink', 'copy']),
  cloneMs: z.number().min(0),
})

/** Telemetry a run-boundary snapshot reports (`summary.json` `fixtureSnapshot`). */
export interface FixtureSnapshotTelemetry {
  readonly cloneStrategy: FixtureCloneStrategy
  readonly cloneMs: number
  readonly manifestDigest: string
  readonly files: number
}

export interface FixtureRestoreOutcome {
  /** Generation entries rewritten from the verified snapshot (drifted or missing at the run boundary). */
  readonly restored: number
  /** Files in the generation dir the snapshot never held (reported, never deleted). */
  readonly extraEntries: number
}

export interface FixtureSnapshot {
  /** The verified clone the scan reads. */
  readonly dir: string
  readonly telemetry: FixtureSnapshotTelemetry
  /** Re-hash the source generation, restore drifted entries from the clone, and re-verify the digest. */
  restore(): FixtureRestoreOutcome
  /** Remove the snapshot (clone + manifest). */
  dispose(): void
}

/** `$HOME/.cache/kovo/fixture-snapshots` (operator cache; never `/tmp`). */
export function cliFixtureSnapshotRoot(): string {
  return join(homedir(), '.cache', 'kovo', 'fixture-snapshots')
}

const sha256File = (path: string): string =>
  createHash('sha256').update(readFileSync(path)).digest('hex')

/** Regular files under `dir` (sorted, relative); a symlink or special file fails closed. */
function listFixtureFiles(dir: string, base = dir): string[] {
  const out: string[] = []
  for (const dirent of readdirSync(dir, { withFileTypes: true })) {
    const abs = join(dir, dirent.name)
    if (dirent.isDirectory()) out.push(...listFixtureFiles(abs, base))
    else if (dirent.isFile()) out.push(relative(base, abs))
    else
      throw new Error(
        `FIXTURE_SNAPSHOT_UNSUPPORTED_ENTRY: ${relative(base, abs)} is not a regular file or directory.`,
      )
  }
  return out.sort()
}

function hashEntries(dir: string, paths: readonly string[]): FixtureEntry[] {
  return paths.map(path => {
    const abs = join(dir, path)
    const stat = lstatSync(abs)
    return { path, bytes: stat.size, mode: stat.mode & 0o777, sha256: sha256File(abs) }
  })
}

const entriesDigest = (entries: readonly FixtureEntry[]): string =>
  createHash('sha256').update(JSON.stringify(entries)).digest('hex')

/** Clone one file: copy-on-write reflink when the filesystem supports it, else a byte copy. Mode is preserved. */
function cloneFile(src: string, dst: string, mode: number): FixtureCloneStrategy {
  let strategy: FixtureCloneStrategy = 'reflink'
  try {
    copyFileSync(src, dst, fsConstants.COPYFILE_EXCL | fsConstants.COPYFILE_FICLONE_FORCE)
  } catch (err) {
    const code = (err as NodeJS.ErrnoException).code
    if (
      code !== 'ENOTSUP' &&
      code !== 'EOPNOTSUPP' &&
      code !== 'EXDEV' &&
      code !== 'ENOSYS' &&
      code !== 'EINVAL'
    )
      throw err
    copyFileSync(src, dst, fsConstants.COPYFILE_EXCL)
    strategy = 'copy'
  }
  chmodSync(dst, mode)
  return strategy
}

/** Verify the clone against its manifest: the manifest digest must cover its entries and every byte must match. */
function verifySnapshot(
  cloneDir: string,
  manifestPath: string,
): z.infer<typeof snapshotManifestSchema> {
  const manifest = snapshotManifestSchema.parse(
    JSON.parse(readFileSync(manifestPath, 'utf8')) as unknown,
  )
  const recorded = manifest.entries.map(e => ({
    path: e.path,
    bytes: e.bytes,
    mode: e.mode,
    sha256: e.sha256,
  }))
  const actual = hashEntries(cloneDir, listFixtureFiles(cloneDir))
  if (entriesDigest(recorded) !== manifest.digest || entriesDigest(actual) !== manifest.digest)
    throw new Error(
      'FIXTURE_SNAPSHOT_DIGEST_MISMATCH: the snapshot clone does not match its manifest digest.',
    )
  return manifest
}

/**
 * Snapshot `sourceDir` into `<root>/<token>/` and verify it before returning (fail closed: nothing is left on disk
 * when cloning or verification fails).
 */
export function snapshotFixtureDir(input: {
  sourceDir: string
  root: string
  token: string
}): FixtureSnapshot {
  const runDir = join(input.root, input.token)
  const cloneDir = join(runDir, 'gen')
  const manifestPath = join(runDir, 'snapshot-manifest.json')
  mkdirSync(input.root, { recursive: true, mode: 0o700 })
  mkdirSync(runDir, { mode: 0o700 })
  try {
    const entries = hashEntries(input.sourceDir, listFixtureFiles(input.sourceDir))
    const started = performance.now()
    const strategies = entries.map(e => {
      mkdirSync(join(cloneDir, e.path, '..'), { recursive: true, mode: 0o700 })
      return cloneFile(join(input.sourceDir, e.path), join(cloneDir, e.path), e.mode)
    })
    const cloneMs = Math.round((performance.now() - started) * 1000) / 1000
    const cloneStrategy: FixtureCloneStrategy =
      strategies.length > 0 && strategies.every(s => s === 'reflink') ? 'reflink' : 'copy'
    const digest = entriesDigest(entries)
    writeFileSync(
      manifestPath,
      JSON.stringify({ version: 1, entries, digest, cloneStrategy, cloneMs }),
      { mode: 0o600 },
    )
    verifySnapshot(cloneDir, manifestPath)
    return {
      dir: cloneDir,
      telemetry: { cloneStrategy, cloneMs, manifestDigest: digest, files: entries.length },
      restore: () => restoreFixtureDir(input.sourceDir, cloneDir, manifestPath),
      dispose: () => rmSync(runDir, { recursive: true, force: true }),
    }
  } catch (err) {
    rmSync(runDir, { recursive: true, force: true })
    throw err
  }
}

function restoreFixtureDir(
  sourceDir: string,
  cloneDir: string,
  manifestPath: string,
): FixtureRestoreOutcome {
  const manifest = verifySnapshot(cloneDir, manifestPath)
  const present = new Set(listFixtureFiles(sourceDir))
  let restored = 0
  for (const entry of manifest.entries) {
    const target = join(sourceDir, entry.path)
    const intact =
      present.has(entry.path) &&
      (lstatSync(target).mode & 0o777) === entry.mode &&
      sha256File(target) === entry.sha256
    if (intact) continue
    mkdirSync(join(target, '..'), { recursive: true, mode: 0o700 })
    const staged = `${target}.${process.pid}.restore`
    rmSync(staged, { force: true })
    cloneFile(join(cloneDir, entry.path), staged, entry.mode)
    renameSync(staged, target)
    restored += 1
  }
  const after = hashEntries(
    sourceDir,
    manifest.entries.map(e => e.path),
  )
  if (entriesDigest(after) !== manifest.digest)
    throw new Error(
      'FIXTURE_SNAPSHOT_RESTORE_FAILED: the restored generation does not match the snapshot digest.',
    )
  return {
    restored,
    extraEntries: [...present].filter(p => !manifest.entries.some(e => e.path === p)).length,
  }
}

// ---- ext-host OIDC survival -----------------------------------------------------------------------------------------

/** OIDC survival evidence for `summary.json` (issuer + discovered `jwks_uri`; no key material). */
export interface SeedExtOidcSurvival {
  readonly issuer: string
  readonly jwksUri: string
  readonly jwksKeys: number
}

async function fetchLoopbackJson(
  url: string,
  signal: AbortSignal,
): Promise<Record<string, unknown>> {
  const res = await fetch(url, { signal, redirect: 'error' })
  if (res.status !== 200)
    throw new Error(
      `SEED_EXT_OIDC_UNREACHABLE: ${new URL(url).pathname} answered HTTP ${res.status}.`,
    )
  const body: unknown = await res.json()
  if (!body || typeof body !== 'object')
    throw new Error(`SEED_EXT_OIDC_UNREACHABLE: ${new URL(url).pathname} is not a JSON object.`)
  return body as Record<string, unknown>
}

/**
 * Rehydrate the generation's ext host from a private 0600 copy of `ext-host-state.json` and prove its OIDC IdP
 * survived: `/.well-known/openid-configuration` (served over the host loopback listener) must name the persisted
 * issuer and a `jwks_uri` under that `kovo-ext` issuer origin, and the JWKS must carry the persisted signing key.
 */
export async function rehydrateSeedExtHost(input: {
  generationDir: string
  workDir: string
  socketBaseDir: string
  signal: AbortSignal
}): Promise<{
  oidc: SeedExtOidcSurvival
  binding: LabRunExtServicesBinding
  close(): Promise<void>
}> {
  const statePath = join(input.workDir, 'ext-host-state.json')
  copyFileSync(
    join(input.generationDir, 'ext-host-state.json'),
    statePath,
    fsConstants.COPYFILE_EXCL,
  )
  chmodSync(statePath, 0o600)
  const sockets = createLabSocketDir({
    baseDir: input.socketBaseDir,
    access: { kind: 'owner_only' },
  })
  let host: LabExternalServicesHost | null = null
  let closing: Promise<void> | null = null
  // Idempotent: the run's LabRunner (stop / stopAll) and the run-boundary seed close share this one teardown.
  const close = (): Promise<void> =>
    (closing ??= (async () => {
      try {
        await host?.close()
      } finally {
        sockets.remove()
      }
    })())
  try {
    host = await LabExternalServicesHost.load({
      statePath,
      socketDir: sockets.dir,
      loopback: 'enabled',
      nowMs: () => Date.now(),
    })
    const endpoints = await host.start()
    const loopback = endpoints.oidc.loopback
    if (loopback === null)
      throw new Error(
        'SEED_EXT_OIDC_UNREACHABLE: the rehydrated OIDC IdP bound no loopback listener.',
      )
    const issuer = new URL(host.oidc.issuer)
    const issuerPath = issuer.pathname.replace(/\/+$/, '')
    const onLoopback = (path: string) => `http://${loopback.host}:${loopback.port}${path}`
    const discovery = await fetchLoopbackJson(
      onLoopback(`${issuerPath}/.well-known/openid-configuration`),
      input.signal,
    )
    if (discovery.issuer !== host.oidc.issuer || typeof discovery.jwks_uri !== 'string')
      throw new Error(
        'SEED_EXT_OIDC_DRIFT: discovery does not name the persisted issuer and a jwks_uri.',
      )
    const jwksUri = new URL(discovery.jwks_uri)
    if (jwksUri.origin !== issuer.origin || !jwksUri.pathname.startsWith(`${issuerPath}/`))
      throw new Error(
        'SEED_EXT_OIDC_DRIFT: the discovered jwks_uri is not served by the persisted kovo-ext issuer.',
      )
    const jwks = await fetchLoopbackJson(onLoopback(jwksUri.pathname), input.signal)
    const jwksKeys = Array.isArray(jwks.keys) ? jwks.keys.length : 0
    if (jwksKeys === 0)
      throw new Error('SEED_EXT_OIDC_DRIFT: the rehydrated JWKS carries no signing key.')
    return {
      oidc: { issuer: host.oidc.issuer, jwksUri: jwksUri.href, jwksKeys },
      // The run's split-horizon binding: the persisted issuer alias -> the rehydrated IdP's loopback listener.
      binding: { endpoints, canonical: [{ service: 'oidc', origin: host.oidc.issuer }], close },
      close,
    }
  } catch (err) {
    await close()
    throw err
  }
}

// ---- atomic `--seed-manifest` open ----------------------------------------------------------------------------------

/** `summary.json` `fixtureSnapshot`: the run-boundary snapshot + OIDC survival evidence, and the restore outcome. */
export type CliLabSeedReport = FixtureSnapshotTelemetry & {
  readonly oidc: SeedExtOidcSurvival
} & FixtureRestoreOutcome

export interface CliLabSeed {
  readonly generation: CliSeedGeneration
  /** Hand the rehydrated ext host to the run's LabRunner: its resolver map reaches the run's cross-site browser. */
  bindRun(runId: string, runner: Pick<LabRunner, 'bindExternalServices'>): Promise<void>
  /** Restore + verify the generation at the run boundary, close the ext host, and drop the snapshot. */
  close(): Promise<CliLabSeedReport>
}

/**
 * Atomic `--seed-manifest` open: snapshot + verify the generation, load it from the verified clone, and rehydrate its
 * ext host. Any failure releases everything acquired so far (listeners, sockets, snapshot) before rethrowing.
 */
export async function openCliLabSeed(
  input: Parameters<typeof loadCliSeedGeneration>[0] & {
    token: string
    signal: AbortSignal
  },
): Promise<CliLabSeed> {
  const root = cliFixtureSnapshotRoot()
  const snapshot = snapshotFixtureDir({ sourceDir: input.dir, root, token: input.token })
  let ext: Awaited<ReturnType<typeof rehydrateSeedExtHost>> | null = null
  try {
    const generation = await loadCliSeedGeneration({ ...input, dir: snapshot.dir })
    const workDir = join(root, input.token, 'ext')
    mkdirSync(workDir, { mode: 0o700 })
    // Socket dirs live on a short operator-cache base so `sun_path` fits (never `/tmp`).
    ext = await rehydrateSeedExtHost({
      generationDir: snapshot.dir,
      workDir,
      socketBaseDir: join(homedir(), '.cache', 'kovo', 's'),
      signal: input.signal,
    })
    const opened = ext
    return {
      generation,
      bindRun: async (runId, runner) => {
        await runner.bindExternalServices(runId, opened.binding)
      },
      close: async () => {
        try {
          await opened.close()
          return { ...snapshot.telemetry, oidc: opened.oidc, ...snapshot.restore() }
        } finally {
          snapshot.dispose()
        }
      },
    }
  } catch (err) {
    await ext?.close()
    snapshot.dispose()
    throw err
  }
}

// ---- external blind firewall ----------------------------------------------------------------------------------------

const FROZEN_BLIND_PREFLIGHT = fileURLToPath(new URL('./frozen-blind-targets.mts', import.meta.url))

/** Target identities of a local repo: its directory name and (when set) its `origin` remote URL. */
function repoTargetIdentities(repoDir: string): string[] {
  const name = repoDir.replace(/\/+$/, '').split('/').at(-1) ?? ''
  const remote = spawnSync('git', ['-C', repoDir, 'config', '--get', 'remote.origin.url'], {
    encoding: 'utf8',
  })
  // `git config --get` exits 1 when the key is unset (and 128 outside a repo): the dir name is the only identity.
  if (remote.error)
    throw new Error(`FROZEN_BLIND_TARGET_REFUSED: git is unavailable (${remote.error.message}).`)
  const url = remote.status === 0 ? remote.stdout.trim() : ''
  return url ? [name, url] : [name]
}

/**
 * Lab-lane admission: run the external fail-closed `frozen-blind-targets.mts` preflight over every `--repo` identity
 * before any Docker / LLM startup. Its refusal is surfaced verbatim (it never echoes a target value).
 */
export function assertCliReposNotFrozenBlind(repos: readonly string[]): void {
  const identities = repos.flatMap(repoTargetIdentities)
  const result = spawnSync(process.execPath, [FROZEN_BLIND_PREFLIGHT, ...identities], {
    encoding: 'utf8',
    env: process.env,
  })
  if (result.error)
    throw new Error(`FROZEN_BLIND_TARGET_REFUSED: preflight did not run (${result.error.message}).`)
  if (result.status !== 0)
    throw new Error(
      result.stderr.trim() ||
        `FROZEN_BLIND_TARGET_REFUSED: preflight exited ${result.status ?? result.signal}.`,
    )
}

// ---- runtime model profiles -----------------------------------------------------------------------------------------

/** Where the scan store's runtime profiles came from (`summary.json` `modelProfiles`). */
export type CliModelProfileSource =
  | { readonly kind: 'attached_store'; readonly profileIdDigest: string }
  | {
      readonly kind: 'operator_mirror'
      readonly mirrored: number
      readonly profileIdDigest: string
    }
  | { readonly kind: 'unresolved'; readonly reason: string }

/**
 * The scan store is the run's sole profile custodian, but a fresh `--output-dir` store holds none: mirror the
 * operator store's usable profiles (explicitly opened by the caller) into it, so a throwaway store never fails a run
 * with `V9_MODEL_REQUIRED` while the operator has a configured provider. With no usable profile anywhere the outcome
 * is `unresolved` (reason surfaced) and the engine's wake fails the run durably with the typed `V9_MODEL_REQUIRED`.
 */
export async function ensureCliRuntimeModelProfiles(
  storage: Store,
  openOperatorStore: () => Store,
): Promise<CliModelProfileSource> {
  try {
    return {
      kind: 'attached_store',
      profileIdDigest: resolveRuntimeModelProfiles(storage).provenance.profileIdDigest,
    }
  } catch (err) {
    if (!(err instanceof RuntimeModelProfileError)) throw err
  }
  let operator: Store
  try {
    operator = openOperatorStore()
  } catch (err) {
    return {
      kind: 'unresolved',
      reason: `operator store unavailable: ${err instanceof Error ? err.message : String(err)}`,
    }
  }
  if (resolve(operator.directory) === resolve(storage.directory))
    return { kind: 'unresolved', reason: 'the scan store is the operator store' }
  const profiles = privateModelProfiles(operator)
  if (profiles.length === 0)
    return { kind: 'unresolved', reason: 'the operator store has no usable model profile' }
  for (const p of profiles) {
    await saveModelProfile(
      {
        id: p.id,
        name: p.name,
        endpoint: p.endpoint,
        model: p.model,
        protocol: p.protocol,
        key: p.key,
        priority: p.priority,
        enabled: p.enabled,
        contextWindow: p.contextWindow,
        maxTokens: p.maxTokens,
        thinkingLevel: p.thinkingLevel,
        roleAffinity: p.roleAffinity,
        inputCostPerMtok: p.inputCostPerMtok,
        cachedInputCostPerMtok: p.cachedInputCostPerMtok,
        outputCostPerMtok: p.outputCostPerMtok,
      },
      storage,
      { skipConnectionCheck: true },
    )
  }
  const { profileIdDigest } = resolveRuntimeModelProfiles(storage).provenance
  return { kind: 'operator_mirror', mirrored: profiles.length, profileIdDigest }
}

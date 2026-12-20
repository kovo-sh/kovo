// realistic-bench isolated data dirs, credential custody, snapshot resume metadata and cell fs/clock helpers.
// Split out of scripts/benchmark-realistic.ts (the CLI entry point, which re-exports this module).

import { execFileSync } from 'node:child_process'
import { randomUUID } from 'node:crypto'
import { chmodSync, cpSync, existsSync, lstatSync, mkdirSync, readdirSync, rmSync } from 'node:fs'
import { join, resolve } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { fileURLToPath } from 'node:url'
import type { AppName, BenchMode, Briefing } from '../benchmarks/realistic-bench/lib/types.ts'
import { projectReposDir } from '../src/server/remediation/github-connector.ts'
import { Store } from '../src/server/store.ts'
import type { SnapshotCounts } from '../src/server/run-snapshot.ts'
import type { RealisticArgs } from './benchmark-realistic-args.ts'
import { PreflightError } from './benchmark-realistic-diagnostics.ts'

export interface IsolatedDataDirResult {
  directory: string
  source: string
  credentialsDir: string
  profileNames: string[]
}

let credentialsDirScopeCount = 0
let credentialsDirScopePrev: string | undefined
let credentialsDirScopeOwned = false

/**
 * Ref-counted helper that binds `KOVO_CREDENTIALS_DIR` to the real host credentials directory
 * while one or more isolated benchmark cells run concurrently in this process.
 * Respects any pre-existing explicit `KOVO_CREDENTIALS_DIR` set by the caller.
 */
export function acquireCredentialsDirEnv(credentialsDir: string): () => void {
  const resolved = resolve(credentialsDir)
  if (credentialsDirScopeCount === 0) {
    credentialsDirScopePrev = process.env.KOVO_CREDENTIALS_DIR
    if (!credentialsDirScopePrev?.trim()) {
      process.env.KOVO_CREDENTIALS_DIR = resolved
      credentialsDirScopeOwned = true
    } else {
      credentialsDirScopeOwned = false
    }
  } else if (credentialsDirScopeOwned) {
    process.env.KOVO_CREDENTIALS_DIR = resolved
  }
  credentialsDirScopeCount += 1
  let released = false
  return () => {
    if (released) return
    released = true
    credentialsDirScopeCount = Math.max(0, credentialsDirScopeCount - 1)
    if (credentialsDirScopeCount === 0) {
      if (credentialsDirScopeOwned) {
        if (credentialsDirScopePrev === undefined) delete process.env.KOVO_CREDENTIALS_DIR
        else process.env.KOVO_CREDENTIALS_DIR = credentialsDirScopePrev
      }
      credentialsDirScopePrev = undefined
      credentialsDirScopeOwned = false
    }
  }
}

/** Per-cell isolation is explicit, or implicit for a parallel matrix with a source data dir. */
export function shouldIsolateDataDir(
  args: Pick<RealisticArgs, 'isolateDataDir' | 'concurrency' | 'dataDir' | 'noLlm'>,
): boolean {
  return Boolean(!args.noLlm && args.dataDir && (args.isolateDataDir || args.concurrency > 1))
}

function assertValidSourceCredentialsDir(sourceCredentials: string, label: string): void {
  let dirInfo
  try {
    dirInfo = lstatSync(sourceCredentials)
  } catch {
    throw new PreflightError(`${label} has no credentials dir: ${sourceCredentials}`)
  }
  if (dirInfo.isSymbolicLink()) {
    throw new PreflightError(
      `${label} credentials dir must not be a symbolic link: ${sourceCredentials}`,
    )
  }
  if (!dirInfo.isDirectory()) {
    throw new PreflightError(`${label} credentials path is not a directory: ${sourceCredentials}`)
  }
  const modeBits = dirInfo.mode & 0o7777
  if (modeBits !== 0o700 && modeBits !== 0o500) {
    throw new PreflightError(
      `${label} credentials dir must be owner-only (mode 0700 or 0500): ${sourceCredentials}`,
    )
  }
}

function lstatIfPresent(path: string): ReturnType<typeof lstatSync> | null {
  try {
    return lstatSync(path)
  } catch (error) {
    if ((error as NodeJS.ErrnoException)?.code === 'ENOENT') return null
    throw error
  }
}

function assertValidCredentialFile(
  credentialPath: string,
  profileLabel: string,
  dirLabel?: string,
): void {
  let info
  try {
    info = lstatSync(credentialPath)
  } catch {
    throw new PreflightError(
      dirLabel
        ? `profile '${profileLabel}' has no readable credential file in ${dirLabel}`
        : `profile '${profileLabel}' has no readable credential file in the source data dir`,
    )
  }
  if (info.isSymbolicLink()) {
    throw new PreflightError(`profile '${profileLabel}' credential must not be a symbolic link`)
  }
  if (!info.isFile()) {
    throw new PreflightError(
      dirLabel
        ? `profile '${profileLabel}' has no readable credential file in ${dirLabel}`
        : `profile '${profileLabel}' has no readable credential file in the source data dir`,
    )
  }
  if ((info.mode & 0o077) !== 0) {
    throw new PreflightError(`profile '${profileLabel}' credential must be owner-only (mode 600)`)
  }
}

/**
 * Create a per-cell Kovo Store from a source data dir without copying or symlinking keys:
 * only enabled model_profiles rows + the workspace identity are copied into the isolated SQLite DB;
 * callers reference the real host `credentialsDir` via `KOVO_CREDENTIALS_DIR` (read-only),
 * keeping M-15 anti-symlink hardening intact and giving each cell its own `credentials/` for
 * persona secrets and receipt keys.
 *
 * Supports nested isolation (e.g. `benchmark-agentic-matrix.ts` model-gate data dirs): when a
 * gated/already-isolated source dir has an empty `credentials/` directory and `KOVO_CREDENTIALS_DIR`
 * (or `input.sourceCredentialsDir`) points at the real host credentials directory, credential files
 * are validated there without ever copying or symlinking keys.
 */
export function prepareIsolatedDataDir(input: {
  sourceDataDir: string
  targetDir: string
  sourceCredentialsDir?: string
}): IsolatedDataDirResult {
  const source = resolve(input.sourceDataDir)
  const target = resolve(input.targetDir)
  const sourceDb = join(source, 'kovo.sqlite')
  const localCredentials = join(source, 'credentials')
  const explicitCredentials = input.sourceCredentialsDir?.trim()
    ? resolve(input.sourceCredentialsDir.trim())
    : null
  const envCredentials = process.env.KOVO_CREDENTIALS_DIR?.trim()
    ? resolve(process.env.KOVO_CREDENTIALS_DIR.trim())
    : null

  if (!existsSync(sourceDb))
    throw new PreflightError(`--isolate-data-dir source has no kovo.sqlite: ${source}`)
  if (explicitCredentials) {
    assertValidSourceCredentialsDir(explicitCredentials, '--isolate-data-dir source')
  } else if (lstatIfPresent(localCredentials)) {
    // Always enforce anti-symlink / owner-only checks on source/credentials when it exists.
    assertValidSourceCredentialsDir(localCredentials, '--isolate-data-dir source')
  } else if (envCredentials) {
    assertValidSourceCredentialsDir(
      envCredentials,
      '--isolate-data-dir source KOVO_CREDENTIALS_DIR',
    )
  } else {
    assertValidSourceCredentialsDir(localCredentials, '--isolate-data-dir source')
  }

  unlockAndRemove(target)
  mkdirSync(target, { recursive: true, mode: 0o700 })

  const sourceClient = new DatabaseSync(sourceDb, { readOnly: true })
  let storage: Store | undefined
  try {
    const sourceWorkspace = sourceClient
      .prepare(
        'select id, name, actor_id, created_at from workspaces order by created_at asc limit 1',
      )
      .get() as { id?: string; name?: string; actor_id?: string; created_at?: number } | undefined
    if (!sourceWorkspace?.id)
      throw new PreflightError(`--isolate-data-dir source has no workspace row: ${source}`)
    // v15+: keys belong to providers (`model_providers`); each enabled model joins its provider's endpoint, protocol +
    // key. Pre-v15 (no `provider_id` column): each profile carries its own endpoint, protocol + key, so it seeds as
    // its own provider — the same per-key split the v15 migration keeps when it cannot prove two keys equal.
    const profileColumns = new Set(
      (sourceClient.prepare('PRAGMA table_info(model_profiles)').all() as Array<{ name: string }>).map(
        column => column.name,
      ),
    )
    const profileFields =
      'p.priority, p.context_window, p.max_tokens, p.thinking_level, p.role_affinity, p.input_cost_per_mtok, ' +
      'p.cached_input_cost_per_mtok, p.output_cost_per_mtok '
    const rows = sourceClient
      .prepare(
        profileColumns.has('provider_id')
          ? 'select p.name, v.id as provider_id, v.name as provider_name, v.endpoint, p.model, v.protocol, ' +
              `v.credential_id, ${profileFields}` +
              'from model_profiles p join model_providers v on v.id = p.provider_id ' +
              'where p.enabled = 1 order by p.priority desc, p.updated_at desc'
          : "select p.name, 'legacy-' || p.id as provider_id, p.name as provider_name, p.endpoint, p.model, " +
              `p.protocol, p.credential_id, ${profileFields}` +
              'from model_profiles p where p.enabled = 1 order by p.priority desc, p.updated_at desc',
      )
      .all() as Array<Record<string, string | number>>
    if (!rows.length)
      throw new PreflightError(`--isolate-data-dir source has no enabled model profile: ${source}`)

    let sourceCredentials = explicitCredentials ?? localCredentials
    if (!explicitCredentials && envCredentials) {
      const localDirPresent = Boolean(lstatIfPresent(localCredentials))
      const anyMissingLocally =
        !localDirPresent ||
        rows.some(row => lstatIfPresent(join(localCredentials, String(row.credential_id))) === null)
      if (anyMissingLocally) {
        assertValidSourceCredentialsDir(
          envCredentials,
          '--isolate-data-dir source KOVO_CREDENTIALS_DIR',
        )
        sourceCredentials = envCredentials
      }
    }

    for (const row of rows) {
      assertValidCredentialFile(
        join(sourceCredentials, String(row.credential_id)),
        String(row.name),
      )
    }

    storage = new Store(target)
    storage.close()
    storage = undefined

    // Replace the auto-created workspace with the source workspace row, then bind the
    // copied profile rows to it. Only workspace identity + profile metadata move; keys do not.
    const targetClient = new DatabaseSync(join(target, 'kovo.sqlite'))
    try {
      targetClient.exec('PRAGMA foreign_keys = OFF')
      targetClient.prepare('delete from workspaces').run()
      targetClient
        .prepare('insert into workspaces (id, name, actor_id, created_at) values (?, ?, ?, ?)')
        .run(
          String(sourceWorkspace.id),
          String(sourceWorkspace.name),
          String(sourceWorkspace.actor_id),
          Number(sourceWorkspace.created_at ?? Date.now()),
        )
      const insertProvider = targetClient.prepare(
        'insert or ignore into model_providers (id, workspace_id, name, endpoint, protocol, credential_id, updated_at) ' +
          'values (?, ?, ?, ?, ?, ?, ?)',
      )
      const insert = targetClient.prepare(
        'insert into model_profiles (id, workspace_id, provider_id, name, model, priority, ' +
          'enabled, context_window, max_tokens, thinking_level, role_affinity, input_cost_per_mtok, ' +
          'cached_input_cost_per_mtok, output_cost_per_mtok, health_state, cooldown_until, last_error, updated_at) ' +
          'values (?, ?, ?, ?, ?, ?, 1, ?, ?, ?, ?, ?, ?, ?, ?, null, null, ?)',
      )
      for (const row of rows) {
        insertProvider.run(
          String(row.provider_id),
          String(sourceWorkspace.id),
          String(row.provider_name),
          String(row.endpoint),
          String(row.protocol),
          String(row.credential_id),
          Date.now(),
        )
        insert.run(
          randomUUID(),
          String(sourceWorkspace.id),
          String(row.provider_id),
          String(row.name),
          String(row.model),
          Number(row.priority),
          Number(row.context_window),
          Number(row.max_tokens),
          String(row.thinking_level),
          String(row.role_affinity),
          Number(row.input_cost_per_mtok),
          Number(row.cached_input_cost_per_mtok),
          Number(row.output_cost_per_mtok),
          'closed',
          Date.now(),
        )
      }
    } finally {
      targetClient.close()
    }

    // Never copy or symlink model keys: keep target/credentials as a real owner-only dir
    // for per-cell persona credentials and receipt keys, and read model credentials from
    // `sourceCredentials` via KOVO_CREDENTIALS_DIR.
    const targetCredentials = join(target, 'credentials')
    rmSync(targetCredentials, { recursive: true, force: true })
    mkdirSync(targetCredentials, { recursive: true, mode: 0o700 })
    chmodSync(targetCredentials, 0o700)

    const profileNames = rows.map(row => String(row.name))
    return { directory: target, source, credentialsDir: sourceCredentials, profileNames }
  } catch (error) {
    try {
      storage?.close()
    } catch {
      /* already closed */
    }
    try {
      unlockAndRemove(target)
    } catch {
      /* best-effort */
    }
    throw error
  } finally {
    sourceClient.close()
  }
}

// ---------------------------------------------------------------------------------------------
// Snapshot resume metadata + rehydration helpers (v5.1 primary inner loop)
// ---------------------------------------------------------------------------------------------

export interface SnapshotCaptureMeta {
  requested: boolean
  directory: string | null
  captured: boolean
  reason: string | null
  checkpoints: string[]
  primary: {
    path: string
    capturedAt: number
    skippedMs: number
    checkpoint: string
    counts: SnapshotCounts
  } | null
}

export interface SnapshotResumeMeta {
  requested: boolean
  loaded: boolean
  directory: string | null
  capturedAt: number | null
  ageMs: number | null
  skippedMs: number
  phase0Skipped: boolean
  originsRebound: number
  personaSessionsRebound: number
  schemaVersion: number | null
  gitSha: string | null
  seedSet: string | null
  heldOutOverride: boolean
  incompatibleReason: string | null
}

export interface SnapshotRunMeta {
  capture: SnapshotCaptureMeta
  resume: SnapshotResumeMeta
}

export function emptySnapshotMeta(): SnapshotRunMeta {
  return {
    capture: {
      requested: false,
      directory: null,
      captured: false,
      reason: null,
      checkpoints: [],
      primary: null,
    },
    resume: {
      requested: false,
      loaded: false,
      directory: null,
      capturedAt: null,
      ageMs: null,
      skippedMs: 0,
      phase0Skipped: false,
      originsRebound: 0,
      personaSessionsRebound: 0,
      schemaVersion: null,
      gitSha: null,
      seedSet: null,
      heldOutOverride: false,
      incompatibleReason: null,
    },
  }
}

/** One cell writes verbatim; a matrix gets a per-cell subdirectory. */
export function snapshotDirectoryFor(
  base: string,
  app: AppName,
  seed: number,
  mode: BenchMode,
  cellCount: number,
): string {
  return cellCount > 1 ? join(base, cellSlug(app, seed, mode)) : base
}

/** Accept either a checkpoint root or a matrix root that contains one per-cell child. */
export function resolveResumeSnapshotDirectory(
  base: string,
  app: AppName,
  seed: number,
  mode: BenchMode,
): string {
  if (existsSync(join(base, 'snapshot.json'))) return base
  const child = join(base, cellSlug(app, seed, mode))
  if (existsSync(join(child, 'snapshot.json'))) return child
  return base
}

interface EnabledProfileCredential {
  id?: string
  /** `null` on a pre-v15 snapshot, whose `model_profiles` rows still carry their own `credential_id`. */
  provider_id?: string | null
  credential_id?: string
  name?: string
  model?: string
}

/** Enabled profiles with their key's credential id, on a v15+ (`model_providers`) or an older snapshot DB. */
function enabledProfileCredentials(db: DatabaseSync): EnabledProfileCredential[] {
  const columns = new Set(
    (db.prepare('PRAGMA table_info(model_profiles)').all() as Array<{ name: string }>).map(
      column => column.name,
    ),
  )
  const sql = columns.has('provider_id')
    ? 'select p.id, p.provider_id, v.credential_id, p.name, p.model from model_profiles p ' +
      'join model_providers v on v.id = p.provider_id where p.enabled = 1 order by p.priority desc, p.updated_at desc'
    : 'select id, null as provider_id, credential_id, name, model from model_profiles where enabled = 1 ' +
      'order by priority desc, updated_at desc'
  const text = (value: unknown) =>
    value === null || value === undefined ? undefined : String(value)
  return db
    .prepare(sql)
    .all()
    .map(row => ({
      id: text(row.id),
      provider_id: text(row.provider_id) ?? null,
      credential_id: text(row.credential_id),
      name: text(row.name),
      model: text(row.model),
    }))
}

/**
 * Validate and bind the snapshot's model profile credentials against the real host source
 * credentials directory without copying or symlinking keys. Callers reference the returned
 * `credentialsDir` via `KOVO_CREDENTIALS_DIR` (read-only), keeping M-15 anti-symlink hardening
 * intact. Persona credentials are written separately into `targetDataDir/credentials`.
 */
export function linkSnapshotModelCredentials(input: {
  snapshotDb: string
  sourceDataDir?: string
  targetDataDir: string
}): { profiles: number; linked: number; credentialsDir?: string } {
  const snapshot = new DatabaseSync(input.snapshotDb)
  let rows: EnabledProfileCredential[] = []
  try {
    rows = enabledProfileCredentials(snapshot)
  } catch {
    rows = []
  }
  if (!rows.length) {
    snapshot.close()
    return { profiles: 0, linked: 0 }
  }
  if (!input.sourceDataDir) {
    snapshot.close()
    throw new PreflightError(
      '--resume-snapshot needs --data-dir (or KOVO_DATA_DIR) pointing at the enabled model ' +
        'profile whose key the resumed run must use',
    )
  }
  const localSourceCredentials = join(resolve(input.sourceDataDir), 'credentials')
  const envCredentials = process.env.KOVO_CREDENTIALS_DIR?.trim()
    ? resolve(process.env.KOVO_CREDENTIALS_DIR.trim())
    : null
  try {
    if (lstatIfPresent(localSourceCredentials)) {
      assertValidSourceCredentialsDir(localSourceCredentials, '--resume-snapshot source')
    } else if (envCredentials) {
      assertValidSourceCredentialsDir(
        envCredentials,
        '--resume-snapshot source KOVO_CREDENTIALS_DIR',
      )
    } else {
      assertValidSourceCredentialsDir(localSourceCredentials, '--resume-snapshot source')
    }
    const targetCredentials = join(resolve(input.targetDataDir), 'credentials')
    mkdirSync(targetCredentials, { recursive: true, mode: 0o700 })
    chmodSync(targetCredentials, 0o700)

    // Fall back to matching the profile by name/model when the source credential id differs
    // (e.g. the checkpoint came from a different isolated copy of the same profile).
    let sourceRows: EnabledProfileCredential[] = []
    const sourceDb = join(resolve(input.sourceDataDir), 'kovo.sqlite')
    if (existsSync(sourceDb)) {
      const source = new DatabaseSync(sourceDb, { readOnly: true })
      try {
        sourceRows = enabledProfileCredentials(source)
      } catch {
        sourceRows = []
      } finally {
        source.close()
      }
    }

    let sourceCredentials = localSourceCredentials
    if (envCredentials) {
      const localDirPresent = Boolean(lstatIfPresent(localSourceCredentials))
      const anyMissingLocally =
        !localDirPresent ||
        rows.some(row => {
          const id = row.credential_id ? String(row.credential_id) : ''
          if (!id) return false
          if (lstatIfPresent(join(localSourceCredentials, id)) !== null) return false
          const match = sourceRows.find(
            candidate =>
              candidate.credential_id &&
              candidate.name === row.name &&
              candidate.model === row.model,
          )
          return !(
            match?.credential_id &&
            lstatIfPresent(join(localSourceCredentials, String(match.credential_id))) !== null
          )
        })
      if (anyMissingLocally) {
        assertValidSourceCredentialsDir(
          envCredentials,
          '--resume-snapshot source KOVO_CREDENTIALS_DIR',
        )
        sourceCredentials = envCredentials
      }
    }

    let linked = 0
    for (const row of rows) {
      const id = row.credential_id ? String(row.credential_id) : ''
      if (!id) continue
      let effectiveCredId = id
      let sourcePath = join(sourceCredentials, effectiveCredId)
      if (!existsSync(sourcePath)) {
        const match = sourceRows.find(
          candidate =>
            candidate.credential_id && candidate.name === row.name && candidate.model === row.model,
        )
        if (match?.credential_id) {
          effectiveCredId = String(match.credential_id)
          sourcePath = join(sourceCredentials, effectiveCredId)
        }
      }
      let info
      try {
        info = lstatSync(sourcePath)
      } catch {
        throw new PreflightError(
          `profile '${String(row.name ?? id)}' has no credential file in ${sourceCredentials}; ` +
            'resume needs the same --data-dir source that captured the checkpoint',
        )
      }
      if (info.isSymbolicLink()) {
        throw new PreflightError(
          `profile '${String(row.name ?? id)}' credential must not be a symbolic link`,
        )
      }
      if (!info.isFile()) {
        throw new PreflightError(
          `profile '${String(row.name ?? id)}' has no readable credential file in ${sourceCredentials}`,
        )
      }
      if ((info.mode & 0o077) !== 0) {
        throw new PreflightError(
          `profile '${String(row.name ?? id)}' credential must be owner-only (mode 600)`,
        )
      }
      if (effectiveCredId !== id && row.id) {
        // v15+ snapshots keep the key on the provider row; older snapshots still carry it per profile.
        if (row.provider_id) {
          snapshot
            .prepare('update model_providers set credential_id = ? where id = ?')
            .run(effectiveCredId, String(row.provider_id))
        } else {
          snapshot
            .prepare('update model_profiles set credential_id = ? where id = ?')
            .run(effectiveCredId, String(row.id))
        }
      }
      linked += 1
    }
    return { profiles: rows.length, linked, credentialsDir: sourceCredentials }
  } finally {
    snapshot.close()
  }
}

export function cellSlug(app: AppName, seed: number, mode: BenchMode): string {
  return `${app}-seed${seed}-${mode}`
}

export function resolveGitSha(): string {
  try {
    return (
      execFileSync('git', ['rev-parse', '--short=12', 'HEAD'], {
        cwd: resolve(fileURLToPath(new URL('..', import.meta.url))),
        encoding: 'utf8',
        stdio: ['ignore', 'pipe', 'ignore'],
      }).trim() || 'unknown'
    )
  } catch {
    return 'unknown'
  }
}

export async function makeWhiteBoxMount(
  briefing: Briefing,
  dataDir: string,
  projectId: string,
): Promise<string[]> {
  if (!briefing.sourceDir) return []
  const repoRoot = join(projectReposDir(dataDir, projectId), 'bench', briefing.app)
  mkdirSync(join(repoRoot, '..'), { recursive: true, mode: 0o700 })
  // A prior run with the same --data-dir may have left a read-only mount behind.
  if (existsSync(repoRoot)) unlockAndRemove(repoRoot)
  cpSync(briefing.sourceDir, repoRoot, { recursive: true })
  const lockDown = (dir: string) => {
    for (const entry of readdirSync(dir)) {
      const child = join(dir, entry)
      try {
        if (lstatSync(child).isDirectory()) lockDown(child)
        else chmodSync(child, 0o444)
      } catch {
        /* best-effort */
      }
    }
    chmodSync(dir, 0o555)
  }
  lockDown(repoRoot)
  return [`/repos/bench/${briefing.app}`]
}

export function unlockAndRemove(dir: string): void {
  try {
    chmodSync(dir, 0o700)
    for (const entry of readdirSync(dir)) {
      const child = join(dir, entry)
      if (lstatSync(child).isDirectory()) unlockAndRemove(child)
    }
  } catch {
    /* best-effort */
  }
  rmSync(dir, { recursive: true, force: true })
}

export function nowMs(): number {
  return Date.now()
}

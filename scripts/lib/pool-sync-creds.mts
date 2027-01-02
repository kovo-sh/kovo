/**
 * pool-sync-creds: the model-profile + credential mirror half of scripts/kovo-pool-sync.mjs (`--with-creds`).
 *
 * Local side: `model_profiles` rows read from the local kovo.sqlite (read-only) plus owner-only credential files,
 * digested so a key-free check runs first; key bytes are re-read only for the profiles a node is missing.
 * Remote side: `REMOTE_CREDS_PROGRAM`, a self-contained program (serialized with `Function#toString`) that reads
 * the JSON body from ssh STDIN and mirrors `MIRRORED_ROW_FIELDS` + credential files through the product Store.
 * The operator's `model-presets.json` (profile names only, no secret) goes along and is mirrored into the node's data dir.
 * Credentials named `*.pat` / `github*`, or under ~/.config/guardian-git, are structurally refused on both sides.
 * Per-node CLI sign-in roots are local-only: Google/Antigravity (`agy`: `~/.gemini/**`, `~/.config/antigravity/**`)
 * and Codex (`~/.codex/**`, incl. `~/.codex/auth.json`). Any data dir / credential path resolving into them (lexically
 * or via symlinks) fails closed with `AGY_AUTH_LOCAL_ONLY_REFUSED` / `CODEX_AUTH_LOCAL_ONLY_REFUSED` on both sides, so
 * one node's sign-in is never mirrored onto another, even onto a `codexAttested: true` node (attestation lives on
 * that host only; pool-registry `codexAttested`).
 *
 * Zero dependencies beyond node: builtins.
 */
import { createHash } from 'node:crypto'
import { existsSync, lstatSync, readFileSync, readlinkSync, realpathSync } from 'node:fs'
import { homedir } from 'node:os'
import * as nodePath from 'node:path'
import { join, resolve, sep } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { MODEL_PRESETS_FILENAME, readModelPresetsFile } from './model-presets-file.mts'

export const CREDS_RESULT_MARKER = '__KOVO_POOL_CREDS__='
const SAFE_CREDENTIAL_ID_RE = /^[A-Za-z0-9][A-Za-z0-9._-]*$/

export class PoolSyncError extends Error {
  readonly code: string
  constructor(code: string, message: string = code) {
    super(message)
    this.code = code
  }
}

export const AGY_AUTH_REFUSED = 'AGY_AUTH_LOCAL_ONLY_REFUSED'
export const CODEX_AUTH_REFUSED = 'CODEX_AUTH_LOCAL_ONLY_REFUSED'
type AgyFs = Pick<typeof import('node:fs'), 'realpathSync' | 'lstatSync' | 'readlinkSync'>
type AgyPath = Pick<typeof import('node:path'), 'resolve' | 'dirname' | 'basename' | 'join' | 'sep'>

/**
 * The per-node sign-in root family `target` lies in or under (`agy`: `<home>/.gemini`, `<home>/.config/antigravity`;
 * `codex`: `<home>/.codex`) for any `homes` entry, lexically or after resolving symlinks (dangling links and
 * not-yet-created tails included); null when none. Non-ENOENT fs errors propagate (callers fail closed).
 * Self-contained: it is serialized into `REMOTE_CREDS_PROGRAM` so the remote side runs the same check.
 */
function nodeAuthRootHit(
  target: string,
  homes: readonly string[],
  fs: AgyFs,
  p: AgyPath,
): 'agy' | 'codex' | null {
  const canonical = (abs: string): string => {
    const tail: string[] = []
    let cur = abs
    for (;;) {
      try {
        return p.join(fs.realpathSync.native(cur), ...tail)
      } catch (err) {
        const code = (err as NodeJS.ErrnoException)?.code
        if (code !== 'ENOENT' && code !== 'ENOTDIR') throw err
      }
      let link = false
      try {
        link = fs.lstatSync(cur).isSymbolicLink()
      } catch (err) {
        const code = (err as NodeJS.ErrnoException)?.code
        if (code !== 'ENOENT' && code !== 'ENOTDIR') throw err
      }
      if (link) {
        cur = p.resolve(p.dirname(cur), fs.readlinkSync(cur)) // dangling link: follow its target lexically
        continue
      }
      const parent = p.dirname(cur)
      if (parent === cur) return abs
      tail.unshift(p.basename(cur))
      cur = parent
    }
  }
  const within = (x: string, root: string) =>
    x === root || x.startsWith(root.endsWith(p.sep) ? root : root + p.sep)
  const abs = p.resolve(target)
  const forms = [abs, canonical(abs)]
  const families: ReadonlyArray<readonly ['agy' | 'codex', readonly string[]]> = [
    ['agy', ['.gemini']],
    ['agy', ['.config', 'antigravity']],
    ['codex', ['.codex']],
  ]
  for (const home of homes)
    for (const [family, rel] of families) {
      const root = p.resolve(home, ...rel)
      const roots = [root, canonical(root)]
      if (forms.some(f => roots.some(r => within(f, r)))) return family
    }
  return null
}

/**
 * Local guard: expands `~` / `$HOME` / `${HOME}`, resolves relative and `..` segments, follows symlinks, and throws
 * `AGY_AUTH_LOCAL_ONLY_REFUSED` for any path inside `~/.gemini/**` or `~/.config/antigravity/**`, or
 * `CODEX_AUTH_LOCAL_ONLY_REFUSED` for any path inside `~/.codex/**`, of either the configured `home` or the process
 * home. Returns the absolute path when syncable.
 */
export function assertNotAgyAuthPath(path: string, { home = homedir() } = {}): string {
  const expanded = path.replace(/^(?:~|\$HOME|\$\{HOME\})(?=\/|$)/, () => home)
  let hit: 'agy' | 'codex' | null
  try {
    hit = nodeAuthRootHit(
      expanded,
      [...new Set([home, homedir()])],
      { realpathSync, lstatSync, readlinkSync },
      nodePath,
    )
  } catch (err) {
    const code = String((err as NodeJS.ErrnoException)?.code ?? 'error')
    throw new PoolSyncError('credential_path_unresolvable', `cannot resolve ${path} (${code})`)
  }
  if (hit === 'agy')
    throw new PoolSyncError(
      AGY_AUTH_REFUSED,
      `${AGY_AUTH_REFUSED}: ${path} is a per-node Google/Antigravity sign-in path (local-only, never synced)`,
    )
  if (hit === 'codex')
    throw new PoolSyncError(
      CODEX_AUTH_REFUSED,
      `${CODEX_AUTH_REFUSED}: ${path} is a per-node Codex sign-in path (local-only, never synced)`,
    )
  return resolve(expanded)
}

/**
 * Row fields mirrored onto an existing remote profile (a missing row is inserted with every column). The provider
 * fields (`endpoint`, `protocol`, `credentialId`: the key belongs to the `model_providers` row) are mirrored onto the
 * remote provider the profile references, matched by provider id, then by credential id. The model
 * shape (context window, output cap, thinking level) and the cost columns are mirrored too, so a remote row left at
 * a stale 32K window / NULL cost is drift in `--check` and converges on `--with-creds`.
 */
export const MIRRORED_ROW_FIELDS: readonly string[] = Object.freeze([
  'priority',
  'enabled',
  'healthState',
  'cooldownUntil',
  'model',
  'contextWindow',
  'maxTokens',
  'thinkingLevel',
  'inputCostPerMtok',
  'cachedInputCostPerMtok',
  'outputCostPerMtok',
  'providerRouting',
  'retention',
  'region',
])

/** Local `model_profiles p JOIN model_providers v` select list: camelCase key -> SQLite column. */
const PROFILE_COLUMNS = Object.freeze({
  id: 'p.id', name: 'p.name', providerId: 'p.provider_id', providerName: 'v.name', endpoint: 'v.endpoint',
  model: 'p.model', protocol: 'v.protocol', credentialId: 'v.credential_id',
  priority: 'p.priority', enabled: 'p.enabled', contextWindow: 'p.context_window', maxTokens: 'p.max_tokens',
  thinkingLevel: 'p.thinking_level', roleAffinity: 'p.role_affinity', inputCostPerMtok: 'p.input_cost_per_mtok',
  cachedInputCostPerMtok: 'p.cached_input_cost_per_mtok', outputCostPerMtok: 'p.output_cost_per_mtok',
  providerRouting: 'p.provider_routing', retention: 'p.retention', region: 'p.region', healthState: 'p.health_state', cooldownUntil: 'p.cooldown_until',
}) // prettier-ignore

/** Columns a store the current code has not opened yet may lack, and what such a row stands for. */
const LATER_COLUMNS: Readonly<Record<string, string>> = Object.freeze({
  providerRouting: 'NULL',
  retention: "'none'",
  region: "'any'",
})

export type ProfileRow = { id: string; name: string; credentialId: string } & Record<
  string,
  unknown
>
export type LocalProfile = { row: ProfileRow; credPath: string; sha256: string }
export type LocalProfiles = {
  profiles: LocalProfile[]
  skipped: Array<{ name: string; reason: string }>
  /** `<dataDir>/model-presets.json` (`null`: there is none, and a node's own is left alone). */
  modelPresets: ModelPresetsFile | null
}
export type ModelPresetsFile = { readonly b64: string; readonly sha256: string }
type RemoteProfileState = { name: string; row: string; cred: string; applied: string[] }
type RemoteLoad = { enabledRows: number; loaded: number; errors: unknown[] }
export type CredsResult = {
  error?: string
  code?: string
  store?: 'ok' | 'missing'
  profiles?: RemoteProfileState[]
  /** The node's model-presets.json: `skip` (none was sent), `ok`, or what is wrong with it. */
  presets?: string
  load?: RemoteLoad | null
}
export type CredsState = {
  state: 'ok' | 'synced' | 'drift' | 'error'
  profiles: RemoteProfileState[]
  load: RemoteLoad | null
  /** `null`: the node did not get as far as reporting it. */
  presets: string | null
  error: string | null
}

/**
 * Remote credential program (serialized with `Function#toString`, so it must stay self-contained). Reads the
 * JSON body from stdin; prints exactly one `<marker>{json}` line with structured states and NEVER echoes
 * body bytes, key material, or raw exception messages.
 */
async function remoteCredsMain(
  marker: string,
  fields: readonly string[],
  presetsFilename: string,
): Promise<void> {
  const emit = (o: object): void => void process.stdout.write(`${marker}${JSON.stringify(o)}\n`)
  try {
    const { createHash: digest, randomBytes } = await import('node:crypto')
    const fs = await import('node:fs')
    const { join: joinPath } = await import('node:path')
    const { pathToFileURL: toUrl } = await import('node:url')
    const pathMod = await import('node:path')
    const { homedir: remoteHome } = await import('node:os')
    const [dataDir, mode] = process.argv.slice(1)
    const authHit = nodeAuthRootHit(dataDir, [remoteHome()], fs, pathMod)
    if (authHit === 'agy') return emit({ error: 'AGY_AUTH_LOCAL_ONLY_REFUSED' }) // never this node's own sign-in
    if (authHit === 'codex') return emit({ error: 'CODEX_AUTH_LOCAL_ONLY_REFUSED' })
    const chunks: Buffer[] = []
    for await (const c of process.stdin) chunks.push(c as Buffer)
    let payload
    try {
      payload = JSON.parse(Buffer.concat(chunks).toString('utf8'))
    } catch {
      return emit({ error: 'payload_unparseable' }) // the parser message could quote body bytes
    }
    if (!payload || !Array.isArray(payload.profiles)) return emit({ error: 'payload_invalid' })
    const sentPresets = payload.modelPresets
    if (sentPresets === undefined) return emit({ error: 'payload_invalid' })
    const sha256Of = (bytes: Buffer): string => digest('sha256').update(bytes).digest('hex')
    const presetsBytes = sentPresets && Buffer.from(String(sentPresets.b64), 'base64')
    if (sentPresets && sha256Of(presetsBytes) !== sentPresets.sha256)
      return emit({ error: 'model_presets_corrupt' })
    if (mode !== 'apply' && !fs.existsSync(joinPath(dataDir, 'kovo.sqlite')))
      return emit({ store: 'missing', profiles: [], load: null })
    const imp = (rel: string) => import(toUrl(joinPath(process.cwd(), rel)).href)
    const { Store } = await imp('src/server/store.ts')
    const settings = await imp('src/server/runtime/llm/model-settings.ts')
    const credsMod = await imp('src/server/runtime/llm/model-settings-credentials.ts')
    const storage = new Store(dataDir, { autoRecover: false })
    try {
      const credDir: string =
        mode === 'apply' ? credsMod.ensureCredentialsDir(dataDir) : joinPath(dataDir, 'credentials')
      const refused = (id: unknown) =>
        typeof id !== 'string' ||
        !/^[A-Za-z0-9][A-Za-z0-9._-]*$/.test(id) ||
        /\.pat$/i.test(id) ||
        /github/i.test(id)
      const fileState = (p: string, want: string) => {
        let st
        try {
          st = fs.lstatSync(p)
        } catch (err) {
          if ((err as NodeJS.ErrnoException)?.code === 'ENOENT') return 'missing'
          throw err
        }
        if (st.isSymbolicLink() || !st.isFile()) return 'unsafe'
        if ((st.mode & 0o777) !== 0o600) return `mode_${(st.mode & 0o777).toString(8)}`
        return sha256Of(fs.readFileSync(p)) === want ? 'ok' : 'mismatch'
      }
      const credState = (id: string, want: string) => fileState(joinPath(credDir, id), want)
      const replaceFile = (dest: string, bytes: Buffer) => {
        const tmp = `${dest}.${process.pid}.${randomBytes(4).toString('hex')}.tmp`
        try {
          fs.writeFileSync(tmp, bytes, { mode: 0o600, flag: 'wx' })
          fs.chmodSync(tmp, 0o600)
          fs.renameSync(tmp, dest)
        } finally {
          fs.rmSync(tmp, { force: true })
        }
      }
      const out = []
      for (const p of payload.profiles) {
        const r = p?.row
        if (!r || refused(r.credentialId)) {
          out.push({ name: String(r?.name ?? ''), row: 'refused', cred: 'refused', applied: [] })
          continue
        }
        const rows = storage.modelProfileRows.list()
        let cur =
          rows.find((x: ProfileRow) => x.id === r.id) ??
          rows.find((x: ProfileRow) => x.name === r.name)
        // The key, endpoint and protocol live on the remote provider row the profile references.
        const providerOf = () => {
          const all = storage.modelProviderRows.list()
          return (
            all.find((x: ProfileRow) => x.id === r.providerId) ??
            all.find((x: ProfileRow) => x.credentialId === r.credentialId)
          )
        }
        let prov = providerOf()
        const providerState = () =>
          !prov
            ? 'missing'
            : prov.endpoint === r.endpoint &&
                prov.protocol === r.protocol &&
                prov.credentialId === r.credentialId
              ? 'ok'
              : 'drift'
        const rowState = () =>
          !cur
            ? 'missing'
            : providerState() === 'ok' &&
                cur.providerId === prov.id &&
                fields.every(f => cur[f] === r[f])
              ? 'ok'
              : 'drift'
        const applied = []
        if (mode === 'apply') {
          const before = credState(r.credentialId, p.sha256)
          if (before !== 'ok' && before !== 'unsafe' && typeof p.keyB64 === 'string') {
            replaceFile(joinPath(credDir, r.credentialId), Buffer.from(p.keyB64, 'base64'))
            applied.push('cred')
          }
          if (
            credState(r.credentialId, p.sha256) === 'ok' &&
            !fs.existsSync(joinPath(credDir, `${r.credentialId}.pin`))
          ) {
            credsMod.writeCredentialPin(dataDir, r.credentialId, r.endpoint, r.protocol)
            applied.push('pin')
          }
          if (rowState() !== 'ok') {
            const providerColumns = {
              endpoint: r.endpoint,
              protocol: r.protocol,
              credentialId: r.credentialId,
            }
            if (!prov) {
              storage.modelProviderRows.insert(r.providerId, {
                name: r.providerName,
                ...providerColumns,
                updatedAt: Date.now(),
              })
            } else if (providerState() !== 'ok') {
              storage.modelProviderRows.update(prov.id, {
                ...providerColumns,
                updatedAt: Date.now(),
              })
            }
            prov = providerOf()
            const mirrored = {
              ...Object.fromEntries(fields.map(f => [f, r[f]])),
              providerId: prov.id,
            }
            if (cur) storage.modelProfileRows.update(cur.id, { ...mirrored, updatedAt: Date.now() })
            else {
              const {
                id,
                providerId: _p,
                providerName: _n,
                endpoint: _e,
                protocol: _pr,
                credentialId: _c,
                ...columns
              } = r
              storage.modelProfileRows.insert(id, {
                ...columns,
                providerId: prov.id,
                lastError: null,
                updatedAt: Date.now(),
              })
            }
            cur = storage.modelProfileRows.find(cur?.id ?? r.id)
            applied.push('row')
          }
        }
        const cred = credState(r.credentialId, p.sha256)
        out.push({ name: r.name, row: rowState(), cred, applied })
      }
      const presetsPath = joinPath(dataDir, presetsFilename)
      const presetsState = () =>
        sentPresets ? fileState(presetsPath, sentPresets.sha256) : 'skip'
      if (mode === 'apply' && !['skip', 'ok', 'unsafe'].includes(presetsState()))
        replaceFile(presetsPath, presetsBytes)
      const load = settings.inspectModelProfileLoad(storage)
      const { enabledRows, errors } = load // load.profiles carries key material: only its count leaves
      emit({
        store: 'ok',
        profiles: out,
        presets: presetsState(),
        load: { enabledRows, loaded: load.profiles.length, errors },
      })
    } finally {
      storage.close()
    }
  } catch (err) {
    const e = err as { code?: unknown; name?: unknown } | null
    emit({ error: 'remote_exception', code: String(e?.code ?? e?.name ?? 'Error') })
  }
}

const REMOTE_ARGS = [CREDS_RESULT_MARKER, MIRRORED_ROW_FIELDS, MODEL_PRESETS_FILENAME].map(a => JSON.stringify(a)) // Array#toString joins with ','
export const REMOTE_CREDS_PROGRAM = `${nodeAuthRootHit.toString()}\nawait (${remoteCredsMain.toString()})(${REMOTE_ARGS})\n`

export function parseCredsResult(stdout: string): CredsResult {
  const line = String(stdout)
    .split('\n')
    .find(l => l.startsWith(CREDS_RESULT_MARKER))
  if (!line) return { error: 'no_result' }
  try {
    return JSON.parse(line.slice(CREDS_RESULT_MARKER.length)) as CredsResult
  } catch {
    return { error: 'unparseable_result' }
  }
}

/** Remote result -> component state. Drift outranks load errors: a drifted credential also fails the load. */
export function classifyCreds(res: CredsResult, { changed }: { changed: boolean }): CredsState {
  const none = { profiles: [], load: null, presets: null }
  if (res.error) return { ...none, state: 'error', error: res.error }
  if (res.store === 'missing') return { ...none, state: 'drift', error: 'remote_store_missing' }
  const profiles = res.profiles ?? []
  const load = res.load ?? null
  const presets = res.presets ?? null
  const seen = { profiles, load, presets }
  const bad = profiles.find(p => p.row === 'refused' || p.cred === 'unsafe' || p.cred === 'refused')
  if (bad) {
    const error = `profile_${bad.cred === 'ok' ? bad.row : bad.cred}`
    return { ...seen, state: 'error', error }
  }
  if (presets === null || presets === 'unsafe')
    return { ...seen, state: 'error', error: `model_presets_${presets ?? 'unreported'}` }
  const presetsDrift = presets !== 'ok' && presets !== 'skip'
  if (presetsDrift || profiles.some(p => p.row !== 'ok' || p.cred !== 'ok'))
    return { ...seen, state: 'drift', error: null }
  if (load?.errors?.length) return { ...seen, state: 'error', error: 'load_errors' }
  return { ...seen, state: changed ? 'synced' : 'ok', error: null }
}

// --------------------------------------------------------------------------------------------- local credentials

/** Structural refusal: only plain credential ids, never a `*.pat` / `github*` file (the git push PAT). */
export function assertSyncableCredential(credentialId: unknown): string {
  if (typeof credentialId !== 'string' || !SAFE_CREDENTIAL_ID_RE.test(credentialId))
    throw new PoolSyncError('credential_refused', 'unsafe credential id')
  if (/\.pat$/i.test(credentialId) || /github/i.test(credentialId))
    throw new PoolSyncError('credential_refused', 'refusing a git PAT credential file')
  return credentialId
}

function ownerOnlyFile(path: string): 'ok' | 'unconfigured' | 'unsafe' | 'local_mode' {
  const st = lstatSync(path, { throwIfNoEntry: false })
  if (!st) return 'unconfigured'
  if (st.isSymbolicLink() || !st.isFile() || st.size === 0) return 'unsafe'
  return (st.mode & 0o077) === 0 ? 'ok' : 'local_mode'
}

/** Local profiles (read-only SQLite) + credential digests. Key bytes are re-read only when a node needs them. */
export function readLocalProfiles(dataDir: string, { home = homedir() } = {}): LocalProfiles {
  assertNotAgyAuthPath(dataDir, { home })
  const dbPath = join(dataDir, 'kovo.sqlite')
  if (!existsSync(dbPath))
    throw new PoolSyncError('local_store_missing', `no kovo.sqlite in ${dataDir}`)
  const credDir = join(dataDir, 'credentials')
  const dirSt = lstatSync(credDir, { throwIfNoEntry: false })
  if (!dirSt?.isDirectory() || dirSt.isSymbolicLink())
    throw new PoolSyncError('local_credentials_dir_unsafe', `${credDir} is not a plain directory`)
  assertNotAgyAuthPath(credDir, { home })
  const patDir = join(home, '.config', 'guardian-git')
  const realCred = realpathSync(credDir)
  const realPat = existsSync(patDir) ? realpathSync(patDir) : resolve(patDir)
  if (realCred === realPat || realCred.startsWith(realPat + sep))
    throw new PoolSyncError('credential_refused', 'credentials dir is the git PAT dir')
  const db = new DatabaseSync(dbPath, { readOnly: true })
  let rows: Array<Record<string, unknown>>
  try {
    const present = db.prepare("SELECT 1 FROM pragma_table_info('model_profiles') WHERE name = ?")
    const cols = Object.entries(PROFILE_COLUMNS).map(([k, c]) => {
      const absent = LATER_COLUMNS[k]
      const isAbsent = absent !== undefined && present.get(c.slice('p.'.length)) === undefined
      return `${isAbsent ? absent : c} AS ${k}`
    })
    rows = db
      .prepare(
        `SELECT ${cols.join(', ')} FROM model_profiles p JOIN model_providers v ON v.id = p.provider_id ` +
          'ORDER BY p.priority DESC, p.name',
      )
      .all()
  } finally {
    db.close()
  }
  const profiles: LocalProfile[] = []
  const skipped: LocalProfiles['skipped'] = []
  for (const raw of rows) {
    const name = String(raw.name)
    let credentialId: string
    try {
      credentialId = assertSyncableCredential(raw.credentialId)
    } catch (err) {
      skipped.push({ name, reason: (err as PoolSyncError).code })
      continue
    }
    const enabled = Boolean(raw.enabled)
    const row: ProfileRow = { ...raw, id: String(raw.id), name, credentialId, enabled }
    row.cooldownUntil = raw.cooldownUntil ?? null
    const credPath = assertNotAgyAuthPath(join(credDir, credentialId), { home })
    const state = ownerOnlyFile(credPath)
    if (state !== 'ok') {
      skipped.push({ name, reason: state })
      continue
    }
    const sha256 = createHash('sha256').update(readFileSync(credPath)).digest('hex')
    profiles.push({ row, credPath, sha256 })
  }
  return { profiles, skipped, modelPresets: readLocalModelPresets(dataDir) }
}

function readLocalModelPresets(dataDir: string): ModelPresetsFile | null {
  let bytes: Buffer | null
  try {
    bytes = readModelPresetsFile(dataDir)
  } catch (err) {
    throw new PoolSyncError('model_presets_unreadable', (err as Error).message)
  }
  if (bytes === null) return null
  const sha256 = createHash('sha256').update(bytes).digest('hex')
  return { b64: bytes.toString('base64'), sha256 }
}

function readKeyB64(credPath: string): string {
  if (ownerOnlyFile(credPath) !== 'ok')
    throw new PoolSyncError('local_credential_unsafe', 'local credential changed mode/type mid-run')
  return readFileSync(credPath).toString('base64')
}

/** Stdin document. `withKeys` (Set of profile ids) selects which profiles carry key bytes; null = digest-only. */
export function buildCredsPayload(
  local: Pick<LocalProfiles, 'profiles' | 'modelPresets'>,
  withKeys: ReadonlySet<string> | null = null,
): string {
  const profiles = local.profiles.map(p => {
    assertSyncableCredential(p.row.credentialId)
    assertNotAgyAuthPath(p.credPath)
    const key = withKeys?.has(p.row.id) ? { keyB64: readKeyB64(p.credPath) } : {}
    return { row: p.row, sha256: p.sha256, ...key }
  })
  return JSON.stringify({ profiles, modelPresets: local.modelPresets })
}

#!/usr/bin/env node
/**
 * kovo-pool-sync: one-command, stateless, idempotent lockstep sync of every headless pool node.
 *
 *   node scripts/kovo-pool-sync.mjs [--nodes w1,w2,w3] [--check] [--with-creds] [--with-image] [--json]
 *        [--branch main] [--data-dir <local kovo data dir>] [--remote-data-dir ~/guardian-data]
 *
 * Nodes: `--nodes` > `KOVO_POOL_CONFIG` (file) > `${KOVO_STATE_DIR:-~/.config/kovo}/pool.json` > the compute
 * pool registry (`KOVO_COMPUTE_POOL` / compute-pool.json / DEFAULT_POOL, via pool-scheduler `loadPoolConfig`).
 * The `local` node is never a target. Every ssh/scp call shares one SSH ControlMaster per node
 * (`~/.cache/kovo/ssh-cm-%r@%h:%p`, never /tmp), closed with `ssh -O exit` at the end of the run.
 *
 * Per node (nodes in parallel, steps in sequence): (1) ONE state query: guardian + foundry HEAD / branch ref /
 * checkout and the worker image label; (2) sync mode: drifted repos go through sync-remote-main
 * `syncHostCoalesced` (guardian) / `syncHost` (foundry): secret-free git bundle under ~/.cache/kovo/tmp + fetch
 * + CAS fast-forward, then a clean, fast-forward-only `checkout --detach` for detached remotes; (3) image label
 * `kovo.worker.source_hash` of `KOVO_WORKER_IMAGE` (kovo-worker:v4) vs the local `<sha>:worker` tree;
 * `--with-image` rebuilds (worker-source-hash.sh) only missing/stale images on converged repos; (4) `--with-creds`:
 * local `model_profiles` rows (read-only SQLite) + owner-only credential files. A key-free digest check runs
 * first; keys go ONLY to drifted credentials, base64 in a JSON document on ssh STDIN (never argv, never printed).
 * The remote side (product Store / writeCredentialPin / inspectModelProfileLoad, umask 077, atomic 0600 writes)
 * mirrors priority / enabled / health_state / cooldown_until plus the credential binding (credential_id /
 * endpoint / model / protocol; a missing row is inserted whole), matching rows by id then name. Pin ledgers and
 * their HMAC keys stay node-local. Credentials named `*.pat` / `github*`, or under ~/.config/guardian-git, are
 * structurally refused on both sides; (5) a final re-query reports the verified post-sync state.
 *
 * `--check` never writes to a node (it reads, plus the product load check). Remote stderr and raw output are
 * never echoed; only structured state codes are reported.
 * Exit: 0 every node converged/synced, 1 drift or node error, 2 usage/config error.
 */
import { spawn } from 'node:child_process'
import { createHash } from 'node:crypto'
import { existsSync, lstatSync, mkdirSync, readFileSync, realpathSync } from 'node:fs'
import { homedir } from 'node:os'
import { join, resolve, sep } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { parseArgs as parseCliArgs } from 'node:util'
import {
  DEFAULT_REMOTE_REPO_DIR,
  PoolConfigError,
  REMOTE_PATH_PREFIX,
  SSH_KEEPALIVE_OPTS,
  loadPoolConfig,
  remotePathExpr,
  shellQuote,
  validateBranchName,
  validateRemoteRepoDir,
} from './pool-scheduler.mjs'
import {
  DEFAULT_CONNECT_TIMEOUT_SEC,
  REMOTE_LOW_PRIORITY_SH,
  stateDir,
  syncHost,
  syncHostCoalesced,
} from './sync-remote-main.mjs'

export const SCHEMA = 'kovo-pool-sync/v1'
export const USAGE_EXIT_CODE = 2
export const WORKER_IMAGE_LABEL = 'kovo.worker.source_hash'
export const CREDS_RESULT_MARKER = '__KOVO_POOL_CREDS__='
export const REMOTE_DATA_DIR = '~/guardian-data'
const CONTROL_PERSIST_MS = 60_000
const HOST_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,62}$/
const IMAGE_RE = /^[a-z0-9][a-z0-9._/-]*(?::[A-Za-z0-9._-]+)?$/
const SHA_RE = /^[0-9a-f]{40}$/
const SAFE_CREDENTIAL_ID_RE = /^[A-Za-z0-9][A-Za-z0-9._-]*$/
/** Component states: errors need an operator, drift is fixable by a sync run. */
const ERROR_STATES = new Set(['error', 'absent', 'nodocker'])
const DRIFT_STATES = new Set(['drift', 'stale', 'missing'])
const CHANGED_STATES = new Set(['synced', 'rebuilt'])
/** Row fields mirrored onto an existing remote profile (a missing row is inserted with every column). */
const MIRRORED_ROW_FIELDS = Object.freeze(
  'priority enabled healthState cooldownUntil credentialId endpoint model protocol'.split(' '),
)
const STRING_ARGS = ['nodes', 'branch', 'data-dir', 'remote-data-dir']
const BOOLEAN_ARGS = ['check', 'with-creds', 'with-image', 'json']
const camel = k => k.replace(/-([a-z])/g, (_, c) => c.toUpperCase())
const USAGE = `usage: node scripts/kovo-pool-sync.mjs [--nodes w1,w2] [--check] [--with-creds] [--with-image] [--json]
       [--branch main] [--data-dir <dir>] [--remote-data-dir ~/guardian-data]
`

export class PoolSyncError extends Error {
  constructor(code, message = code) {
    super(message)
    this.code = code
  }
}

/** `node:util` parseArgs; kebab-case options come back camelCase (`--with-creds` -> `withCreds`). */
export function parseArgs(argv) {
  const types = [
    ...STRING_ARGS.map(k => [k, { type: 'string' }]),
    ...BOOLEAN_ARGS.map(k => [k, { type: 'boolean' }]),
  ]
  let values
  try {
    const options = { ...Object.fromEntries(types), help: { type: 'boolean', short: 'h' } }
    values = parseCliArgs({ args: argv, options }).values
  } catch (err) {
    throw new PoolConfigError(err?.message ?? String(err))
  }
  const nodes = (values.nodes ?? '').split(/\s*,\s*/).filter(Boolean)
  for (const n of nodes)
    if (!HOST_RE.test(n)) throw new PoolConfigError(`invalid --nodes entry ${JSON.stringify(n)}`)
  const opts = Object.fromEntries(Object.entries(values).map(([k, v]) => [camel(k), v]))
  Object.assign(opts, { nodes, branch: validateBranchName(values.branch ?? 'main') })
  if (opts.remoteDataDir !== undefined) validateRemoteRepoDir(opts.remoteDataDir)
  return opts
}

/** Headless targets: --nodes, else pool.json (KOVO_POOL_CONFIG), else the compute pool registry. */
export function resolveNodes(
  opts,
  { env = process.env, readFile = p => readFileSync(p, 'utf8'), exists = existsSync } = {},
) {
  let nodes
  if (opts.nodes.length)
    nodes = opts.nodes.map(name => ({ name, host: name, local: name === 'local' }))
  else {
    const path = env.KOVO_POOL_CONFIG || join(stateDir(env), 'pool.json')
    if (env.KOVO_POOL_CONFIG && !exists(path))
      throw new PoolConfigError(`KOVO_POOL_CONFIG ${JSON.stringify(path)} does not exist`)
    // pool.json shares the compute-pool schema: parse it through the one registry parser.
    nodes = exists(path)
      ? loadPoolConfig({ env: { ...env, KOVO_COMPUTE_POOL: readFile(path) } })
      : loadPoolConfig({ env })
  }
  return nodes
    .filter(n => !n.local)
    .map(n => {
      const repoDir = n.repoDir ?? DEFAULT_REMOTE_REPO_DIR
      return {
        name: n.name,
        host: n.host ?? n.name,
        repoDir,
        foundryDir: validateRemoteRepoDir(repoDir.replace(/\/[^/]+$/, '/foundry')),
      }
    })
}

/** Child-process runner: { code, stdout, stderr }, never rejects; `input` is written to the child's stdin. */
export function spawnRun(cmd, args, { env = process.env, input } = {}) {
  return new Promise(done => {
    let child
    try {
      child = spawn(cmd, args, {
        env,
        stdio: [input === undefined ? 'ignore' : 'pipe', 'pipe', 'pipe'],
      })
    } catch (err) {
      done({ code: null, stdout: '', stderr: String(err?.code ?? err) })
      return
    }
    let [stdout, stderr, stdinError, exitCode, stdoutEnded] = ['', '', null, undefined, false]
    // Settle on exit + stdout EOF, not 'close': a freshly daemonized ControlPersist master (older OpenSSH)
    // keeps the inherited stderr pipe open for its whole persist window.
    const settle = () =>
      exitCode !== undefined &&
      stdoutEnded &&
      done({ code: exitCode, stdout, stderr, ...(stdinError ? { stdinError } : {}) })
    child.stdout.on('data', c => (stdout += c))
    child.stdout.on('end', () => ((stdoutEnded = true), settle()))
    child.stderr.on('data', c => (stderr = (stderr + c).slice(-4096)))
    child.on('error', err => done({ code: null, stdout, stderr: String(err?.code ?? err) }))
    child.on('exit', code => ((exitCode = code), settle()))
    if (input !== undefined) {
      child.stdin.on('error', err => (stdinError = String(err?.code ?? err))) // EPIPE: the exit code carries the failure
      child.stdin.end(input)
    }
  })
}

const sshOptions = list => list.flatMap(o => ['-o', o])

/** Wrap a runner so every ssh/scp invocation reuses one ControlMaster socket per node. */
export function controlMasterRun(baseRun, { sshBin, scpBin, controlPath }) {
  const persist = `ControlPersist=${CONTROL_PERSIST_MS / 1000}s`
  const cm = sshOptions(['ControlMaster=auto', `ControlPath=${controlPath}`, persist])
  return (cmd, args, o) =>
    baseRun(cmd, cmd === sshBin || cmd === scpBin ? [...cm, ...args] : args, o)
}

// --------------------------------------------------------------------------------------------- remote scripts

export function buildStateScript({ repos, branch, image }) {
  const lines = [`PATH="${REMOTE_PATH_PREFIX}:$PATH"; export PATH`]
  for (const r of repos) {
    const P = r.key.toUpperCase()
    lines.push(
      `( cd ${remotePathExpr(r.dir)} 2>/dev/null && git rev-parse --git-dir >/dev/null 2>&1 || { echo ${P}_REPO=missing; exit 0; }; ` +
        `echo ${P}_REPO=ok; echo "${P}_HEAD=$(git rev-parse -q --verify 'HEAD^{commit}' || echo none)"; ` +
        `echo "${P}_REF=$(git rev-parse -q --verify ${shellQuote(`refs/heads/${branch}^{commit}`)} || echo none)"; ` +
        `echo "${P}_ATTACHED=$(git symbolic-ref -q HEAD || echo detached)" )`,
    )
  }
  const fmt = shellQuote(`{{index .Config.Labels "${WORKER_IMAGE_LABEL}"}}`)
  lines.push(
    `if command -v docker >/dev/null 2>&1; then O="$(docker image inspect --format ${fmt} ${shellQuote(image)} 2>&1)"; R=$?; ` +
      `if [ "$R" -eq 0 ]; then echo "IMAGE=$O"; elif printf '%s' "$O" | grep -qi 'no such'; then echo IMAGE=missing; ` +
      'else echo IMAGE=error; fi; else echo IMAGE=nodocker; fi',
  )
  return lines.join('\n')
}

const lines = text => String(text).split('\n')

export function parseState(stdout, repoKeys) {
  const pairs = lines(stdout).map(l => l.trim().match(/^([A-Z_]+)=(.*)$/))
  const kv = Object.fromEntries(pairs.filter(Boolean).map(m => [m[1], m[2]]))
  if (kv.IMAGE === undefined) return null
  const repos = {}
  for (const key of repoKeys) {
    const P = key.toUpperCase()
    const sha = v => (SHA_RE.test(v ?? '') ? v : null)
    repos[key] =
      kv[`${P}_REPO`] === 'ok'
        ? {
            repo: 'ok',
            head: sha(kv[`${P}_HEAD`]),
            ref: sha(kv[`${P}_REF`]),
            attached: kv[`${P}_ATTACHED`] ?? 'detached',
          }
        : { repo: 'missing' }
  }
  return { repos, image: kv.IMAGE }
}

/** Fast-forward a DETACHED remote checkout to the synced sha (clean tree + ancestor only; never rewinds). */
export function buildDetachedFastForwardScript({ dir, sha }) {
  const T = shellQuote(sha)
  return [
    `PATH="${REMOTE_PATH_PREFIX}:$PATH"; export PATH`,
    REMOTE_LOW_PRIORITY_SH,
    `cd ${remotePathExpr(dir)} || { echo FF=absent; exit 0; }`,
    'git symbolic-ref -q HEAD >/dev/null && { echo FF=attached; exit 0; }',
    `H="$(git rev-parse HEAD)"; [ "$H" = ${T} ] && { echo FF=ok; exit 0; }`,
    `git merge-base --is-ancestor "$H" ${T} || { echo FF=not_fast_forward; exit 0; }`,
    'git diff --quiet && git diff --cached --quiet || { echo FF=dirty; exit 0; }',
    `$LP git checkout -q --detach ${T} && echo FF=advanced || echo FF=checkout_failed`,
  ].join('\n')
}

export function buildImageBuildScript({ dir, image }) {
  const tags = [...new Set([image, 'kovo-worker:local'])].map(t => `--tag ${shellQuote(t)}`)
  return [
    `PATH="${REMOTE_PATH_PREFIX}:$PATH"; export PATH`,
    REMOTE_LOW_PRIORITY_SH,
    `cd ${remotePathExpr(dir)} || exit 3`,
    `$LP bash scripts/worker-source-hash.sh ${tags.join(' ')} >"$(git rev-parse --git-dir)/kovo-pool-sync-image.log" 2>&1`,
  ].join('\n')
}

/**
 * Remote credential program (serialized with `Function#toString`, so it must stay self-contained). Reads the
 * JSON payload from stdin; prints exactly one `<marker>{json}` line with structured states and NEVER echoes
 * payload bytes, key material, or raw exception messages.
 */
async function remoteCredsMain(marker, fields) {
  const emit = o => process.stdout.write(`${marker}${JSON.stringify(o)}\n`)
  try {
    const { createHash: digest, randomBytes } = await import('node:crypto')
    const fs = await import('node:fs')
    const { join: joinPath } = await import('node:path')
    const { pathToFileURL: toUrl } = await import('node:url')
    const [dataDir, mode] = process.argv.slice(1)
    const chunks = []
    for await (const c of process.stdin) chunks.push(c)
    let payload
    try {
      payload = JSON.parse(Buffer.concat(chunks).toString('utf8'))
    } catch {
      return emit({ error: 'payload_unparseable' }) // the parser message could quote payload bytes
    }
    if (!payload || !Array.isArray(payload.profiles)) return emit({ error: 'payload_invalid' })
    if (mode !== 'apply' && !fs.existsSync(joinPath(dataDir, 'kovo.sqlite')))
      return emit({ store: 'missing', profiles: [], load: null })
    const imp = rel => import(toUrl(joinPath(process.cwd(), rel)).href)
    const { Store } = await imp('src/server/store.ts')
    const settings = await imp('src/server/runtime/llm/model-settings.ts')
    const credsMod = await imp('src/server/runtime/llm/model-settings-credentials.ts')
    const storage = new Store(dataDir, { autoRecover: false })
    try {
      const credDir =
        mode === 'apply' ? credsMod.ensureCredentialsDir(dataDir) : joinPath(dataDir, 'credentials')
      const refused = id =>
        typeof id !== 'string' ||
        !/^[A-Za-z0-9][A-Za-z0-9._-]*$/.test(id) ||
        /\.pat$/i.test(id) ||
        /github/i.test(id)
      const credState = (id, want) => {
        const p = joinPath(credDir, id)
        let st
        try {
          st = fs.lstatSync(p)
        } catch (err) {
          if (err?.code === 'ENOENT') return 'missing'
          throw err
        }
        if (st.isSymbolicLink() || !st.isFile()) return 'unsafe'
        if ((st.mode & 0o777) !== 0o600) return `mode_${(st.mode & 0o777).toString(8)}`
        return digest('sha256').update(fs.readFileSync(p)).digest('hex') === want
          ? 'ok'
          : 'mismatch'
      }
      const out = []
      for (const p of payload.profiles) {
        const r = p?.row
        if (!r || refused(r.credentialId)) {
          out.push({ name: String(r?.name ?? ''), row: 'refused', cred: 'refused', applied: [] })
          continue
        }
        const rows = storage.modelProfileRows.list()
        let cur = rows.find(x => x.id === r.id) ?? rows.find(x => x.name === r.name)
        const rowState = () =>
          !cur ? 'missing' : fields.every(f => cur[f] === r[f]) ? 'ok' : 'drift'
        const applied = []
        if (mode === 'apply') {
          const before = credState(r.credentialId, p.sha256)
          if (before !== 'ok' && before !== 'unsafe' && typeof p.keyB64 === 'string') {
            const dest = joinPath(credDir, r.credentialId)
            const tmp = `${dest}.${process.pid}.${randomBytes(4).toString('hex')}.tmp`
            try {
              fs.writeFileSync(tmp, Buffer.from(p.keyB64, 'base64'), { mode: 0o600, flag: 'wx' })
              fs.chmodSync(tmp, 0o600)
              fs.renameSync(tmp, dest)
            } finally {
              fs.rmSync(tmp, { force: true })
            }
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
            const mirrored = Object.fromEntries(fields.map(f => [f, r[f]]))
            if (cur) storage.modelProfileRows.update(cur.id, { ...mirrored, updatedAt: Date.now() })
            else {
              const { id, ...columns } = r
              storage.modelProfileRows.insert(id, {
                ...columns,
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
      const load = settings.inspectModelProfileLoad(storage)
      const { enabledRows, errors } = load // load.profiles carries key material: only its count leaves
      emit({
        store: 'ok',
        profiles: out,
        load: { enabledRows, loaded: load.profiles.length, errors },
      })
    } finally {
      storage.close()
    }
  } catch (err) {
    emit({ error: 'remote_exception', code: String(err?.code ?? err?.name ?? 'Error') })
  }
}

const REMOTE_ARGS = [CREDS_RESULT_MARKER, MIRRORED_ROW_FIELDS].map(a => JSON.stringify(a)) // Array#toString joins with ','
export const REMOTE_CREDS_PROGRAM = `await (${remoteCredsMain.toString()})(${REMOTE_ARGS})\n`

export function buildCredsScript({ repoDir, dataDir, mode }) {
  if (mode !== 'check' && mode !== 'apply') throw new PoolSyncError('invalid_creds_mode')
  return [
    `PATH="${REMOTE_PATH_PREFIX}:$PATH"; export PATH`,
    'umask 077',
    `cd ${remotePathExpr(repoDir)} 2>/dev/null || { echo ${shellQuote(`${CREDS_RESULT_MARKER}{"error":"remote_repo_missing"}`)}; exit 0; }`,
    `exec node --input-type=module -e ${shellQuote(REMOTE_CREDS_PROGRAM)} ${remotePathExpr(dataDir)} ${mode}`,
  ].join('\n')
}

export function parseCredsResult(stdout) {
  const line = lines(stdout).find(l => l.startsWith(CREDS_RESULT_MARKER))
  if (!line) return { error: 'no_result' }
  try {
    return JSON.parse(line.slice(CREDS_RESULT_MARKER.length))
  } catch {
    return { error: 'unparseable_result' }
  }
}

// --------------------------------------------------------------------------------------------- local credentials

/** Structural refusal: only plain credential ids, never a `*.pat` / `github*` file (the git push PAT). */
export function assertSyncableCredential(credentialId) {
  if (typeof credentialId !== 'string' || !SAFE_CREDENTIAL_ID_RE.test(credentialId))
    throw new PoolSyncError('credential_refused', 'unsafe credential id')
  if (/\.pat$/i.test(credentialId) || /github/i.test(credentialId))
    throw new PoolSyncError('credential_refused', 'refusing a git PAT credential file')
  return credentialId
}

function ownerOnlyFile(path) {
  const st = lstatSync(path, { throwIfNoEntry: false })
  if (!st) return 'unconfigured'
  if (st.isSymbolicLink() || !st.isFile() || st.size === 0) return 'unsafe'
  return (st.mode & 0o077) === 0 ? 'ok' : 'local_mode'
}

const PROFILE_COLUMNS = Object.freeze({
  id: 'id', name: 'name', endpoint: 'endpoint', model: 'model', protocol: 'protocol', credentialId: 'credential_id',
  priority: 'priority', enabled: 'enabled', contextWindow: 'context_window', maxTokens: 'max_tokens',
  thinkingLevel: 'thinking_level', roleAffinity: 'role_affinity', inputCostPerMtok: 'input_cost_per_mtok',
  cachedInputCostPerMtok: 'cached_input_cost_per_mtok', outputCostPerMtok: 'output_cost_per_mtok',
  healthState: 'health_state', cooldownUntil: 'cooldown_until',
}) // prettier-ignore

/** Local profiles (read-only SQLite) + credential digests. Key bytes are re-read only when a node needs them. */
export function readLocalProfiles(dataDir, { home = homedir() } = {}) {
  const dbPath = join(dataDir, 'kovo.sqlite')
  if (!existsSync(dbPath))
    throw new PoolSyncError('local_store_missing', `no kovo.sqlite in ${dataDir}`)
  const credDir = join(dataDir, 'credentials')
  const dirSt = lstatSync(credDir, { throwIfNoEntry: false })
  if (!dirSt?.isDirectory() || dirSt.isSymbolicLink())
    throw new PoolSyncError('local_credentials_dir_unsafe', `${credDir} is not a plain directory`)
  const patDir = join(home, '.config', 'guardian-git')
  const realCred = realpathSync(credDir)
  const realPat = existsSync(patDir) ? realpathSync(patDir) : resolve(patDir)
  if (realCred === realPat || realCred.startsWith(realPat + sep))
    throw new PoolSyncError('credential_refused', 'credentials dir is the git PAT dir')
  const db = new DatabaseSync(dbPath, { readOnly: true })
  let rows
  try {
    const cols = Object.entries(PROFILE_COLUMNS).map(([k, c]) => `${c} AS ${k}`)
    rows = db
      .prepare(`SELECT ${cols.join(', ')} FROM model_profiles ORDER BY priority DESC, name`)
      .all()
  } finally {
    db.close()
  }
  const profiles = []
  const skipped = []
  for (const raw of rows) {
    const row = { ...raw, enabled: Boolean(raw.enabled), cooldownUntil: raw.cooldownUntil ?? null }
    try {
      assertSyncableCredential(row.credentialId)
    } catch (err) {
      skipped.push({ name: row.name, reason: err.code })
      continue
    }
    const credPath = join(credDir, row.credentialId)
    const state = ownerOnlyFile(credPath)
    if (state !== 'ok') {
      skipped.push({ name: row.name, reason: state })
      continue
    }
    const sha256 = createHash('sha256').update(readFileSync(credPath)).digest('hex')
    profiles.push({ row, credPath, sha256 })
  }
  return { profiles, skipped }
}

function readKeyB64(credPath) {
  if (ownerOnlyFile(credPath) !== 'ok')
    throw new PoolSyncError('local_credential_unsafe', 'local credential changed mode/type mid-run')
  return readFileSync(credPath).toString('base64')
}

/** Stdin document. `withKeys` (Set of profile ids) selects which profiles carry key bytes; null = digest-only. */
export function buildCredsPayload(local, withKeys = null) {
  const profiles = local.profiles.map(p => {
    assertSyncableCredential(p.row.credentialId)
    const key = withKeys?.has(p.row.id) ? { keyB64: readKeyB64(p.credPath) } : {}
    return { row: p.row, sha256: p.sha256, ...key }
  })
  return JSON.stringify({ profiles })
}

// --------------------------------------------------------------------------------------------- per-node sync

const short = sha => (sha ? sha.slice(0, 8) : '-')

const blankRepo = state => ({ state, remoteHead: null, detail: null })
const blankImage = state => ({ state, remoteHash: null, detail: null })

function classifyRepo(st, sha) {
  if (!st || st.repo !== 'ok') return { ...blankRepo('absent'), detail: 'remote_repo_missing' }
  const state = st.head === sha && st.ref === sha ? 'ok' : 'drift'
  const detail = state === 'ok' ? null : st.attached
  return { state, remoteHead: st.head, detail }
}

function classifyImage(value, expected) {
  if (SHA_RE.test(value))
    return { state: value === expected ? 'ok' : 'stale', remoteHash: value, detail: null }
  const known = value === 'missing' || value === 'nodocker' || value === 'error'
  return known ? blankImage(value) : { ...blankImage('stale'), detail: 'unlabeled' }
}

function classifyCreds(res, { changed }) {
  if (res.error) return { state: 'error', profiles: [], load: null, error: res.error }
  if (res.store === 'missing')
    return { state: 'drift', profiles: [], load: null, error: 'remote_store_missing' }
  const profiles = res.profiles
  const load = res.load
  const bad = profiles.find(p => p.row === 'refused' || p.cred === 'unsafe' || p.cred === 'refused')
  if (bad)
    return {
      state: 'error',
      profiles,
      load,
      error: `profile_${bad.cred === 'ok' ? bad.row : bad.cred}`,
    }
  // Drift first: a drifted credential also fails the product load, and a sync run fixes both.
  if (profiles.some(p => p.row !== 'ok' || p.cred !== 'ok'))
    return { state: 'drift', profiles, load, error: null }
  if (load?.errors?.length) return { state: 'error', profiles, load, error: 'load_errors' }
  return { state: changed ? 'synced' : 'ok', profiles, load, error: null }
}

async function syncNodeCreds(node, ctx) {
  const ssh = (mode, withKeys) =>
    ctx.ssh(node, buildCredsScript({ repoDir: node.repoDir, dataDir: ctx.remoteDataDir, mode }), {
      input: buildCredsPayload(ctx.local.creds, withKeys),
    })
  const first = parseCredsResult((await ssh('check', null)).stdout)
  const checked = classifyCreds(first, { changed: false })
  if (ctx.check || checked.state !== 'drift') return checked
  // Key bytes travel ONLY for profiles whose remote credential is missing / stale / mis-permissioned.
  const needKey = new Set(
    ctx.local.creds.profiles
      .filter((_, i) => first.store === 'missing' || first.profiles[i]?.cred !== 'ok')
      .map(p => p.row.id),
  )
  return classifyCreds(parseCredsResult((await ssh('apply', needKey)).stdout), { changed: true })
}

async function syncRepo(node, repo, ctx) {
  const target = { host: node.host, repoDir: repo.dir }
  // ctx carries branch / run / connectSec / sshBin / scpBin / tmpRoot / lockDir; dryRun + force stay unset.
  const res =
    repo.key === 'guardian'
      ? await syncHostCoalesced(target, { ...ctx, sha: repo.sha, repoRoot: repo.root })
      : await syncHost(target, { ...ctx, targetSha: repo.sha, repoRoot: repo.root })
  if (res.status !== 'SYNCED' && res.status !== 'UP_TO_DATE')
    return [res.status, res.error].filter(Boolean).join(':')
  const ffRun = await ctx.ssh(
    node,
    buildDetachedFastForwardScript({ dir: repo.dir, sha: repo.sha }),
  )
  const ff = ffRun.stdout.match(/FF=(\w+)/)?.[1] ?? 'unknown'
  return ff === 'attached' || ff === 'ok' || ff === 'advanced' ? null : `ff_${ff}`
}

const emptyResult = (node, local) => ({
  ...{ node: node.name, host: node.host, status: 'error', error: null },
  ...{
    guardian: blankRepo('error'),
    foundry: blankRepo(local.foundry ? 'error' : 'skip'),
    image: blankImage('error'),
    creds: { state: 'skip' },
  },
})

export async function syncNode(node, ctx) {
  const spec = (key, dir, l) => ({ key, dir, sha: l.sha, root: l.root })
  const { guardian, foundry } = ctx.local
  const repos = [
    spec('guardian', node.repoDir, guardian),
    ...(foundry ? [spec('foundry', node.foundryDir, foundry)] : []),
  ]
  const query = async () => {
    const r = await ctx.ssh(
      node,
      buildStateScript({ repos, branch: ctx.branch, image: ctx.local.image.name }),
    )
    return r.code === 0
      ? parseState(
          r.stdout,
          repos.map(x => x.key),
        )
      : null
  }
  const result = emptyResult(node, ctx.local)
  const before = await query()
  if (!before) return { ...result, error: 'ssh_unreachable' }
  const details = {}
  let imageDetail = null
  let rebuilt = false
  if (!ctx.check) {
    for (const repo of repos)
      if (classifyRepo(before.repos[repo.key], repo.sha).state === 'drift')
        details[repo.key] = await syncRepo(node, repo, ctx)
    const img = classifyImage(before.image, ctx.local.image.sourceHash)
    if (ctx.withImage && (img.state === 'stale' || img.state === 'missing')) {
      const mid = Object.keys(details).length ? await query() : before
      if (mid && classifyRepo(mid.repos.guardian, ctx.local.guardian.sha).state === 'ok') {
        const script = buildImageBuildScript({ dir: node.repoDir, image: ctx.local.image.name })
        const b = await ctx.ssh(node, script, { keepalive: true })
        rebuilt = b.code === 0
        imageDetail = rebuilt ? null : `build_exit_${b.code}`
      } else imageDetail = 'guardian_not_converged'
    }
  }
  const after = ctx.check ? before : await query()
  if (!after) return { ...result, error: 'ssh_unreachable' }
  for (const repo of repos) {
    const c = classifyRepo(after.repos[repo.key], repo.sha)
    const wasDrift = classifyRepo(before.repos[repo.key], repo.sha).state === 'drift'
    const state = c.state === 'ok' && wasDrift ? 'synced' : c.state
    result[repo.key] = { ...c, state, detail: details[repo.key] ?? c.detail }
  }
  const img = classifyImage(after.image, ctx.local.image.sourceHash)
  const imageState = img.state === 'ok' && rebuilt ? 'rebuilt' : img.state
  const detail = imageDetail ?? img.detail
  result.image = { state: imageState, remoteHash: img.remoteHash, detail }
  if (ctx.local.creds) result.creds = await syncNodeCreds(node, ctx)
  const states = [result.guardian, result.foundry, result.image, result.creds].map(c => c.state)
  const ladder = [
    [ERROR_STATES, 'error'],
    [DRIFT_STATES, 'drifted'],
    [CHANGED_STATES, 'synced'],
  ]
  result.status = ladder.find(([set]) => states.some(s => set.has(s)))?.[1] ?? 'converged'
  return result
}

// --------------------------------------------------------------------------------------------- orchestration

async function gitSha(run, root, ref) {
  const r = await run('git', ['-C', root, 'rev-parse', '-q', '--verify', ref])
  const out = r.stdout.trim()
  return r.code === 0 && SHA_RE.test(out) ? out : null
}

async function localRepo(run, root, branch) {
  const sha =
    (await gitSha(run, root, `refs/heads/${branch}^{commit}`)) ??
    (await gitSha(run, root, 'HEAD^{commit}'))
  if (!sha) throw new PoolSyncError('local_repo_unresolved', `cannot resolve ${branch} in ${root}`)
  return { root, sha }
}

function localFoundryRoot(env, home) {
  const candidates = [join(home, 'guardian-lab', 'foundry'), join(home, 'foundry')]
  return env.KOVO_FOUNDRY_DIR || (candidates.find(d => existsSync(join(d, '.git'))) ?? null)
}

export async function poolSync(opts, deps = {}) {
  const env = deps.env ?? process.env
  const home = env.HOME || homedir()
  const sshBin = env.KOVO_SSH_BIN || 'ssh'
  const scpBin = env.KOVO_SCP_BIN || 'scp'
  const cacheDir = join(home, '.cache', 'kovo')
  const tmpRoot = join(cacheDir, 'tmp')
  mkdirSync(tmpRoot, { recursive: true, mode: 0o700 })
  const baseRun = deps.run ?? ((cmd, args, o) => spawnRun(cmd, args, { env, ...o }))
  const controlPath = join(cacheDir, 'ssh-cm-%r@%h:%p')
  const run = controlMasterRun(baseRun, { sshBin, scpBin, controlPath })
  const nodes = resolveNodes(opts, { env })
  if (!nodes.length) throw new PoolConfigError('no headless pool nodes configured')
  const image = env.KOVO_WORKER_IMAGE || 'kovo-worker:v4'
  if (!IMAGE_RE.test(image))
    throw new PoolConfigError(`invalid KOVO_WORKER_IMAGE ${JSON.stringify(image)}`)
  const guardianRoot =
    deps.repoRoot ?? env.KOVO_SYNC_REPO ?? resolve(fileURLToPath(new URL('..', import.meta.url)))
  const guardian = await localRepo(run, guardianRoot, opts.branch)
  const foundryRoot = localFoundryRoot(env, home)
  const dataDir = opts.dataDir ?? env.KOVO_DATA_DIR ?? join(home, 'guardian-data')
  const local = {
    guardian,
    foundry: foundryRoot ? await localRepo(run, foundryRoot, opts.branch) : null,
    image: { name: image, sourceHash: await gitSha(run, guardian.root, `${guardian.sha}:worker`) },
    creds: opts.withCreds ? readLocalProfiles(dataDir, { home }) : null,
  }
  const connectSec = DEFAULT_CONNECT_TIMEOUT_SEC
  const sshBase = sshOptions([`ConnectTimeout=${connectSec}`, 'BatchMode=yes'])
  const ctx = {
    ...{
      check: opts.check,
      withImage: opts.withImage,
      branch: opts.branch,
      local,
      run,
      sshBin,
      scpBin,
    },
    ...{
      tmpRoot,
      connectSec,
      remoteDataDir: opts.remoteDataDir ?? REMOTE_DATA_DIR,
      lockDir: stateDir(env),
    },
    ssh: (node, script, { input, keepalive = false } = {}) =>
      run(sshBin, [...sshBase, ...(keepalive ? SSH_KEEPALIVE_OPTS : []), '--', node.host, script], {
        input,
      }),
  }
  let results
  try {
    const settle = n =>
      syncNode(n, ctx).catch(err => ({
        ...emptyResult(n, local),
        error: String(err?.code ?? err?.message ?? err),
      }))
    results = await Promise.all(nodes.map(settle))
  } finally {
    await Promise.all(nodes.map(n => run(sshBin, ['-O', 'exit', '--', n.host])))
  }
  const ok = results.every(r => r.status === 'converged' || r.status === 'synced')
  return {
    schema: SCHEMA,
    mode: opts.check ? 'check' : 'sync',
    ok,
    exitCode: ok ? 0 : 1,
    local: {
      branch: opts.branch,
      guardian: { sha: guardian.sha },
      foundry: local.foundry ? { sha: local.foundry.sha } : null,
      image: local.image,
      creds: local.creds && { profiles: local.creds.profiles.length, skipped: local.creds.skipped },
    },
    nodes: results,
  }
}

export function formatTable(res) {
  const words = (...xs) => xs.filter(Boolean).join(' ')
  const cell = c =>
    words(
      c.state,
      (c.remoteHead ?? c.remoteHash) && short(c.remoteHead ?? c.remoteHash),
      c.load && `${c.load.loaded}/${c.load.enabledRows}`,
      c.detail ?? c.error,
    )
  const rows = [['NODE', 'GUARDIAN', 'FOUNDRY', 'CREDS', 'IMAGE', 'STATUS']]
  for (const n of res.nodes)
    rows.push([
      n.node,
      ...[n.guardian, n.foundry, n.creds, n.image].map(cell),
      words(n.status, n.error),
    ])
  const widths = rows[0].map((_, i) => Math.max(...rows.map(r => r[i].length)))
  const { local: l } = res
  const shas = `guardian=${short(l.guardian.sha)} foundry=${short(l.foundry?.sha)} image=${short(l.image.sourceHash)}`
  const head = words(
    `[kovo-pool-sync] ${res.mode} ${l.branch}:`,
    shas,
    l.creds && `creds=${l.creds.profiles}`,
  )
  return (
    [
      head,
      ...rows.map(r =>
        r
          .map((v, i) => v.padEnd(widths[i]))
          .join(' | ')
          .trimEnd(),
      ),
    ].join('\n') + '\n'
  )
}

async function main(argv = process.argv.slice(2)) {
  let opts
  try {
    opts = parseArgs(argv)
  } catch (err) {
    process.stderr.write(`[kovo-pool-sync] ${err?.message ?? err}\n${USAGE}`)
    process.exitCode = USAGE_EXIT_CODE
    return
  }
  if (opts.help) return void process.stdout.write(USAGE)
  let res
  try {
    res = await poolSync(opts)
  } catch (err) {
    if (!(err instanceof PoolConfigError || err instanceof PoolSyncError)) throw err
    process.stderr.write(`[kovo-pool-sync] ${err.message}\n`)
    process.exitCode = USAGE_EXIT_CODE
    return
  }
  process.stdout.write(opts.json ? `${JSON.stringify(res)}\n` : formatTable(res))
  process.exitCode = res.exitCode
}

if (process.argv[1] && pathToFileURL(resolve(process.argv[1])).href === import.meta.url) {
  main().catch(err => {
    process.stderr.write(`[kovo-pool-sync] fatal: ${err?.code ?? err?.name ?? 'error'}\n`)
    process.exitCode = 1
  })
}

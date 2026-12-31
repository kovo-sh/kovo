#!/usr/bin/env node
/**
 * kovo-pool-sync: one-command, stateless, idempotent lockstep sync of every headless pool node.
 *
 *   node scripts/kovo-pool-sync.mjs [--nodes w1,w2,w3] [--check] [--with-creds] [--with-image] [--json]
 *        [--states-only] [--branch main] [--data-dir <local kovo data dir>] [--remote-data-dir ~/guardian-data]
 *
 * Select headless nodes with `--nodes name[=host],...`, `KOVO_POOL_CONFIG`, or the compute pool registry.
 * A legacy `pool.json` is used only when it is the sole config. SSH and SCP share a ControlMaster per node.
 *
 * Sync fast-forwards guardian and foundry with secret-free bundles via sync-remote-main and repairs root and
 * worker deps on converged checkouts using the lockfile stamps shared with pool-join.sh. `--with-image` also
 * rebuilds a missing or stale worker image using the guardian worker tree hash.
 *
 * `--with-creds` mirrors model profiles, their credentials, and the state files listed in STATE_FILES.
 * Drifted files travel base64 over SSH stdin and are replaced atomically with mode 0600.
 * Missing lab manifests produce a warning because lab admission requires them.
 * GitHub credentials and pin ledgers stay node-local. Each registered node also gets ONLY its own registry entry as
 * its ~/.config/kovo/compute-pool.json (0600; lib/pool-node-registry.mts), so nodeRole() there resolves headless.
 * It also gets the state of every machine as pool-machine-states.json (lib/pool-machine-states.mts); `--states-only`
 * ships just that file, with no other step, and refuses --with-creds and --with-image.
 * A `testsOnly` node gets the guardian checkout (created when missing) and its deps, never credentials, state files, the
 * worker image or foundry, whatever the flags; a missing Playwright Chromium is drift (lib/pool-sync-tests-only.mts).
 * `--check` reports drift without repairing it. Only structured remote state is reported.
 * Exit: 0 every node converged/synced, 1 drift or node error, 2 usage/config error.
 */
import { spawn } from 'node:child_process'
import { existsSync, mkdirSync, readFileSync } from 'node:fs'
import { homedir } from 'node:os'
import { join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { parseArgs as parseCliArgs } from 'node:util'
import { findRemoteNode, remoteLayoutDir } from './lib/kovo-paths.mts'
import { CYBER_ENV_FILENAME, cyberEnvFile } from './lib/dispatch-cyber-env.mts'
import { resolveKovoStateDir } from './lib/kovo-state-dir.mts'
import * as machines from './lib/pool-machine-states.mts'
import * as ownRegistry from './lib/pool-node-registry.mts'
import * as stateFiles from './lib/pool-sync-state-files.mts'
import {
  PoolConfigError,
  REMOTE_PATH_PREFIX,
  SSH_KEEPALIVE_OPTS,
  loadPoolConfig,
  poolConfigPath,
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
import {
  CREDS_RESULT_MARKER,
  PoolSyncError,
  REMOTE_CREDS_PROGRAM,
  buildCredsPayload,
  classifyCreds,
  parseCredsResult,
  readLocalProfiles,
} from './lib/pool-sync-creds.mts'
import {
  buildRootDepsSyncCmd,
  foldRootDeps,
  NPM_INSTALL_LOCK_TAKE_SH,
  parseRootDepsResult,
  rootDepsSpec,
} from './lib/pool-sync-deps.mts'
import {
  createCheckout,
  probeChromium,
  testsOnlyCtx,
  testsOnlyEntry,
} from './lib/pool-sync-tests-only.mts'

export {
  CREDS_RESULT_MARKER,
  MIRRORED_ROW_FIELDS,
  PoolSyncError,
  REMOTE_CREDS_PROGRAM,
  assertSyncableCredential,
  buildCredsPayload,
  parseCredsResult,
  readLocalProfiles,
} from './lib/pool-sync-creds.mts'

export const SCHEMA = 'kovo-pool-sync/v1'
export const USAGE_EXIT_CODE = 2
export const WORKER_IMAGE_LABEL = 'kovo.worker.source_hash'
const CONTROL_PERSIST_MS = 60_000
const HOST_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,62}$/
const IMAGE_RE = /^[a-z0-9][a-z0-9._/-]*(?::[A-Za-z0-9._-]+)?$/
const SHA_RE = /^[0-9a-f]{40}$/
/** Component states: errors need an operator, drift is fixable by a sync run. */
const ERROR_STATES = new Set(['error', 'absent', 'nodocker'])
const DRIFT_STATES = new Set(['drift', 'stale', 'missing'])
const CHANGED_STATES = new Set(['synced', 'rebuilt'])
/** Remote worker deps: probe states that a sync run repairs, and the file paths shared with pool-join.sh step 3. */
const WORKER_DEPS_DRIFT = new Set(['missing', 'stale'])
const WORKER_DEPS_SENTINEL = 'worker/node_modules/just-bash'
const WORKER_DEPS_STAMP = 'worker/node_modules/.kovo-worker-lock.sha256'
const WORKER_DEPS_LOCK = 'worker/package-lock.json'
const STRING_ARGS = ['nodes', 'branch', 'data-dir', 'remote-data-dir']
const BOOLEAN_ARGS = ['check', 'with-creds', 'with-image', 'json', 'states-only']
const camel = k => k.replace(/-([a-z])/g, (_, c) => c.toUpperCase())
const USAGE = `usage: node scripts/kovo-pool-sync.mjs [--nodes w1,w2=host] [--check] [--with-creds] [--with-image] [--json]
       [--states-only] [--branch main] [--data-dir <dir>] [--remote-data-dir ~/guardian-data]
`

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
  // `name` or `name=host` (the compute-pool `{ name, host }` alias form); both parts must be plain host tokens.
  const nodes = (values.nodes ?? '')
    .split(/\s*,\s*/)
    .filter(Boolean)
    .map(entry => {
      const [name, host = name, ...rest] = entry.split('=')
      if (rest.length || !HOST_RE.test(name) || !HOST_RE.test(host))
        throw new PoolConfigError(`invalid --nodes entry ${JSON.stringify(entry)}`)
      return { name, host }
    })
  const opts = Object.fromEntries(Object.entries(values).map(([k, v]) => [camel(k), v]))
  Object.assign(opts, { nodes, branch: validateBranchName(values.branch ?? 'main') })
  if (opts.statesOnly && (opts.withCreds || opts.withImage))
    throw new PoolConfigError('--states-only cannot be combined with --with-creds or --with-image')
  if (opts.remoteDataDir !== undefined) validateRemoteRepoDir(opts.remoteDataDir)
  return opts
}

/**
 * Pool node list source. `KOVO_POOL_CONFIG` is an explicit file; otherwise the compute pool registry is
 * authoritative and a legacy `<stateDir>/pool.json` is retired: ignored beside a registry, read only when alone.
 */
export function resolvePoolSource(env, exists = existsSync) {
  if (env.KOVO_POOL_CONFIG) {
    if (!exists(env.KOVO_POOL_CONFIG))
      throw new PoolConfigError(
        `KOVO_POOL_CONFIG ${JSON.stringify(env.KOVO_POOL_CONFIG)} does not exist`,
      )
    return { file: env.KOVO_POOL_CONFIG, warnings: [] }
  }
  const legacy = join(stateDir(env), 'pool.json')
  if (!exists(legacy)) return { file: null, warnings: [] }
  const registry = env.KOVO_COMPUTE_POOL?.trim() ? 'KOVO_COMPUTE_POOL' : poolConfigPath(env)
  if (registry === 'KOVO_COMPUTE_POOL' || exists(registry))
    return {
      file: null,
      warnings: [`legacy ${legacy} ignored: ${registry} is the pool registry; delete it`],
    }
  const warn = `legacy ${legacy} is deprecated: rename it to ${poolConfigPath(env)}`
  return { file: legacy, warnings: [warn] }
}

/** What the one registry parser reads: a pool file shares the compute-pool schema. */
function registryIo(
  { env, readFile = p => readFileSync(p, 'utf8'), exists = existsSync },
  source = resolvePoolSource(env, exists),
) {
  const poolEnv = source.file ? { ...env, KOVO_COMPUTE_POOL: readFile(source.file) } : env
  return { env: poolEnv, readFile, exists }
}

/**
 * Headless targets: --nodes, else KOVO_POOL_CONFIG, else the compute pool registry. `--nodes` only narrows the
 * set: each named node still takes its registry entry (layout, and its ssh alias unless `name=host` overrides it).
 * Dirs per node (kovo-paths): repo / foundry from `layout` (foundry defaults beside a relocated repo), data from
 * `--remote-data-dir` > layout.data > canonical, tmp only when the layout pins it.
 */
export function resolveNodes(
  opts,
  { env = process.env, readFile = p => readFileSync(p, 'utf8'), exists = existsSync } = {},
) {
  const source = resolvePoolSource(env, exists)
  const io = registryIo({ env, readFile, exists }, source)
  const registry = loadPoolConfig({ ...io, includeTestsOnlyNodes: true })
  const nodes = opts.nodes.length
    ? opts.nodes.map(n => {
        const reg = findRemoteNode(registry, n.name)
        const host = n.host !== n.name ? n.host : (reg?.host ?? n.host)
        const local = n.name === 'local'
        const tests = local ? null : testsOnlyEntry(registry, { name: n.name, host }, io)
        return { ...(tests ?? reg), name: n.name, host, local, registryEntry: reg }
      })
    : registry.map(n => ({ ...n, registryEntry: n }))
  const targets = nodes
    .filter(n => !n.local)
    .map(n => ({
      name: n.name,
      host: n.host ?? n.name,
      repoDir: remoteLayoutDir(n, 'repo'),
      foundryDir: remoteLayoutDir(n, 'foundry'),
      dataDir: remoteLayoutDir(n, 'data', opts.remoteDataDir ?? null),
      ...(n.layout?.tmp ? { tmpDir: n.layout.tmp } : {}),
      ...(n.testsOnly ? { testsOnly: true, os: n.os } : {}),
      ownRegistry:
        n.registryEntry && !n.testsOnly ? ownRegistry.ownNodeRegistry(n.registryEntry) : null,
    }))
  return { nodes: targets, warnings: opts.nodes.length ? [] : source.warnings }
}

/** Child-process runner: { code, stdout, stderr }, never rejects; `input` is written to the child's stdin. */
export function spawnRun(cmd, args, { env = process.env, input, timeout } = {}) {
  return new Promise(done => {
    let child
    try {
      child = spawn(cmd, args, {
        env,
        timeout,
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
  // Worker deps probe (guardian only), run inside the checkout: none (no worker lockfile) | missing | stale | ok.
  const depsProbe = P =>
    ` if [ ! -f ${WORKER_DEPS_LOCK} ]; then echo ${P}_WORKER_DEPS=none; ` +
    `elif [ ! -d ${WORKER_DEPS_SENTINEL} ]; then echo ${P}_WORKER_DEPS=missing; ` +
    `elif [ "$(cat ${WORKER_DEPS_STAMP} 2>/dev/null)" = "$(sha256sum <${WORKER_DEPS_LOCK} | cut -d' ' -f1)" ]; ` +
    `then echo ${P}_WORKER_DEPS=ok; else echo ${P}_WORKER_DEPS=stale; fi;`
  for (const r of repos) {
    const P = r.key.toUpperCase()
    lines.push(
      `( cd ${remotePathExpr(r.dir)} 2>/dev/null && git rev-parse --git-dir >/dev/null 2>&1 || { echo ${P}_REPO=missing; exit 0; }; ` +
        `echo ${P}_REPO=ok; echo "${P}_HEAD=$(git rev-parse -q --verify 'HEAD^{commit}' || echo none)"; ` +
        `echo "${P}_REF=$(git rev-parse -q --verify ${shellQuote(`refs/heads/${branch}^{commit}`)} || echo none)"; ` +
        `echo "${P}_ATTACHED=$(git symbolic-ref -q HEAD || echo detached)";${r.workerDeps ? depsProbe(P) : ''} )`,
    )
  }
  if (image === null) return [...lines, 'echo IMAGE=skip'].join('\n')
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
            workerDeps: kv[`${P}_WORKER_DEPS`] ?? null,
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
 * Under the shared install lock (waits out a sync's detached `npm ci`): install `worker/node_modules` lockfile-exact,
 * verify the sentinel, then stamp the lockfile sha256; the EXIT trap releases the lock.
 */
export function buildWorkerDepsScript({ dir }) {
  const npm = '--prefix worker --no-audit --no-fund'
  return [
    `PATH="${REMOTE_PATH_PREFIX}:$PATH"; export PATH`,
    REMOTE_LOW_PRIORITY_SH,
    `cd ${remotePathExpr(dir)} || exit 3`,
    'log="$(git rev-parse --git-dir)/kovo-pool-sync-worker-deps.log"',
    NPM_INSTALL_LOCK_TAKE_SH,
    `if command -v sandbox-dev >/dev/null 2>&1; then $LP sandbox-dev npm ci ${npm} >"$log" 2>&1; ` +
      `else $LP npm ci ${npm} --ignore-scripts >"$log" 2>&1; fi || exit 4`,
    `[ -d ${WORKER_DEPS_SENTINEL} ] || exit 5`,
    `h="$(sha256sum <${WORKER_DEPS_LOCK} | cut -d' ' -f1)" && printf '%s\n' "$h" >${WORKER_DEPS_STAMP}`,
  ].join('\n')
}

export function buildCredsScript({ repoDir, dataDir, mode }) {
  if (mode !== 'check' && mode !== 'apply') throw new PoolSyncError('invalid_creds_mode')
  return [
    `PATH="${REMOTE_PATH_PREFIX}:$PATH"; export PATH`,
    'umask 077',
    `cd ${remotePathExpr(repoDir)} 2>/dev/null || { echo ${shellQuote(`${CREDS_RESULT_MARKER}{"error":"remote_repo_missing"}`)}; exit 0; }`,
    `exec node --input-type=module -e ${shellQuote(REMOTE_CREDS_PROGRAM)} ${remotePathExpr(dataDir)} ${mode}`,
  ].join('\n')
}

// Dispatch and lab admission use canonical paths on workers.
const STATE_FILES = [
  ['cyberEnv', CYBER_ENV_FILENAME, 'CYBER_ENV'],
  ['frozenBlindTargets', 'frozen-blind-targets.json', 'FROZEN_BLIND_TARGETS'],
  ['ossCorpusManifest', 'oss-corpus-manifest.json', 'OSS_CORPUS_MANIFEST'],
]
const NODE_REGISTRY_FILE = [
  'nodeRegistry',
  ownRegistry.NODE_REGISTRY_FILENAME,
  ownRegistry.NODE_REGISTRY_MARKER,
]

export const readLocalCyberEnv = (env, readFile = readFileSync) =>
  stateFiles.readLocalStateFile(cyberEnvFile(env), 'CYBER_ENV', readFile)

export const buildCyberEnvScript = mode =>
  stateFiles.buildStateFileScript(CYBER_ENV_FILENAME, 'CYBER_ENV', mode)
export const parseCyberEnvState = stdout => stateFiles.parseStateFileProbe(stdout, 'CYBER_ENV')

// --------------------------------------------------------------------------------------------- per-node sync

const short = sha => (sha ? sha.slice(0, 8) : '-')

const blankRepo = state => ({ state, remoteHead: null, detail: null })
const blankImage = state => ({ state, remoteHash: null, detail: null })

function classifyRepo(st, sha, absent = 'absent') {
  if (!st || st.repo !== 'ok') return { ...blankRepo(absent), detail: 'remote_repo_missing' }
  const state = st.head === sha && st.ref === sha ? 'ok' : 'drift'
  const detail = state === 'ok' ? null : st.attached
  return { state, remoteHead: st.head, detail }
}

function classifyImage(value, expected) {
  if (SHA_RE.test(value))
    return { state: value === expected ? 'ok' : 'stale', remoteHash: value, detail: null }
  const known = ['missing', 'nodocker', 'error', 'skip'].includes(value)
  return known ? blankImage(value) : { ...blankImage('stale'), detail: 'unlabeled' }
}

/** Fold the guardian checkout's worker deps into its repo cell (repo drift / errors dominate). */
function foldWorkerDeps(cell, deps, attempt) {
  if (cell.state !== 'ok' && cell.state !== 'synced') return cell
  if (deps === 'ok' || deps === 'none')
    return attempt ? { ...cell, state: 'synced', detail: 'worker_deps_installed' } : cell
  if (attempt) return { ...cell, state: 'error', detail: attempt.error ?? 'worker_deps_unverified' }
  if (WORKER_DEPS_DRIFT.has(deps)) return { ...cell, state: 'drift', detail: `worker_deps_${deps}` }
  return { ...cell, state: 'error', detail: 'worker_deps_unprobed' }
}

async function syncNodeCreds(node, ctx) {
  const ssh = (mode, withKeys) =>
    ctx.ssh(node, buildCredsScript({ repoDir: node.repoDir, dataDir: node.dataDir, mode }), {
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
  const target = {
    host: node.host,
    repoDir: repo.dir,
    ...(node.tmpDir ? { tmpDir: node.tmpDir } : {}),
  }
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
  node: node.name,
  host: node.host,
  status: 'error',
  error: null,
  guardian: blankRepo('error'),
  foundry: blankRepo(local.foundry && !node.testsOnly ? 'error' : 'skip'),
  image: blankImage(node.testsOnly ? 'skip' : 'error'),
  creds: { state: 'skip' },
  nodeRegistry: { state: 'skip' },
  machineStates: { state: 'skip' },
})

export async function syncNode(node, poolCtx) {
  const ctx = node.testsOnly ? testsOnlyCtx(node, poolCtx) : poolCtx
  // Only a testsOnly node's missing checkout is created here; pool-join.sh owns every other node's.
  const classify = (st, sha) => classifyRepo(st, sha, node.testsOnly ? 'missing' : 'absent')
  const spec = (key, dir, l) => ({ key, dir, sha: l.sha, root: l.root })
  const { guardian, foundry } = ctx.local
  const repos = [
    { ...spec('guardian', node.repoDir, guardian), workerDeps: true },
    ...(foundry ? [spec('foundry', node.foundryDir, foundry)] : []),
  ]
  const query = async () => {
    const r = await ctx.ssh(
      node,
      buildStateScript({ repos, branch: ctx.branch, image: ctx.local.image?.name ?? null }),
    )
    return r.code === 0
      ? parseState(
          r.stdout,
          repos.map(x => x.key),
        )
      : null
  }
  const rootDepsRun = async mode => {
    if (!ctx.local.rootDeps) return null
    const cmd = { remoteRepoDir: node.repoDir, ...ctx.local.rootDeps, mode }
    const script = buildRootDepsSyncCmd({ ...cmd, lowPrioritySh: REMOTE_LOW_PRIORITY_SH })
    const r = await ctx.ssh(node, script, { keepalive: mode === 'repair' })
    return parseRootDepsResult(r.stdout)
  }
  const result = emptyResult(node, ctx.local)
  const before = await query()
  if (!before) return { ...result, error: 'ssh_unreachable' }
  const details = {}
  let imageDetail = null
  let rebuilt = false
  let depsAttempt = null
  let rootDeps = null
  if (ctx.check && classify(before.repos.guardian, guardian.sha).state === 'ok')
    rootDeps = await rootDepsRun('check')
  if (!ctx.check) {
    for (const repo of repos) {
      const { state } = classify(before.repos[repo.key], repo.sha)
      if (!DRIFT_STATES.has(state)) continue
      const refused = state === 'missing' ? await createCheckout(node, ctx) : null
      details[repo.key] = refused ?? (await syncRepo(node, repo, ctx))
    }
    const mid = Object.keys(details).length ? await query() : before
    const guardianOk = mid && classify(mid.repos.guardian, guardian.sha).state === 'ok'
    if (guardianOk) rootDeps = await rootDepsRun('repair')
    if (guardianOk && WORKER_DEPS_DRIFT.has(mid.repos.guardian.workerDeps)) {
      const d = await ctx.ssh(node, buildWorkerDepsScript({ dir: node.repoDir }), {
        keepalive: true,
      })
      depsAttempt = { error: d.code === 0 ? null : `worker_deps_exit_${d.code}` }
    }
    const img = classifyImage(before.image, ctx.local.image?.sourceHash)
    if (ctx.withImage && (img.state === 'stale' || img.state === 'missing')) {
      if (guardianOk) {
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
    const c = classify(after.repos[repo.key], repo.sha)
    const wasDrift = DRIFT_STATES.has(classify(before.repos[repo.key], repo.sha).state)
    const state = c.state === 'ok' && wasDrift ? 'synced' : c.state
    result[repo.key] = { ...c, state, detail: details[repo.key] ?? c.detail }
  }
  const depsNow = after.repos.guardian?.workerDeps ?? null
  result.guardian = foldWorkerDeps(result.guardian, depsNow, depsAttempt)
  result.guardian = foldRootDeps(result.guardian, rootDeps, { check: ctx.check })
  const img = classifyImage(after.image, ctx.local.image?.sourceHash)
  const imageState = img.state === 'ok' && rebuilt ? 'rebuilt' : img.state
  const detail = imageDetail ?? img.detail
  result.image = { state: imageState, remoteHash: img.remoteHash, detail }
  if (ctx.local.creds) {
    result.creds = {
      ...(await syncNodeCreds(node, ctx)),
      ...Object.fromEntries(
        await Promise.all(
          STATE_FILES.map(async file => [
            file[0],
            await stateFiles.syncNodeStateFile(node, ctx, file),
          ]),
        ),
      ),
    }
  }
  // The node's own single-entry registry (never a sibling's): skip for a node absent from the registry.
  result.nodeRegistry = await stateFiles.syncNodeStateFile(
    node,
    ctx,
    NODE_REGISTRY_FILE,
    node.ownRegistry,
  )
  result.machineStates = await machines.syncNodeMachineStates(node, ctx, ctx.registryIo)
  if (node.testsOnly) {
    const converged = ['ok', 'synced'].includes(result.guardian.state)
    result.chromium = await probeChromium(node, { ssh: ctx.ssh, converged })
  }
  const stateFileCells = [...STATE_FILES.map(([key]) => result.creds[key]), result.nodeRegistry]
  stateFileCells.push(result.machineStates)
  const nodeCells = [result.guardian, result.foundry, result.image, result.creds, result.chromium]
  const cells = [...nodeCells, ...stateFileCells]
  const states = cells.filter(Boolean).map(c => c.state)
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

/** Local foundry checkout: KOVO_FOUNDRY_DIR, else `<repo>/foundry`, the repo's sibling, then the home layouts. */
export function localFoundryRoot(env, home, guardianRoot, exists = existsSync) {
  if (env.KOVO_FOUNDRY_DIR) return env.KOVO_FOUNDRY_DIR
  const repo = resolve(guardianRoot)
  const candidates = [join(repo, 'foundry'), join(repo, '..', 'foundry')]
  candidates.push(join(home, 'guardian-lab', 'foundry'), join(home, 'foundry'))
  return candidates.find(d => exists(join(d, '.git'))) ?? null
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
  const { nodes, warnings } = resolveNodes(opts, { env })
  if (!nodes.length) throw new PoolConfigError('no headless pool nodes configured')
  const connectSec = DEFAULT_CONNECT_TIMEOUT_SEC
  const sshBase = sshOptions([`ConnectTimeout=${connectSec}`, 'BatchMode=yes'])
  const mode = opts.check ? 'check' : 'sync'
  const readRegistry = () => registryIo({ env })
  if (opts.statesOnly) {
    const wire = { check: opts.check === true, run: baseRun, sshBin, sshBase }
    const res = await machines.syncMachineStatesOnly({ nodes, registryIo: readRegistry, ...wire })
    return { schema: SCHEMA, mode, warnings, ...res }
  }
  const image = env.KOVO_WORKER_IMAGE || 'kovo-worker:v4'
  if (!IMAGE_RE.test(image))
    throw new PoolConfigError(`invalid KOVO_WORKER_IMAGE ${JSON.stringify(image)}`)
  const guardianRoot =
    deps.repoRoot ?? env.KOVO_SYNC_REPO ?? resolve(fileURLToPath(new URL('..', import.meta.url)))
  const guardian = await localRepo(run, guardianRoot, opts.branch)
  const foundryRoot = localFoundryRoot(env, home, guardianRoot)
  const rootDeps = rootDepsSpec(guardian.root, guardian.sha)
  if (rootDeps?.skipped) warnings.push(rootDeps.skipped)
  const dataDir = opts.dataDir ?? env.KOVO_DATA_DIR ?? join(home, 'guardian-data')
  const local = {
    guardian,
    foundry: foundryRoot ? await localRepo(run, foundryRoot, opts.branch) : null,
    image: { name: image, sourceHash: await gitSha(run, guardian.root, `${guardian.sha}:worker`) },
    creds: opts.withCreds ? readLocalProfiles(dataDir, { home }) : null,
    stateFiles: {},
    rootDeps: rootDeps?.skipped ? null : rootDeps,
  }
  if (opts.withCreds) {
    const stateDir = resolveKovoStateDir({ HOME: home })
    for (const [key, name, marker] of STATE_FILES) {
      local.stateFiles[key] =
        key === 'cyberEnv'
          ? readLocalCyberEnv(env)
          : stateFiles.readLocalStateFile(
              join(stateDir, name),
              marker,
              stateFiles.readManifestBytes,
            )
      if (key !== 'cyberEnv' && !local.stateFiles[key])
        warnings.push(
          `coordinator ${name} missing: workers fail closed at lab admission without it`,
        )
    }
  }
  const ctx = {
    registryIo: readRegistry,
    check: opts.check,
    withImage: opts.withImage,
    branch: opts.branch,
    local,
    run,
    sshBin,
    scpBin,
    tmpRoot,
    connectSec,
    lockDir: stateDir(env),
    sshEnv: env,
    // `session`: the closed ssh session of a tests-only node (lib/tests-only-trust.mts).
    ssh: (node, script, { input, keepalive = false, session = { opts: [], env } } = {}) => {
      const opts = [...sshBase, ...session.opts, ...(keepalive ? SSH_KEEPALIVE_OPTS : [])]
      return run(sshBin, [...opts, '--', node.host, script], { input, env: session.env })
    },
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
    mode,
    ok,
    warnings,
    exitCode: ok ? 0 : 1,
    local: {
      branch: opts.branch,
      guardian: { sha: guardian.sha },
      foundry: local.foundry ? { sha: local.foundry.sha } : null,
      image: local.image,
      creds: local.creds && {
        profiles: local.creds.profiles.length,
        skipped: local.creds.skipped,
        ...Object.fromEntries(
          STATE_FILES.map(([key]) => [key, local.stateFiles[key] ? 'present' : 'absent']),
        ),
      },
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
      c.cyberEnv && `cyber=${c.cyberEnv.state}`,
      c.frozenBlindTargets && `blind=${c.frozenBlindTargets.state}`,
      c.ossCorpusManifest && `corpus=${c.ossCorpusManifest.state}`,
    )
  const rows = [['NODE', 'GUARDIAN', 'FOUNDRY', 'CREDS', 'IMAGE', 'STATUS']]
  for (const n of res.nodes)
    rows.push([
      n.node,
      ...[n.guardian, n.foundry, n.creds, n.image].map(cell),
      words(
        n.status,
        n.error,
        `registry=${n.nodeRegistry?.state ?? 'skip'}`,
        `states=${n.machineStates?.state ?? 'skip'}`,
        n.chromium && `chromium=${cell(n.chromium)}`,
      ),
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
  for (const w of res.warnings) process.stderr.write(`[kovo-pool-sync] warning: ${w}\n`)
  const format = opts.statesOnly ? machines.formatMachineStates : formatTable
  process.stdout.write(opts.json ? `${JSON.stringify(res)}\n` : format(res))
  process.exitCode = res.exitCode
}

if (process.argv[1] && pathToFileURL(resolve(process.argv[1])).href === import.meta.url) {
  main().catch(err => {
    process.stderr.write(`[kovo-pool-sync] fatal: ${err?.code ?? err?.name ?? 'error'}\n`)
    process.exitCode = 1
  })
}

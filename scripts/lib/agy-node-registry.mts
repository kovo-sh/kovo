/**
 * agy-node-registry: where one-off agy (Gemini) dispatches run (AGY-MULTI-NODE). Codex stays CODEX-LOCAL-ONLY.
 *
 *  - Node registry (`$KOVO_STATE_DIR/agy-nodes.json`, written ONLY by `refresh`): per pool node
 *    `{ node, online, agyVersion, signedIn, accountLabel, geminiRemainingPct, updatedAt }`. Probed through
 *    pool-capabilities agyProbeScript (`agy --version` + `agy auth status`, never token files); `accountLabel` is
 *    always a masked email (`ab***@example.com`) or null. Dispatch never probes: it reads the last refresh.
 *  - Session pins (`$KOVO_STATE_DIR/agy-session-pins/<key>.json`, one file per key so concurrent streams never
 *    race one JSON): `{ key, node, accountLabel, pinnedAt }`, keyed by stream. Recorded at job start (`local` too);
 *    every later dispatch of the stream (follow-up, resume, repair, escalation) routes to that node, never
 *    silently elsewhere: an unavailable pinned node fails closed with AGY_PINNED_NODE_UNAVAILABLE unless the
 *    dispatch passes `--agy-move-session`.
 *  - Unpinned placement: remote pool nodes with agy installed + signed in, ranked by their masked account's Gemini
 *    remaining % (latest snapshot per account; unknown ranks last), quota ties broken by live headroom at job
 *    start (pool-scheduler probePool + computeHeadroom). No qualified node -> local (AGY_REMOTE_FALLBACK_LOCAL when
 *    the registry knows remote agy nodes, AGY_LOCAL_ONLY when it knows none or the job must stay local).
 *
 * CLI: `node scripts/lib/agy-node-registry.mts refresh|status [--json] | unpin <stream>` (masked output only).
 */
import {
  existsSync,
  mkdirSync,
  readFileSync,
  readdirSync,
  renameSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { join } from 'node:path'
import { REMOTE_PATH_PREFIX, remoteDirExpr, remoteLayoutDir } from './kovo-paths.mts'
import { agyProbeScript, maskAccountLabel, parseAgyProbe } from './pool-capabilities.mts'
import { envLayoutPath, loadPoolConfig } from './pool-registry.mts'
import type { PoolNodeConfig } from './pool-registry.mts'
import { execFilePromise, shellQuote, sshConnectArgs } from './pool-remote-run.mts'
import type { ExecCmd } from './pool-remote-run.mts'

type Env = Record<string, string | undefined>

export const AGY_NODES_FILE = 'agy-nodes.json'
export const AGY_PINS_DIR = 'agy-session-pins'
export const LOCAL_NODE = 'local'
/** Wall-clock bound of one node's agy probe (ssh connect + two agy CLI calls). */
export const AGY_PROBE_TIMEOUT_MS = 30_000
export const AGY_MOVE_SESSION_FLAG = '--agy-move-session'

export const AGY_LOCAL_ONLY = 'AGY_LOCAL_ONLY'
export const AGY_REMOTE_FALLBACK_LOCAL = 'AGY_REMOTE_FALLBACK_LOCAL'
export const AGY_PINNED_LOCAL = 'AGY_PINNED_LOCAL'
export const AGY_REMOTE = 'AGY_REMOTE'
export const AGY_PINNED_REMOTE = 'AGY_PINNED_REMOTE'
export const AGY_PINNED_NODE_UNAVAILABLE = 'AGY_PINNED_NODE_UNAVAILABLE'
export const AGY_LOCAL_ONLY_REASON =
  'agy (Gemini) runs on the local machine: no remote pool node is registered with agy installed + signed in ' +
  '(node scripts/lib/agy-node-registry.mts refresh)'

export type AgyNodeRecord = Readonly<{
  node: string
  online: boolean
  agyVersion: string | null
  signedIn: boolean
  accountLabel: string | null
  geminiRemainingPct: number | null
  updatedAt: string
}>
export type AgySessionPin = Readonly<{
  key: string
  node: string
  accountLabel: string | null
  pinnedAt: string
}>
export type AgyCandidate = Readonly<{ node: string; accountLabel: string | null }>
type LocalCode = typeof AGY_LOCAL_ONLY | typeof AGY_REMOTE_FALLBACK_LOCAL | typeof AGY_PINNED_LOCAL
export type AgyPlacement =
  | Readonly<{
      kind: 'local'
      code: LocalCode
      key: string
      pinned: boolean
      movedFrom: string | null
      reason: string
    }>
  | Readonly<{
      kind: 'remote'
      code: typeof AGY_REMOTE | typeof AGY_PINNED_REMOTE
      key: string
      pinned: boolean
      movedFrom: string | null
      candidates: readonly AgyCandidate[]
      quotaPct: number | null
      reason: string
    }>

/** The registry + pin store port (file-backed in production; every member required). */
export interface AgyNodeStore {
  readonly nodes: () => readonly AgyNodeRecord[]
  readonly remotePoolNodes: () => readonly string[]
  readonly pin: (key: string) => AgySessionPin | null
  readonly pins: () => readonly AgySessionPin[]
  /** Create the key's pin (`replace` overwrites a moved session's pin); returns the pin now on disk. */
  readonly writePin: (pin: AgySessionPin, o: { replace: boolean }) => AgySessionPin
  readonly removePin: (key: string) => boolean
}

const isObj = (v: unknown): v is Record<string, unknown> => Boolean(v) && typeof v === 'object'
const str = (v: unknown) => (typeof v === 'string' && v ? v : null)
const pct = (v: unknown) => (typeof v === 'number' && Number.isFinite(v) ? v : null)

function readJson(path: string): unknown {
  if (!existsSync(path)) return null
  try {
    return JSON.parse(readFileSync(path, 'utf8'))
  } catch (err) {
    throw new Error(`agy-node-registry: ${path} is not valid JSON (${(err as Error).message})`)
  }
}

function writeJsonAtomic(path: string, value: unknown): void {
  const tmp = `${path}.${process.pid}.tmp`
  writeFileSync(tmp, `${JSON.stringify(value, null, 2)}\n`, { mode: 0o600 })
  renameSync(tmp, path)
}

/** Registry records of a parsed agy-nodes.json (re-masked: a hand-edited raw email never leaves the store). */
export function parseNodeRecords(doc: unknown): AgyNodeRecord[] {
  const list = isObj(doc) && Array.isArray(doc.nodes) ? doc.nodes : []
  return list.filter(isObj).flatMap(r => {
    const node = str(r.node)
    if (!node) return []
    return [
      {
        node,
        online: r.online === true,
        agyVersion: str(r.agyVersion),
        signedIn: r.signedIn === true,
        accountLabel: maskAccountLabel(r.accountLabel),
        geminiRemainingPct: pct(r.geminiRemainingPct),
        updatedAt: str(r.updatedAt) ?? '',
      },
    ]
  })
}

function parsePin(doc: unknown): AgySessionPin | null {
  if (!isObj(doc) || !str(doc.key) || !str(doc.node)) return null
  const pinnedAt = str(doc.pinnedAt) ?? ''
  return {
    key: String(doc.key),
    node: String(doc.node),
    accountLabel: maskAccountLabel(doc.accountLabel),
    pinnedAt,
  }
}

const pinFile = (key: string) => `${encodeURIComponent(key)}.json`

/** File-backed store under `$KOVO_STATE_DIR` (or `stateDir`). */
export function openAgyNodeStore({
  env = process.env,
  stateDir,
}: { env?: Env; stateDir?: string } = {}): AgyNodeStore {
  const dir = stateDir ?? envLayoutPath('state', env)
  const pinsDir = join(dir, AGY_PINS_DIR)
  const readPin = (key: string) => {
    const p = parsePin(readJson(join(pinsDir, pinFile(key))))
    return p && p.key === key ? p : null
  }
  return {
    nodes: () => parseNodeRecords(readJson(join(dir, AGY_NODES_FILE))),
    remotePoolNodes: () =>
      loadPoolConfig({ env })
        .filter(n => !n.local)
        .map(n => n.name),
    pin: readPin,
    pins: () =>
      existsSync(pinsDir)
        ? readdirSync(pinsDir)
            .filter(f => f.endsWith('.json'))
            .flatMap(f => parsePin(readJson(join(pinsDir, f))) ?? [])
        : [],
    writePin(pin, { replace }) {
      mkdirSync(pinsDir, { recursive: true, mode: 0o700 })
      const path = join(pinsDir, pinFile(pin.key))
      const masked = { ...pin, accountLabel: maskAccountLabel(pin.accountLabel) }
      if (replace) {
        writeJsonAtomic(path, masked)
        return masked
      }
      try {
        writeFileSync(path, `${JSON.stringify(masked, null, 2)}\n`, { mode: 0o600, flag: 'wx' })
        return masked
      } catch (err) {
        if ((err as NodeJS.ErrnoException).code !== 'EEXIST') throw err
        const existing = readPin(pin.key)
        if (!existing) throw new Error(`agy-node-registry: unreadable session pin ${path}`)
        return existing // a concurrent dispatch of the key pinned first: its pin wins
      }
    },
    removePin(key) {
      const path = join(pinsDir, pinFile(key))
      if (!existsSync(path)) return false
      rmSync(path)
      return true
    },
  }
}

/** Why a registry record cannot take agy work (null = qualified). */
export function unqualifiedReason(r: AgyNodeRecord | undefined): string | null {
  if (!r) return 'not-in-agy-registry'
  if (!r.online) return 'offline'
  if (!r.agyVersion) return 'agy-not-installed'
  return r.signedIn ? null : 'agy-not-signed-in'
}

/** Gemini remaining % per masked account: the most recently refreshed record of that account that reports one. */
export function accountQuota(records: readonly AgyNodeRecord[]): Map<string, number> {
  const latest = new Map<string, { at: string; pct: number }>()
  for (const r of records) {
    if (!r.accountLabel || r.geminiRemainingPct === null) continue
    const prev = latest.get(r.accountLabel)
    if (!prev || r.updatedAt > prev.at)
      latest.set(r.accountLabel, { at: r.updatedAt, pct: r.geminiRemainingPct })
  }
  return new Map([...latest].map(([k, v]) => [k, v.pct]))
}

type PlaceOpts<E extends Error> = {
  key: string
  pool: string
  /** Why the job must stay on the local machine regardless (ops mode, dirty resume worktree...), else null. */
  localPin: string | null
  store: AgyNodeStore | null
  moveSession: boolean
  ErrorClass: new (m: string) => E
}

function pinnedPlacement<E extends Error>(
  pin: AgySessionPin,
  o: PlaceOpts<E>,
  store: AgyNodeStore,
): AgyPlacement {
  const base = { key: o.key, pinned: true, movedFrom: null }
  if (pin.node === LOCAL_NODE)
    return {
      ...base,
      kind: 'local',
      code: AGY_PINNED_LOCAL,
      reason: `session pinned to local at ${pin.pinnedAt}`,
    }
  const record = store.nodes().find(n => n.node === pin.node)
  const problem =
    (o.pool === 'local' ? '--pool local excludes the pinned remote node' : null) ??
    (o.localPin ? `job must run locally: ${o.localPin}` : null) ??
    (store.remotePoolNodes().includes(pin.node) ? null : 'not-in-compute-pool') ??
    unqualifiedReason(record) ??
    (record?.accountLabel === pin.accountLabel
      ? null
      : `account-changed:${record?.accountLabel ?? '-'}`)
  if (problem) {
    throw new o.ErrorClass(
      `${AGY_PINNED_NODE_UNAVAILABLE}: ${o.key}: agy session pinned to node=${pin.node} ` +
        `account=${pin.accountLabel ?? '-'} since ${pin.pinnedAt} is unavailable (${problem}); never moved silently: ` +
        `bring ${pin.node} back, or pass ${AGY_MOVE_SESSION_FLAG} to re-place it (its session state stays on ${pin.node})`,
    )
  }
  const quotaPct = record?.accountLabel
    ? (accountQuota(store.nodes()).get(record.accountLabel) ?? null)
    : null
  const candidates = [{ node: pin.node, accountLabel: pin.accountLabel }]
  return {
    ...base,
    kind: 'remote',
    code: AGY_PINNED_REMOTE,
    candidates,
    quotaPct,
    reason: 'session pin',
  }
}

/**
 * Plan-time placement of one agy job (no I/O beyond the store's files). Throws `ErrorClass` with
 * AGY_PINNED_NODE_UNAVAILABLE when the key's pinned node cannot take it and `moveSession` is false.
 */
export function placeAgyJob<E extends Error>(o: PlaceOpts<E>): AgyPlacement {
  const { store } = o
  const local = (
    code: LocalCode,
    reason: string,
    movedFrom: string | null = null,
  ): AgyPlacement => ({
    kind: 'local',
    code,
    key: o.key,
    pinned: false,
    movedFrom,
    reason,
  })
  if (!store) return local(AGY_LOCAL_ONLY, AGY_LOCAL_ONLY_REASON)
  const pin = store.pin(o.key)
  if (pin && !o.moveSession) return pinnedPlacement(pin, o, store)
  const movedFrom = pin?.node ?? null
  const records = store.nodes()
  // The pool registry is only consulted once the agy registry knows nodes (no refresh yet = the pre-registry path).
  const inPool = new Set(records.length ? store.remotePoolNodes() : [])
  const known = records.filter(n => inPool.has(n.node))
  if (known.length === 0) return local(AGY_LOCAL_ONLY, AGY_LOCAL_ONLY_REASON, movedFrom)
  if (o.pool === 'local') return local(AGY_LOCAL_ONLY, 'requested --pool local', movedFrom)
  const ready = known.filter(n => unqualifiedReason(n) === null)
  if (ready.length === 0) {
    const why = known.map(n => `${n.node}=${unqualifiedReason(n)}`).join(',')
    return local(AGY_REMOTE_FALLBACK_LOCAL, `no remote agy node qualifies (${why})`, movedFrom)
  }
  if (o.localPin) return local(AGY_LOCAL_ONLY, o.localPin, movedFrom)
  const quota = accountQuota(records)
  const q = (n: AgyNodeRecord) => (n.accountLabel ? (quota.get(n.accountLabel) ?? null) : null)
  const best = ready.reduce<number | null>(
    (m, n) => (q(n) !== null && (m === null || q(n)! > m) ? q(n) : m),
    null,
  )
  const top = ready
    .filter(n => q(n) === best)
    .map(n => ({ node: n.node, accountLabel: n.accountLabel }))
    .sort((a, b) => a.node.localeCompare(b.node))
  const reason =
    best === null
      ? 'no Gemini quota snapshot: live headroom decides'
      : `most Gemini quota (${best}%)`
  return {
    kind: 'remote',
    code: AGY_REMOTE,
    key: o.key,
    pinned: false,
    movedFrom,
    candidates: top,
    quotaPct: best,
    reason,
  }
}

/** A plan job's agy placement (kovo-dispatch `placement.agy`), or null for other jobs / malformed plans. */
export function agyPlacementOf(job: unknown): AgyPlacement | null {
  const p = isObj(job) && isObj(job.placement) ? job.placement.agy : null
  return isObj(p) && (p.kind === 'local' || p.kind === 'remote') ? (p as AgyPlacement) : null
}

/** kovo-dispatch placement log line for an agy job (`requestedPool` is the dispatch's --pool). */
export function agyPlacementLine(
  job: { stream: string; model: string },
  requestedPool: string,
): string | null {
  const p = agyPlacementOf(job)
  if (!p) return null
  const head = `[kovo-dispatch] ${p.code} job=${job.stream} model=${job.model} requested_pool=${requestedPool}`
  const moved = p.movedFrom ? ` moved_from=${p.movedFrom}` : ''
  if (p.kind === 'local') return `${head} node=local${moved} reason=${JSON.stringify(p.reason)}`
  const nodes = p.candidates.map(c => `${c.node}(${c.accountLabel ?? '-'})`).join(',')
  return `${head} nodes=${nodes} quota_pct=${p.quotaPct ?? '-'}${moved}`
}

/** Live headroom per node name (higher = more free); offline / unprobed nodes read -1. */
export type HeadroomProbe = (nodes: readonly string[]) => Promise<ReadonlyMap<string, number>>

/** HeadroomProbe over pool-scheduler's probePool + computeHeadroom (injected: this module stays typed). */
export function poolHeadroomProbe<N extends { name: string }>(o: {
  poolNodes: () => readonly N[]
  probePool: (nodes: N[]) => Promise<{ nodes: Array<Record<string, unknown> & { name: string }> }>
  computeHeadroom: (node: Record<string, unknown>) => { freeCpuRatio: number; freeRamRatio: number }
}): HeadroomProbe {
  return async names => {
    const state = await o.probePool(o.poolNodes().filter(n => names.includes(n.name)))
    const ratio = (n: Record<string, unknown>) => {
      const h = o.computeHeadroom(n)
      return Math.min(h.freeCpuRatio, h.freeRamRatio)
    }
    return new Map(state.nodes.map(n => [n.name, n.online === false ? -1 : ratio(n)]))
  }
}

type StartOpts = {
  store: AgyNodeStore
  headroom: HeadroomProbe
  say: (line: string) => void
  now?: () => Date
}

/** Job start: pick the node (pin, else best live headroom among quota-tied candidates) and record the pin. */
export async function startAgySession(
  job: { stream: string; placement?: unknown },
  o: StartOpts,
): Promise<string> {
  const p = agyPlacementOf(job)
  if (!p) throw new Error(`agy-node-registry: ${job.stream} has no agy placement`)
  const pinnedAt = (o.now?.() ?? new Date()).toISOString()
  if (p.kind === 'local') {
    if (!p.pinned)
      o.store.writePin(
        { key: p.key, node: LOCAL_NODE, accountLabel: null, pinnedAt },
        { replace: Boolean(p.movedFrom) },
      )
    return LOCAL_NODE
  }
  let pick = p.candidates[0]
  if (!p.pinned && p.candidates.length > 1) {
    const room = await o.headroom(p.candidates.map(c => c.node))
    const score = (c: AgyCandidate) => room.get(c.node) ?? -1
    pick = [...p.candidates].sort((a, b) => score(b) - score(a) || a.node.localeCompare(b.node))[0]
    o.say(
      `[kovo-dispatch] AGY_HEADROOM_TIEBREAK job=${job.stream} ${p.candidates.map(c => `${c.node}=${score(c)}`).join(' ')}`,
    )
  }
  if (p.pinned) return pick.node
  const want = { key: p.key, node: pick.node, accountLabel: pick.accountLabel, pinnedAt }
  const got = o.store.writePin(want, { replace: Boolean(p.movedFrom) })
  if (got.node !== want.node) {
    throw new Error(
      `${AGY_PINNED_NODE_UNAVAILABLE}: ${p.key}: pinned concurrently to node=${got.node}, not ${want.node}`,
    )
  }
  o.say(
    `[kovo-dispatch] AGY_SESSION_PIN job=${job.stream} node=${got.node} account=${got.accountLabel ?? '-'}`,
  )
  return got.node
}

/**
 * executePlan hook: start every agy job's session (pins), and for a remote agy job (always its own batch, see
 * dispatch-agy splitLocalCliPlan) restrict run-batch to exactly its node. Returns the batch's poolNodes.
 */
export async function prepareAgyBatch<N extends { name: string }>(
  jobs: readonly { stream: string; placement?: unknown }[],
  o: StartOpts & { poolNodes: N[] | undefined; registry: () => N[] },
): Promise<N[] | undefined> {
  let remote: string | null = null
  for (const j of jobs.filter(j => agyPlacementOf(j))) {
    const node = await startAgySession(j, o)
    if (agyPlacementOf(j)?.kind === 'remote') remote = node
  }
  if (remote === null) return o.poolNodes
  if (jobs.length !== 1)
    throw new Error('agy-node-registry: a remote agy job must run as its own batch')
  return (o.poolNodes ?? o.registry()).filter(n => n.name === remote) // [] -> run-batch POOL_UNAVAILABLE (fail closed)
}

/**
 * kovo-dispatch executePlan job start: prepareAgyBatch over the file store with a pool-scheduler headroom probe.
 * A pin conflict / unreadable store is reported (AGY_SESSION_START_FAILED) and returned, never thrown into the batch.
 */
export async function startAgyBatch<N extends { name: string }>(
  jobs: readonly { stream: string; placement?: unknown }[],
  o: {
    env: Env
    say: (line: string) => void
    poolNodes: N[] | undefined
    registry: () => N[]
    probePool: Parameters<typeof poolHeadroomProbe<N>>[0]['probePool']
    computeHeadroom: Parameters<typeof poolHeadroomProbe<N>>[0]['computeHeadroom']
  },
): Promise<{ ok: true; poolNodes: N[] | undefined } | { ok: false; error: string }> {
  try {
    const headroom = poolHeadroomProbe({
      poolNodes: o.registry,
      probePool: o.probePool,
      computeHeadroom: o.computeHeadroom,
    })
    const store = openAgyNodeStore({ env: o.env })
    return { ok: true, poolNodes: await prepareAgyBatch(jobs, { ...o, store, headroom }) }
  } catch (err) {
    const error = (err as Error)?.message ?? String(err)
    o.say(`[kovo-dispatch] AGY_SESSION_START_FAILED ${error}`)
    return { ok: false, error }
  }
}

// ---------------------------------------------------------------------------------------------
// refresh: probe every pool node (local via sh, remote via BatchMode ssh) and rewrite agy-nodes.json
// ---------------------------------------------------------------------------------------------

type RefreshDeps = { env?: Env; execCmd?: ExecCmd; now?: () => Date; nodes?: PoolNodeConfig[] }

/** Probe one node; an ssh / probe failure records the node offline (never a guess). */
export async function probeAgyNode(
  node: PoolNodeConfig,
  d: Required<Omit<RefreshDeps, 'nodes'>>,
): Promise<AgyNodeRecord> {
  const stateExpr = node.local
    ? shellQuote(envLayoutPath('state', d.env))
    : remoteDirExpr(remoteLayoutDir(node, 'state'))
  const script = `PATH="${REMOTE_PATH_PREFIX}:$PATH"; export PATH\n${agyProbeScript(stateExpr)}`
  const res = node.local
    ? await d.execCmd('sh', ['-c', script], {
        env: d.env as NodeJS.ProcessEnv,
        timeoutMs: AGY_PROBE_TIMEOUT_MS,
      })
    : await d.execCmd(
        d.env.KOVO_SSH_BIN || 'ssh',
        [...sshConnectArgs(AGY_PROBE_TIMEOUT_MS), '--', node.host ?? node.name, script],
        { env: d.env as NodeJS.ProcessEnv, timeoutMs: AGY_PROBE_TIMEOUT_MS },
      )
  const now = d.now()
  const probe = res.code === 0 ? parseAgyProbe(res.stdout, now.getTime()) : null
  const base = { node: node.name, updatedAt: now.toISOString() }
  if (!probe)
    return {
      ...base,
      online: false,
      agyVersion: null,
      signedIn: false,
      accountLabel: null,
      geminiRemainingPct: null,
    }
  return { ...base, online: true, ...probe }
}

export async function refreshAgyNodes(deps: RefreshDeps = {}): Promise<AgyNodeRecord[]> {
  const env = deps.env ?? process.env
  const d = { env, execCmd: deps.execCmd ?? execFilePromise, now: deps.now ?? (() => new Date()) }
  const nodes = deps.nodes ?? loadPoolConfig({ env })
  const records = await Promise.all(nodes.map(n => probeAgyNode(n, d)))
  const dir = envLayoutPath('state', env)
  mkdirSync(dir, { recursive: true })
  writeJsonAtomic(join(dir, AGY_NODES_FILE), { updatedAt: d.now().toISOString(), nodes: records })
  return records
}

export function formatAgyNodes(
  records: readonly AgyNodeRecord[],
  pins: readonly AgySessionPin[],
): string {
  const rows = records.map(r => {
    const n = pins.filter(p => p.node === r.node).length
    return (
      `${r.node}\tonline=${r.online ? 1 : 0}\tagy=${r.agyVersion ?? '-'}\tsigned_in=${r.signedIn ? 1 : 0}\t` +
      `account=${r.accountLabel ?? '-'}\tgemini_pct=${r.geminiRemainingPct ?? '-'}\tpins=${n}\tqualified=${unqualifiedReason(r) ?? 'yes'}`
    )
  })
  return `${rows.join('\n')}\n`
}

export async function runAgyNodeRegistryCli(
  argv: string[],
  deps: RefreshDeps & { stdout?: { write(s: string): unknown } } = {},
) {
  const env = deps.env ?? process.env
  const out = deps.stdout ?? process.stdout
  const [cmd, arg] = argv
  const json = argv.includes('--json')
  const store = openAgyNodeStore({ env })
  if (cmd === 'refresh' || cmd === 'status') {
    const records = cmd === 'refresh' ? await refreshAgyNodes(deps) : store.nodes()
    out.write(
      json
        ? `${JSON.stringify({ nodes: records, pins: store.pins() }, null, 2)}\n`
        : formatAgyNodes(records, store.pins()),
    )
    return 0
  }
  if (cmd === 'unpin' && arg) {
    out.write(
      `${store.removePin(arg) ? 'AGY_SESSION_UNPINNED' : 'AGY_SESSION_NOT_PINNED'} key=${arg}\n`,
    )
    return 0
  }
  process.stderr.write(
    'usage: node scripts/lib/agy-node-registry.mts refresh|status [--json] | unpin <stream>\n',
  )
  return 2
}

if (import.meta.main) process.exitCode = await runAgyNodeRegistryCli(process.argv.slice(2))

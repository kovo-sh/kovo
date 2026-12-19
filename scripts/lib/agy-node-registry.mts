/**
 * agy-node-registry: where one-off agy (Gemini) dispatches run (AGY-MULTI-NODE). Codex stays CODEX-LOCAL-ONLY.
 *
 *  - Node registry (`$KOVO_STATE_DIR/agy-nodes.json`, written ONLY by `refresh` / `account`): per pool node
 *    `{ node, online, agyVersion, signedIn, account, accountMasked, geminiRemainingPct, updatedAt }`. Probed through
 *    pool-capabilities agyProbeScript (`agy --version`, `agy models` and the node's `usage-quota.json`). Refresh
 *    fills missing quota from the host's `pino-quota-history.json`. `account` is the pool's opaque `agy.account`
 *    label, the prior registry label, or `acct-<node>` in that order.
 *    `accountMasked` is the masked email (`ab***@example.com`) or null (legacy `accountLabel`); nodes sharing a label or
 *    a masked email form one Gemini quota group (agy-account-groups). Dispatch auto-refreshes a stale registry
 *    (agy-node-registry-auto-refresh) before planning, else reads the last refresh.
 *  - Session pins (`$KOVO_STATE_DIR/agy-session-pins/<key>.json`, one file per key so concurrent streams never
 *    race one JSON): `{ key, node, account, pinnedAt }`, keyed by stream. Recorded at job start (`local` too);
 *    every later dispatch of the stream (follow-up, resume, repair, escalation) routes to that node, never
 *    silently elsewhere: an unavailable pinned node fails closed with AGY_PINNED_NODE_UNAVAILABLE unless the
 *    dispatch passes `--agy-move-session`.
 *  - Unpinned placement: remote pool nodes with agy installed + signed in, ranked by GEMINI-SPEND (agy-gemini-spend:
 *    projected spare quota before its reset, keeping a buffer; dry accounts last), ties broken by live headroom at job
 *    start (pool-scheduler probePool + computeHeadroom). No qualified node -> local (AGY_REMOTE_FALLBACK_LOCAL when
 *    the registry knows remote agy nodes, AGY_LOCAL_ONLY when it knows none or the job must stay local).
 *
 * CLI: `refresh|status [--json]`, `spillover [--min-sum 100] [--json]`, `unpin <stream>`, `account <node> <label>`.
 */
import {
  constants as fsConstants,
  existsSync,
  mkdirSync,
  readFileSync,
  readdirSync,
  renameSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { join } from 'node:path'
import { parseArgs } from 'node:util'
import { accountQuota, agyAccountGroups } from './agy-account-groups.mts'
import { rankAgyNodesBySpend } from './agy-gemini-spend.mts'
import { REMOTE_PATH_PREFIX, remoteDirExpr, remoteLayoutDir } from './kovo-paths.mts'
import {
  agyProbeScript,
  geminiRemainingPctFromPinoHistory,
  maskAccountLabel,
  parseAgyProbe,
  quotaPct,
} from './pool-capabilities.mts'
import {
  assertAgyAccount,
  envLayoutPath,
  excludeBrokerNodes,
  isBrokerNode,
  loadPoolConfig,
} from './pool-registry.mts'
import type { PoolNodeConfig } from './pool-registry.mts'
import { execFilePromise, shellQuote, sshConnectArgs } from './pool-remote-run.mts'
import { isLocalNodeDisabled } from './post-job-remote-offload.mts'
import type { ExecCmd } from './pool-remote-run.mts'

export { accountQuota } from './agy-account-groups.mts'
export { AGY_ACCOUNT_INVALID, AGY_ACCOUNT_RE, assertAgyAccount } from './pool-registry.mts'

type Env = Record<string, string | undefined>

export const AGY_NODES_FILE = 'agy-nodes.json'
export const AGY_PINS_DIR = 'agy-session-pins'
export const LOCAL_NODE = 'local'
/** Wall-clock bound of one node's agy probe, including ssh connect and all CLI calls. */
export const AGY_PROBE_TIMEOUT_MS = 30_000
export const AGY_MOVE_SESSION_FLAG = '--agy-move-session'

export const AGY_LOCAL_ONLY = 'AGY_LOCAL_ONLY'
export const AGY_REMOTE_FALLBACK_LOCAL = 'AGY_REMOTE_FALLBACK_LOCAL'
export const AGY_PINNED_LOCAL = 'AGY_PINNED_LOCAL'
export const AGY_REMOTE = 'AGY_REMOTE'
export const AGY_PINNED_REMOTE = 'AGY_PINNED_REMOTE'
export const AGY_PINNED_NODE_UNAVAILABLE = 'AGY_PINNED_NODE_UNAVAILABLE'
/** Fail-closed placement code: the registry parks `local` (`disabled: true`) and no remote agy node can take the job. */
export const AGY_LOCAL_DISABLED = 'AGY_LOCAL_DISABLED'
export const AGY_LOCAL_ONLY_REASON =
  'agy (Gemini) runs on the local machine: no remote pool node is registered with agy installed + signed in ' +
  '(node scripts/lib/agy-node-registry.mts refresh)'

export type AgyNodeRecord = Readonly<{
  node: string
  online: boolean
  agyVersion: string | null
  signedIn: boolean
  /** Opaque operator label (AGY_ACCOUNT_RE): the Gemini quota group and the session-pin account. */
  account: string
  /** Masked email (`ab***@example.com`) or null: joins the Gemini quota group (agy-account-groups), never a pin key. */
  accountMasked: string | null
  geminiRemainingPct: number | null
  updatedAt: string
}>
export type AgySessionPin = Readonly<{
  key: string
  node: string
  account: string
  pinnedAt: string
}>
export type AgyCandidate = Readonly<{ node: string; account: string }>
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
  /** post-job-remote-offload `isLocalNodeDisabled`: the registry parks `local` (no agy job, pin or spillover there). */
  readonly localDisabled: () => boolean
  /** The host's `pino-quota-history.json` doc (null: missing / unreadable / invalid), for GEMINI-SPEND ranking. */
  readonly quotaHistory: () => unknown
  readonly pin: (key: string) => AgySessionPin | null
  readonly pins: () => readonly AgySessionPin[]
  /** Create the key's pin (`replace` overwrites a moved session's pin); returns the pin now on disk. */
  readonly writePin: (pin: AgySessionPin, o: { replace: boolean }) => AgySessionPin
  readonly removePin: (key: string) => boolean
}

const isObj = (v: unknown): v is Record<string, unknown> => Boolean(v) && typeof v === 'object'
const str = (v: unknown) => (typeof v === 'string' && v ? v : null)

function readJson(path: string): unknown {
  if (!existsSync(path)) return null
  try {
    return JSON.parse(readFileSync(path, 'utf8'))
  } catch (err) {
    throw new Error(`agy-node-registry: ${path} is not valid JSON (${(err as Error).message})`)
  }
}

function readPinoQuotaHistory(dir: string): unknown {
  try {
    return JSON.parse(
      readFileSync(join(dir, 'pino-quota-history.json'), {
        encoding: 'utf8',
        flag: fsConstants.O_RDONLY | fsConstants.O_NOFOLLOW | fsConstants.O_NONBLOCK,
      }),
    )
  } catch {
    return null // Missing, unreadable, or invalid history supplies no quota.
  }
}

function writeJsonAtomic(path: string, value: unknown): void {
  const tmp = `${path}.${process.pid}.tmp`
  writeFileSync(tmp, `${JSON.stringify(value, null, 2)}\n`, { mode: 0o600 })
  renameSync(tmp, path)
}

/** `acct-<node>`, slugged to AGY_ACCOUNT_RE: a node's account until the operator assigns an explicit label. */
export function defaultAgyAccount(node: string): string {
  return `acct-${node.toLowerCase().replace(/[^a-z0-9_-]+/g, '-')}`.slice(0, 48)
}

/** Stored account of `node`: absent -> `acct-<node>`, present -> validated (fail closed, never re-guessed). */
const accountOf = (v: unknown, node: string, where: string) =>
  v === undefined || v === null || v === '' ? defaultAgyAccount(node) : assertAgyAccount(v, where)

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
        account: accountOf(r.account, node, `${AGY_NODES_FILE} node=${node}`),
        accountMasked: maskAccountLabel(r.accountMasked ?? r.accountLabel), // legacy accountLabel
        geminiRemainingPct: quotaPct(r.geminiRemainingPct),
        updatedAt: str(r.updatedAt) ?? '',
      },
    ]
  })
}

function parsePin(doc: unknown): AgySessionPin | null {
  if (!isObj(doc) || !str(doc.key) || !str(doc.node)) return null
  const pinnedAt = str(doc.pinnedAt) ?? ''
  const node = String(doc.node)
  return {
    key: String(doc.key),
    node,
    account: accountOf(doc.account, node, `agy session pin ${String(doc.key)}`), // legacy pin: acct-<node>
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
  // A snapshot refreshed before a node was flagged `brokerNode` must never route a session / spillover onto it.
  const brokers = () =>
    new Set(
      loadPoolConfig({ env, includeBrokerNodes: true })
        .filter(isBrokerNode)
        .map(n => n.name),
    )
  const localDisabled = () => isLocalNodeDisabled(undefined, env)
  return {
    // A parked `local` is invisible like a broker: no placement, spillover pick or ladder hop lands on it.
    nodes: () => {
      const records = parseNodeRecords(readJson(join(dir, AGY_NODES_FILE)))
      const skip = records.length ? brokers() : new Set<string>()
      if (records.length && localDisabled()) skip.add(LOCAL_NODE)
      return records.filter(r => !skip.has(r.node))
    },
    localDisabled,
    quotaHistory: () => readPinoQuotaHistory(dir),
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
      const checked: AgySessionPin = {
        key: pin.key,
        node: pin.node,
        account: assertAgyAccount(pin.account, `agy session pin ${pin.key}`),
        pinnedAt: pin.pinnedAt,
      }
      if (replace) {
        writeJsonAtomic(path, checked)
        return checked
      }
      try {
        writeFileSync(path, `${JSON.stringify(checked, null, 2)}\n`, { mode: 0o600, flag: 'wx' })
        return checked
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

type RankedQuota = { record: AgyNodeRecord; group: string; pct: number; at: number }
const remoteFirst = (a: RankedQuota, b: RankedQuota) =>
  a.record.node !== LOCAL_NODE && b.record.node === LOCAL_NODE
/** `a` outranks `b`: more shared group quota, a headless remote over `local`, the newer reading (future-dated readings
 * rank last), then node name. */
const outranks = (a: RankedQuota, b: RankedQuota) =>
  a.pct > b.pct ||
  (a.pct === b.pct &&
    (remoteFirst(a, b) ||
      (!remoteFirst(b, a) && (a.at > b.at || (a.at === b.at && a.record.node < b.record.node)))))
/** Qualified records whose accountGroup reports a Gemini quota, best first (`outranks`). */
function rankQualifiedQuota(
  state: readonly AgyNodeRecord[] | { nodes: readonly AgyNodeRecord[] },
  now: number,
): RankedQuota[] {
  const records = 'nodes' in state ? state.nodes : state
  const groups = agyAccountGroups(records)
  const quota = accountQuota(records)
  const ranked: RankedQuota[] = []
  for (const record of records) {
    const pct = quotaPct(quota.get(record.account))
    if (pct === null || unqualifiedReason(record) !== null) continue
    const observedAt = Date.parse(record.updatedAt)
    const at = observedAt <= now ? observedAt : -Infinity
    ranked.push({ record, group: groups.get(record.node) ?? record.account, pct, at })
  }
  return ranked.sort((a, b) => (outranks(a, b) ? -1 : outranks(b, a) ? 1 : 0))
}

/** Select the provider from the shared quota of distinct qualified account groups (never double-counting one pool). */
export function selectGeminiSpillover(
  state: readonly AgyNodeRecord[] | { nodes: readonly AgyNodeRecord[] },
  { minSumPct = 100, now = Date.now() }: { minSumPct?: number; now?: number } = {},
) {
  const ranked = rankQualifiedQuota(state, now)
  const byGroup = new Map<string, number>()
  for (const { group, pct } of ranked) byGroup.set(group, Math.max(byGroup.get(group) ?? 0, pct))
  const best = ranked[0]
  const sumPct = [...byGroup.values()].reduce((sum, pct) => sum + pct, 0)
  const summary = { sumPct, minSumPct, accounts: byGroup.size }
  return best && sumPct >= minSumPct
    ? {
        useGemini: true as const,
        ...summary,
        node: best.record.node,
        account: best.record.account,
        reason: 'summed_quota_above_threshold' as const,
      }
    : {
        useGemini: false as const,
        ...summary,
        node: null,
        account: null,
        reason: 'conserve_gemini_below_threshold' as const,
      }
}

/**
 * The AgY nodes a Gemini spillover may hop to after `from` could not admit it: qualified nodes with Gemini quota > 0
 * other than `from`, remote nodes in `selectGeminiSpillover` rank order first (`from`'s accountGroup siblings after
 * independent groups), then the dispatcher host (LOCAL_NODE).
 */
export function geminiSpilloverLadder(
  state: readonly AgyNodeRecord[] | { nodes: readonly AgyNodeRecord[] },
  from: string,
  now = Date.now(),
): string[] {
  const ranked = rankQualifiedQuota(state, now)
  const fromGroup = ranked.find(r => r.record.node === from)?.group ?? null
  const hops = ranked.filter(r => r.pct > 0 && r.record.node !== from)
  // A sibling of `from`'s accountGroup draws on the same exhausted pool: independent groups first.
  const remote = hops.filter(r => r.record.node !== LOCAL_NODE)
  const names = [
    ...remote.filter(r => r.group !== fromGroup),
    ...remote.filter(r => r.group === fromGroup),
    ...hops.filter(r => r.record.node === LOCAL_NODE),
  ].map(r => r.record.node)
  return [...new Set(names)]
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
  if (pin.node === LOCAL_NODE && !store.localDisabled())
    return {
      ...base,
      kind: 'local',
      code: AGY_PINNED_LOCAL,
      reason: `session pinned to local at ${pin.pinnedAt}`,
    }
  const record = store.nodes().find(n => n.node === pin.node)
  const problem =
    (pin.node === LOCAL_NODE ? 'local is disabled in the compute pool' : null) ??
    (o.pool === 'local' ? '--pool local excludes the pinned remote node' : null) ??
    (o.localPin ? `job must run locally: ${o.localPin}` : null) ??
    (store.remotePoolNodes().includes(pin.node) ? null : 'not-in-compute-pool') ??
    unqualifiedReason(record) ??
    (record?.account === pin.account ? null : `account-changed:${record?.account ?? '-'}`)
  if (problem) {
    throw new o.ErrorClass(
      `${AGY_PINNED_NODE_UNAVAILABLE}: ${o.key}: agy session pinned to node=${pin.node} ` +
        `account=${pin.account} since ${pin.pinnedAt} is unavailable (${problem}); never moved silently: ` +
        `bring ${pin.node} back, or pass ${AGY_MOVE_SESSION_FLAG} to re-place it (its session state stays on ${pin.node})`,
    )
  }
  const quotaPct = record ? (accountQuota(store.nodes()).get(record.account) ?? null) : null
  const candidates = [{ node: pin.node, account: pin.account }]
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
  ): AgyPlacement => {
    if (store?.localDisabled())
      throw new o.ErrorClass(
        `${AGY_LOCAL_DISABLED}: ${o.key}: the compute-pool registry parks local (local.disabled: true) and the ` +
          `job cannot run on a remote agy node (${code}: ${reason}); never spawned locally`,
      )
    return { kind: 'local', code, key: o.key, pinned: false, movedFrom, reason }
  }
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
  // GEMINI-SPEND: quota that would reset unused goes first, keeping a buffer (agy-gemini-spend).
  const top = rankAgyNodesBySpend(ready, records, store.quotaHistory(), Date.now())
  const best = top[0] ? (accountQuota(records).get(top[0].record.account) ?? null) : null
  const spend = top[0]?.spend
  const reason =
    !spend || spend.status === 'none'
      ? 'no Gemini quota snapshot: live headroom decides'
      : `Gemini spend: ${spend.reason}`
  return {
    kind: 'remote',
    code: AGY_REMOTE,
    key: o.key,
    pinned: false,
    movedFrom,
    candidates: top.map(({ record: n }) => ({ node: n.node, account: n.account })),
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
  const nodes = p.candidates.map(c => `${c.node}(${c.account})`).join(',')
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
    if (!p.pinned) {
      const account =
        o.store.nodes().find(n => n.node === LOCAL_NODE)?.account ?? defaultAgyAccount(LOCAL_NODE)
      o.store.writePin(
        { key: p.key, node: LOCAL_NODE, account, pinnedAt },
        { replace: Boolean(p.movedFrom) },
      )
    }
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
  const want = { key: p.key, node: pick.node, account: pick.account, pinnedAt }
  const got = o.store.writePin(want, { replace: Boolean(p.movedFrom) })
  if (got.node !== want.node) {
    throw new Error(
      `${AGY_PINNED_NODE_UNAVAILABLE}: ${p.key}: pinned concurrently to node=${got.node}, not ${want.node}`,
    )
  }
  o.say(`[kovo-dispatch] AGY_SESSION_PIN job=${job.stream} node=${got.node} account=${got.account}`)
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

/**
 * An ssh failure records the node offline. A failed quota refresh keeps the node online with unknown quota.
 */
export async function probeAgyNode(
  node: PoolNodeConfig,
  d: Required<Omit<RefreshDeps, 'nodes'>>,
  prior: AgyNodeRecord | undefined,
): Promise<AgyNodeRecord> {
  const stateExpr = node.local
    ? shellQuote(envLayoutPath('state', d.env))
    : remoteDirExpr(remoteLayoutDir(node, 'state'))
  const script = `PATH="${REMOTE_PATH_PREFIX}:$PATH"; export PATH\n${agyProbeScript(stateExpr, !node.local)}`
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
  const usageFailure = /^KOVO_AGY_USAGE_FAILED jq-unavailable$/m.exec(res.stderr)
  if (usageFailure)
    process.stderr.write(`[agy-node-registry] node=${node.name} ${usageFailure[0]}\n`)
  const base = {
    node: node.name,
    account: node.agy?.account ?? prior?.account ?? defaultAgyAccount(node.name),
    updatedAt: now.toISOString(),
  }
  if (!probe)
    return {
      ...base,
      online: false,
      agyVersion: null,
      signedIn: false,
      accountMasked: null,
      geminiRemainingPct: null,
    }
  return { ...base, online: true, ...probe }
}

export async function refreshAgyNodes(deps: RefreshDeps = {}): Promise<AgyNodeRecord[]> {
  const env = deps.env ?? process.env
  const d = { env, execCmd: deps.execCmd ?? execFilePromise, now: deps.now ?? (() => new Date()) }
  const nodes = excludeBrokerNodes(deps.nodes ?? loadPoolConfig({ env }))
  const dir = envLayoutPath('state', env)
  const prior = new Map(parseNodeRecords(readJson(join(dir, AGY_NODES_FILE))).map(r => [r.node, r]))
  const probes = await Promise.all(nodes.map(n => probeAgyNode(n, d, prior.get(n.name))))
  const history = readPinoQuotaHistory(dir)
  const now = d.now()
  const records = probes.map(r =>
    r.signedIn && r.geminiRemainingPct === null
      ? {
          ...r,
          geminiRemainingPct: geminiRemainingPctFromPinoHistory(
            history,
            r.account,
            r.node,
            now.getTime(),
          ),
        }
      : r,
  )
  mkdirSync(dir, { recursive: true })
  writeJsonAtomic(join(dir, AGY_NODES_FILE), { updatedAt: now.toISOString(), nodes: records })
  return records
}

/** Operator assignment of a node's opaque account label (validated first; the node must be in the registry). */
export function setAgyNodeAccount(o: { env: Env; node: string; account: string }): AgyNodeRecord {
  const account = assertAgyAccount(o.account, `account ${o.node}`)
  const path = join(envLayoutPath('state', o.env), AGY_NODES_FILE)
  const doc = readJson(path)
  const records = parseNodeRecords(doc)
  const hit = records.find(r => r.node === o.node)
  if (!hit)
    throw new Error(`AGY_NODE_UNKNOWN: ${o.node} is not in ${AGY_NODES_FILE} (run refresh first)`)
  const configured = loadPoolConfig({ env: o.env }).find(n => n.name === o.node)?.agy?.account
  if (configured !== undefined && configured !== account) {
    throw new Error(
      `AGY_ACCOUNT_CONFIGURED: ${o.node}: update its agy.account in the compute pool and refresh`,
    )
  }
  const updatedAt = isObj(doc) ? str(doc.updatedAt) : null
  const next = records.map(r => (r.node === o.node ? { ...r, account } : r))
  writeJsonAtomic(path, { updatedAt, nodes: next })
  return { ...hit, account }
}

export function formatAgyNodes(
  records: readonly AgyNodeRecord[],
  pins: readonly AgySessionPin[],
): string {
  const rows = records.map(r => {
    const n = pins.filter(p => p.node === r.node).length
    return (
      `${r.node}\tonline=${r.online ? 1 : 0}\tagy=${r.agyVersion ?? '-'}\tsigned_in=${r.signedIn ? 1 : 0}\t` +
      `account=${r.account}\tmasked=${r.accountMasked ?? '-'}\tgemini_pct=${r.geminiRemainingPct ?? '-'}\t` +
      `pins=${n}\tqualified=${unqualifiedReason(r) ?? 'yes'}`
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
  if (cmd === 'spillover') {
    let minSumPct: number | undefined
    try {
      const { values } = parseArgs({
        args: argv.slice(1),
        options: { 'min-sum': { type: 'string' }, json: { type: 'boolean' } },
      })
      const threshold = values['min-sum']
      if (threshold !== undefined) {
        minSumPct = threshold.trim() ? Number(threshold) : NaN
        if (!Number.isFinite(minSumPct) || minSumPct < 0) {
          throw new Error('--min-sum must be a finite non-negative number')
        }
      }
    } catch (err) {
      process.stderr.write(`agy-node-registry spillover: ${(err as Error).message}\n`)
      return 2
    }
    const decision = selectGeminiSpillover(store.nodes(), { minSumPct })
    out.write(
      json
        ? `${JSON.stringify(decision, null, 2)}\n`
        : `use_gemini=${decision.useGemini ? 1 : 0} sum_pct=${decision.sumPct} min_sum_pct=${decision.minSumPct} ` +
            `accounts=${decision.accounts} node=${decision.node ?? '-'} account=${decision.account ?? '-'} reason=${decision.reason}\n`,
    )
    return 0
  }
  if (cmd === 'account' && arg && argv[2]) {
    try {
      const r = setAgyNodeAccount({ env, node: arg, account: argv[2] })
      out.write(`AGY_ACCOUNT_SET node=${r.node} account=${r.account}\n`)
      return 0
    } catch (err) {
      process.stderr.write(`${(err as Error).message}\n`)
      return 2
    }
  }
  if (cmd === 'unpin' && arg) {
    out.write(
      `${store.removePin(arg) ? 'AGY_SESSION_UNPINNED' : 'AGY_SESSION_NOT_PINNED'} key=${arg}\n`,
    )
    return 0
  }
  process.stderr.write(
    'usage: node scripts/lib/agy-node-registry.mts refresh|status [--json] | spillover [--min-sum 100] [--json] | ' +
      'unpin <stream> | account <node> <label>\n',
  )
  return 2
}

if (import.meta.main) process.exitCode = await runAgyNodeRegistryCli(process.argv.slice(2))

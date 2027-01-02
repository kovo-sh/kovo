/**
 * Coordinator-side runtime smoke ledger (`INFRA-GUARD: a`): fleet placement (warm-farm-placement `reserveSlot`) routes
 * container-runtime work to a node only after a PASSING one-container smoke (`runRuntimeContainerSmoke`, recorded by
 * `node scripts/kovo-runtime-smoke.mts --host <node> --record`, which `scripts/sync-warm-farm.sh --preflight` runs)
 * for the node's CURRENT declared registry `sandboxRuntime` and the current worker image.
 *
 * Ledger: `<state>/runtime-smoke-records.json` (`${KOVO_STATE_DIR:-~/.config/kovo}`), one record per node, written
 * atomically (tmp + rename) under its file lock. There is no time expiry: a pass stays valid while the node's declared
 * `sandboxRuntime`, the engine CLI that runtime drives, and the worker image all match the recorded smoke, and is
 * invalidated by any dead-shell settlement attributed to the node (`invalidateRuntimeSmoke`).
 * Fail closed: an absent record, a failed / invalidated / stale one, or an unreadable / corrupt ledger refuses the node
 * with actionable remediation (`runtimeSmokeRefusals`).
 */
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { WORKER_IMAGE_TAG } from '../../src/server/runtime/sandbox/worker-image-tag.ts'
import { atomicWriteJsonSync } from './atomic-json.mts'
import { withFileLockSync } from './file-lock.mts'
import { resolveLocalPath } from './kovo-paths.mts'
import { NODE_NAME_RE, SANDBOX_RUNTIMES, type SandboxRuntime } from './pool-registry.mts'
import type { RuntimeSmokeResult, SmokeRuntime } from './runtime-container-smoke.mts'

const SCHEMA = 'runtime-smoke-records/v1'
const LEDGER_FILE = 'runtime-smoke-records.json'
const LEDGER_LOCK = Object.freeze({
  staleMs: 10_000,
  timeoutMs: 5_000,
  retryMs: 5,
  label: 'runtime-smoke-records',
  busyCode: 'RUNTIME_SMOKE_RECORDS_BUSY',
})

/** Run settlements that prove a node's container shell died: each one voids the node's recorded smoke. */
export const DEAD_SHELL_SETTLEMENTS = Object.freeze([
  'sandbox_unavailable',
  'sandbox_dead_shell_mid_run',
  'infra_dead_shell',
] as const)
export type DeadShellSettlement = (typeof DEAD_SHELL_SETTLEMENTS)[number]

export const isDeadShellSettlement = (v: string): v is DeadShellSettlement =>
  DEAD_SHELL_SETTLEMENTS.some(s => s === v)

/** One node's latest smoke: the verdict, the registry runtime it verified, and a dead-shell invalidation (if any). */
export interface RuntimeSmokeRecord {
  readonly node: string
  readonly sandboxRuntime: SandboxRuntime
  readonly result: RuntimeSmokeResult
  readonly recordedAt: number
  readonly invalidated: { readonly reason: DeadShellSettlement; readonly at: number } | null
}

/** A read ledger: its records, or why it cannot be trusted (every node is then refused). */
export type RuntimeSmokeLedger =
  | { readonly kind: 'ok'; readonly records: Readonly<Record<string, RuntimeSmokeRecord>> }
  | { readonly kind: 'unreadable'; readonly detail: string }

export type RuntimeSmokeRefusalReason =
  | 'runtime_smoke_unverified'
  | 'runtime_smoke_failed'
  | 'runtime_smoke_stale'

export interface RuntimeSmokeRefusal {
  readonly node: string
  readonly reason: RuntimeSmokeRefusalReason
  readonly sandboxRuntime: SandboxRuntime
  readonly detail: string
  readonly remediation: string
}

/** The engine CLI a declared sandbox runtime drives worker argv through (`none` verified no engine). */
const RUNTIME_ENGINE: Readonly<Record<SandboxRuntime, SmokeRuntime | null>> = Object.freeze({
  podman_rootless_delegated: 'podman',
  docker_rootful: 'docker',
  none: null,
})

/** The worker image every container-runtime job boots (`KOVO_WORKER_IMAGE`, else the pinned `kovo-worker` tag). */
export function smokeWorkerImage(env: NodeJS.ProcessEnv = process.env): string {
  return env.KOVO_WORKER_IMAGE?.trim() || WORKER_IMAGE_TAG
}

/** `<state>/runtime-smoke-records.json` (beside pool-leases and the peak-RSS ledger). */
export function runtimeSmokeRecordsPath(env: NodeJS.ProcessEnv = process.env): string {
  return join(resolveLocalPath('state', { node: null, env }), LEDGER_FILE)
}

const isRecordObject = (v: unknown): v is Record<string, unknown> =>
  typeof v === 'object' && v !== null && !Array.isArray(v)

function parseResult(v: unknown): RuntimeSmokeResult | null {
  if (!isRecordObject(v)) return null
  const runtime: SmokeRuntime | null =
    v.runtime === 'podman' || v.runtime === 'docker' ? v.runtime : null
  if (runtime === null || typeof v.image !== 'string' || !Number.isFinite(v.elapsedMs)) return null
  const base = { runtime, image: v.image, elapsedMs: Number(v.elapsedMs) }
  if (v.ok === true) return { ok: true, ...base }
  if (v.ok === false && typeof v.reason === 'string')
    return { ok: false, ...base, reason: v.reason }
  return null
}

function parseRecord(name: string, v: unknown): RuntimeSmokeRecord | null {
  if (!isRecordObject(v) || v.node !== name || !NODE_NAME_RE.test(name)) return null
  const sandboxRuntime = SANDBOX_RUNTIMES.find(r => r === v.sandboxRuntime)
  const result = parseResult(v.result)
  if (sandboxRuntime === undefined || result === null || !Number.isFinite(v.recordedAt)) return null
  let invalidated: RuntimeSmokeRecord['invalidated'] = null
  if (v.invalidated !== null) {
    const inv = v.invalidated
    if (!isRecordObject(inv) || typeof inv.reason !== 'string' || !Number.isFinite(inv.at))
      return null
    if (!isDeadShellSettlement(inv.reason)) return null
    invalidated = { reason: inv.reason, at: Number(inv.at) }
  }
  return { node: name, sandboxRuntime, result, recordedAt: Number(v.recordedAt), invalidated }
}

/** Read the ledger; an absent file is an empty ledger, anything unreadable / malformed is `unreadable` (fail closed). */
export function readRuntimeSmokeRecords(
  statePath: string = runtimeSmokeRecordsPath(),
): RuntimeSmokeLedger {
  let text: string
  try {
    text = readFileSync(statePath, 'utf8')
  } catch (err) {
    const code = (err as NodeJS.ErrnoException).code
    if (code === 'ENOENT') return { kind: 'ok', records: {} }
    return { kind: 'unreadable', detail: `${statePath} unreadable (${code ?? String(err)})` }
  }
  let doc: unknown
  try {
    doc = JSON.parse(text)
  } catch (err) {
    return { kind: 'unreadable', detail: `${statePath} is not JSON (${(err as Error).message})` }
  }
  if (!isRecordObject(doc) || doc.schema !== SCHEMA || !isRecordObject(doc.nodes))
    return { kind: 'unreadable', detail: `${statePath} is not ${SCHEMA}` }
  const records: Record<string, RuntimeSmokeRecord> = {}
  for (const [name, raw] of Object.entries(doc.nodes)) {
    const rec = parseRecord(name, raw)
    if (rec === null)
      return { kind: 'unreadable', detail: `${statePath} has a malformed record for ${name}` }
    records[name] = rec
  }
  return { kind: 'ok', records }
}

/** Locked read-modify-write; a corrupt ledger throws (the writer fails loud, never overwrites evidence blindly). */
function updateLedger(
  statePath: string,
  fn: (records: Record<string, RuntimeSmokeRecord>) => void,
): void {
  withFileLockSync(
    statePath,
    () => {
      const ledger = readRuntimeSmokeRecords(statePath)
      if (ledger.kind === 'unreadable')
        throw new Error(`runtime-smoke-records: ${ledger.detail} (move it aside, then re-smoke)`)
      const records = { ...ledger.records }
      fn(records)
      atomicWriteJsonSync(statePath, { schema: SCHEMA, nodes: records })
    },
    LEDGER_LOCK,
  )
}

/** Store a node's smoke verdict (pass OR fail), replacing its prior record and any invalidation. */
export function recordRuntimeSmokeResult(
  record: Omit<RuntimeSmokeRecord, 'invalidated'>,
  statePath: string = runtimeSmokeRecordsPath(),
): void {
  if (!NODE_NAME_RE.test(record.node))
    throw new Error(`runtime-smoke-records: invalid node name ${JSON.stringify(record.node)}`)
  updateLedger(statePath, records => {
    records[record.node] = { ...record, invalidated: null }
  })
}

/**
 * Void `node`'s recorded smoke after a dead-shell settlement attributed to it: placement refuses the node until a
 * fresh smoke is recorded. A node with no record stays unverified (nothing to void). Returns whether a record changed.
 */
export function invalidateRuntimeSmoke(
  node: string,
  reason: DeadShellSettlement,
  statePath: string = runtimeSmokeRecordsPath(),
  now: number = Date.now(),
): boolean {
  let changed = false
  updateLedger(statePath, records => {
    const prior = records[node]
    if (!prior) return
    records[node] = { ...prior, invalidated: { reason, at: now } }
    changed = true
  })
  return changed
}

const remediationFor = (node: string): string =>
  `node scripts/kovo-runtime-smoke.mts --host ${node} --record (or bash scripts/sync-warm-farm.sh --host ${node} --preflight)`

/**
 * Refusals for `nodes` lacking a valid passing smoke for their CURRENT registry `sandboxRuntime` and `workerImage`
 * (an unregistered node declares `none`). Nodes absent from the result are smoke-verified.
 */
export function runtimeSmokeRefusals(
  nodes: readonly string[],
  registry: readonly { readonly name: string; readonly sandboxRuntime?: SandboxRuntime }[],
  ledger: RuntimeSmokeLedger,
  workerImage: string,
): RuntimeSmokeRefusal[] {
  const out: RuntimeSmokeRefusal[] = []
  for (const node of nodes) {
    const sandboxRuntime = registry.find(n => n.name === node)?.sandboxRuntime ?? 'none'
    const refuse = (reason: RuntimeSmokeRefusalReason, detail: string) =>
      out.push({ node, reason, sandboxRuntime, detail, remediation: remediationFor(node) })
    if (ledger.kind === 'unreadable') {
      refuse('runtime_smoke_unverified', `smoke ledger ${ledger.detail}`)
      continue
    }
    const rec = ledger.records[node]
    if (!rec) refuse('runtime_smoke_unverified', 'no recorded one-container smoke')
    else if (rec.invalidated)
      refuse(
        'runtime_smoke_stale',
        `smoke invalidated by ${rec.invalidated.reason} at ${rec.invalidated.at}`,
      )
    else if (rec.sandboxRuntime !== sandboxRuntime)
      refuse(
        'runtime_smoke_stale',
        `smoke verified sandboxRuntime ${rec.sandboxRuntime}, node declares ${sandboxRuntime}`,
      )
    else if (rec.result.image !== workerImage)
      refuse('runtime_smoke_stale', `smoke booted ${rec.result.image}, workers boot ${workerImage}`)
    else if (!rec.result.ok) refuse('runtime_smoke_failed', rec.result.reason)
    else if (rec.result.runtime !== RUNTIME_ENGINE[sandboxRuntime])
      // A pass names the engine that booted the container (a failure's runtime may be the probe fallback).
      refuse(
        'runtime_smoke_stale',
        `smoke ran ${rec.result.runtime}, ${sandboxRuntime} drives ${RUNTIME_ENGINE[sandboxRuntime] ?? 'no engine'}`,
      )
  }
  return out
}

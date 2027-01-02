/**
 * Per-run redaction registry of the request broker (split out of `broker-recording.ts`, behavior-preserving): the one
 * owner of every registered secret, its jar / pinned references, the jar secret slots bound to it and its fail-closed
 * capacity state. `BrokerRecordingBase` holds one instance and releases a run's state in `disposeRun`.
 */
import type { NamedSecret } from '../../redact.ts'
import type { SessionJar } from './broker-jar-types.ts'
import type { RetiredCredentialDigests } from './broker-retired-credentials.ts'
import { type BrokerHttpRequest, normalizeRunKey, RedactionCapacityError } from './broker-types.ts'
import type { BrokerOptions, Grant } from './broker.ts'
import type { SecondOrderStore } from './canary-broker-types.ts'

/** The part of a session jar the registry reads and writes: its run and its slot-to-secret bindings. */
type JarSecretSlots = Pick<SessionJar, 'runId' | 'secretSlots'>

/** How one jar slot binding reports: its event store, the hop's method class and the hop's redaction sinks. */
export interface JarSecretBindOptions {
  storage?: SecondOrderStore | undefined
  wasMutating: boolean
  retiredSecrets: NamedSecret[]
  transientSecrets: NamedSecret[]
}

export function isMutatingMethod(method: string, body?: string): boolean {
  const upper = method.toUpperCase()
  if (upper === 'GET' || upper === 'HEAD') return false
  if (upper === 'OPTIONS' && (body === undefined || body === '')) return false
  return true
}

export class RunRedactionRegistry {
  /** Per-run fail-closed redaction registries (never evict live-run secrets; cleared on `disposeRun`). */
  private readonly redactedSecretsByRun = new Map<string, Map<string, NamedSecret>>()
  /** Per-run lifecycle reference counts (`jarRefs` + `pinned`) for registered redaction secrets. */
  readonly redactedSecretRefsByRun = new Map<
    string,
    Map<string, { jarRefs: number; pinned: boolean }>
  >()
  /** Per-run one-shot high-watermark (>=80%) capacity warning tracker. */
  private readonly redactionCapacityWarnedByRun = new Set<string>()
  /** Per-run flag set if a post-send mutating response overflowed capacity; forces pre-send fail-closed until headroom returns. */
  private readonly redactionCapacitySaturatedByRun = new Set<string>()
  /** Resolved per-run redaction secret cap from `RunSafetyBudgets`. */
  private readonly maxRedactedSecretsPerRun: number
  /** The broker's own options object: its `storage` is read at each event. */
  private readonly options: Pick<BrokerOptions, 'storage'>
  private readonly retiredCredentials: RetiredCredentialDigests

  constructor(input: {
    readonly maxRedactedSecretsPerRun: number
    readonly options: Pick<BrokerOptions, 'storage'>
    readonly retiredCredentials: RetiredCredentialDigests
  }) {
    this.maxRedactedSecretsPerRun = input.maxRedactedSecretsPerRun
    this.options = input.options
    this.retiredCredentials = input.retiredCredentials
  }

  getRegisteredSecrets(runId?: string): NamedSecret[] {
    if (runId !== undefined) {
      const map = this.redactedSecretsByRun.get(normalizeRunKey(runId))
      return map ? [...map.values()] : []
    }
    const merged = new Map<string, NamedSecret>()
    for (const map of this.redactedSecretsByRun.values()) {
      for (const [value, secret] of map.entries()) {
        if (!merged.has(value)) merged.set(value, secret)
      }
    }
    return [...merged.values()]
  }

  private emitRedactionCapacityWarningIfNeeded(
    runKey: string,
    activeCount: number,
    cap: number,
    label: string,
    storage?: SecondOrderStore,
  ): void {
    if (cap < 5 || this.redactionCapacityWarnedByRun.has(runKey)) return
    const threshold = Math.ceil(cap * 0.8)
    if (activeCount < threshold) return
    this.redactionCapacityWarnedByRun.add(runKey)
    try {
      const store = storage ?? this.options.storage
      store?.event(
        runKey === 'default' ? null : runKey,
        'broker.redaction_capacity_warning',
        `Per-run redaction registry reached ${activeCount}/${cap} active secrets for run "${runKey}".`,
        {
          runId: runKey,
          cap,
          activeCount,
          utilizationPct: Math.round((activeCount / cap) * 100),
          label,
        },
      )
    } catch {
      /* telemetry is best-effort */
    }
  }

  private emitRedactionCapacityExceeded(
    runKey: string,
    activeCount: number,
    cap: number,
    label: string,
    phase: 'pre_send' | 'post_send' | 'post_send_mutating_saturated',
    storage?: SecondOrderStore,
  ): void {
    try {
      const store = storage ?? this.options.storage
      store?.event(
        runKey === 'default' ? null : runKey,
        'broker.redaction_capacity_exceeded',
        `Per-run redaction registry cap (${cap}) reached for run "${runKey}"; failing closed instead of evicting live secrets.`,
        {
          runId: runKey,
          cap,
          activeCount,
          label,
          phase,
          degradation: 'redaction_fail_closed',
        },
      )
    } catch {
      /* telemetry is best-effort; fail-closed error still throws */
    }
  }

  /**
   * R4-H-19: Pre-send fail-closed placement guard.
   * Rejects before any wire bytes are sent when the run's redaction registry is already saturated
   * OR when a mutating jar/auth-bound request has zero remaining redaction headroom (preventing
   * post-send `RedactionCapacityError` throws from discarding evidence of mutations already sent).
   */
  assertRedactionCapacityBeforeSend(
    runKey: string,
    req: BrokerHttpRequest,
    grant: Grant,
    usesRedactionRegistry: boolean,
  ): void {
    if (!usesRedactionRegistry) return
    const runSecrets = this.redactedSecretsByRun.get(runKey)
    const activeCount = runSecrets?.size ?? 0
    const cap = this.maxRedactedSecretsPerRun
    if (activeCount < cap) {
      this.redactionCapacitySaturatedByRun.delete(runKey)
      return
    }
    const saturated = this.redactionCapacitySaturatedByRun.has(runKey)
    const mutating = isMutatingMethod(req.method, req.body)
    if (saturated || mutating) {
      this.emitRedactionCapacityExceeded(
        runKey,
        activeCount,
        cap,
        `pre_send:${req.method}`,
        'pre_send',
        this.options.storage ?? grant.storage,
      )
      throw new RedactionCapacityError(runKey, cap, activeCount)
    }
  }

  private ensureRunRedactionMaps(runKey: string): {
    runSecrets: Map<string, NamedSecret>
    runRefs: Map<string, { jarRefs: number; pinned: boolean }>
  } {
    let runSecrets = this.redactedSecretsByRun.get(runKey)
    if (!runSecrets) {
      runSecrets = new Map<string, NamedSecret>()
      this.redactedSecretsByRun.set(runKey, runSecrets)
    }
    let runRefs = this.redactedSecretRefsByRun.get(runKey)
    if (!runRefs) {
      runRefs = new Map<string, { jarRefs: number; pinned: boolean }>()
      this.redactedSecretRefsByRun.set(runKey, runRefs)
    }
    return { runSecrets, runRefs }
  }

  registerSecret(
    runId: string,
    label: string,
    value: string | undefined,
    storage?: SecondOrderStore,
  ): void {
    if (!value || value.length < 4) return
    const runKey = normalizeRunKey(runId)
    const { runSecrets, runRefs } = this.ensureRunRedactionMaps(runKey)
    if (runSecrets.has(value)) {
      const existingRef = runRefs.get(value)
      if (existingRef) existingRef.pinned = true
      else runRefs.set(value, { jarRefs: 0, pinned: true })
      return
    }
    const cap = this.maxRedactedSecretsPerRun
    if (runSecrets.size >= cap) {
      this.emitRedactionCapacityExceeded(runKey, runSecrets.size, cap, label, 'pre_send', storage)
      throw new RedactionCapacityError(runKey, cap, runSecrets.size)
    }
    runSecrets.set(value, { placeholder: `[redacted:${label}]`, value })
    runRefs.set(value, { jarRefs: 0, pinned: true })
    this.emitRedactionCapacityWarningIfNeeded(runKey, runSecrets.size, cap, label, storage)
  }

  private releaseSecretJarRef(runId: string, value: string, retiredSecrets?: NamedSecret[]): void {
    const runKey = normalizeRunKey(runId)
    const runSecrets = this.redactedSecretsByRun.get(runKey)
    const runRefs = this.redactedSecretRefsByRun.get(runKey)
    if (!runSecrets || !runRefs) return
    const existing = runSecrets.get(value)
    if (existing && retiredSecrets) {
      retiredSecrets.push(existing)
    }
    const ref = runRefs.get(value)
    if (!ref) return
    ref.jarRefs = Math.max(0, ref.jarRefs - 1)
    if (ref.jarRefs === 0 && !ref.pinned) {
      runRefs.delete(value)
      runSecrets.delete(value)
      this.retiredCredentials.record(runKey, value, this.options.storage)
      if (runSecrets.size === 0) {
        this.redactedSecretsByRun.delete(runKey)
        this.redactedSecretRefsByRun.delete(runKey)
      }
      if (runSecrets.size < this.maxRedactedSecretsPerRun) {
        this.redactionCapacitySaturatedByRun.delete(runKey)
      }
    }
  }

  releaseJarSecretSlot(jar: JarSecretSlots, slotId: string, retiredSecrets?: NamedSecret[]): void {
    const prev = jar.secretSlots.get(slotId)
    if (prev === undefined) return
    jar.secretSlots.delete(slotId)
    this.releaseSecretJarRef(jar.runId, prev, retiredSecrets)
  }

  releaseAllJarSecrets(jar: JarSecretSlots): void {
    if (jar.secretSlots.size === 0) return
    for (const value of jar.secretSlots.values()) {
      this.releaseSecretJarRef(jar.runId, value)
    }
    jar.secretSlots.clear()
  }

  /**
   * Lifecycle-aware binding of a jar cookie / CSRF slot to `redactedSecretsByRun`.
   * Replacing an active slot releases the superseded value (unless still referenced by another
   * jar slot or pinned secret) BEFORE checking capacity, so rotating values reuse the active
   * slot cleanly. Returns `false` only when an already-sent mutating response hits genuine cap
   * saturation (recording the value in `transientSecrets` for this response's redaction and
   * tripping `redactionCapacitySaturatedByRun` so the next pre-send fails closed without
   * discarding evidence of the already-sent mutation).
   */
  bindJarSecretSlot(
    jar: JarSecretSlots,
    slotId: string,
    label: string,
    value: string | undefined,
    opts: JarSecretBindOptions,
  ): boolean {
    const prev = jar.secretSlots.get(slotId)
    if (!value || value.length < 4) {
      if (prev !== undefined) this.releaseJarSecretSlot(jar, slotId, opts.retiredSecrets)
      return true
    }
    if (prev === value) return true

    const runKey = normalizeRunKey(jar.runId)
    const cap = this.maxRedactedSecretsPerRun
    const existingRunSecrets = this.redactedSecretsByRun.get(runKey)
    const existingRunRefs = this.redactedSecretRefsByRun.get(runKey)

    if (existingRunSecrets?.has(value)) {
      if (prev !== undefined) this.releaseJarSecretSlot(jar, slotId, opts.retiredSecrets)
      const ref = existingRunRefs?.get(value)
      if (ref) ref.jarRefs += 1
      else this.ensureRunRedactionMaps(runKey).runRefs.set(value, { jarRefs: 1, pinned: false })
      jar.secretSlots.set(slotId, value)
      return true
    }

    const prevRef = prev !== undefined ? existingRunRefs?.get(prev) : undefined
    const prevWillFree =
      prev !== undefined && Boolean(prevRef && prevRef.jarRefs <= 1 && !prevRef.pinned)
    const currentSize = existingRunSecrets?.size ?? 0
    const projectedSize = currentSize - (prevWillFree ? 1 : 0)

    if (projectedSize >= cap) {
      if (opts.wasMutating) {
        opts.transientSecrets.push({ placeholder: `[redacted:${label}]`, value })
        this.redactionCapacitySaturatedByRun.add(runKey)
        this.emitRedactionCapacityExceeded(
          runKey,
          currentSize,
          cap,
          label,
          'post_send_mutating_saturated',
          opts.storage,
        )
        return false
      }
      this.emitRedactionCapacityExceeded(runKey, currentSize, cap, label, 'post_send', opts.storage)
      throw new RedactionCapacityError(runKey, cap, currentSize)
    }

    if (prev !== undefined) {
      this.releaseJarSecretSlot(jar, slotId, opts.retiredSecrets)
    }
    const { runSecrets, runRefs } = this.ensureRunRedactionMaps(runKey)
    runSecrets.set(value, { placeholder: `[redacted:${label}]`, value })
    runRefs.set(value, { jarRefs: 1, pinned: false })
    jar.secretSlots.set(slotId, value)
    this.emitRedactionCapacityWarningIfNeeded(runKey, runSecrets.size, cap, label, opts.storage)
    return true
  }

  /** Release every secret, reference and capacity flag of one run (`key`: its normalized run key). */
  disposeRun(key: string): void {
    this.redactedSecretsByRun.delete(key)
    this.redactedSecretRefsByRun.delete(key)
    this.redactionCapacityWarnedByRun.delete(key)
    this.redactionCapacitySaturatedByRun.delete(key)
  }
}

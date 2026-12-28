/**
 * Load-event publication and denial-audit scrubbing of the request broker (split out of `broker-recording.ts`,
 * behavior-preserving). Plain functions: the broker passes its options, its clock reading and the run's secrets.
 */
import { type NamedSecret, redact } from '../../redact.ts'
import { personaSecrets } from '../custody/vault.ts'
import { type BrokerAuditMeta, type BrokerLoadEvent, normalizeRunKey } from './broker-types.ts'
import type { BrokerOptions, Grant } from './broker.ts'
import type { SecondOrderStore } from './canary-broker-types.ts'
import { brokerLoadEventFeed } from './run-keyed-feed.ts'

/** Publish one stamped load event to the run's feed, the `onLoadEvent` callback and the event store. */
export function publishBrokerLoadEvent(
  options: Pick<BrokerOptions, 'onLoadEvent' | 'storage'>,
  fullEvent: BrokerLoadEvent,
  storage?: SecondOrderStore,
): void {
  if (fullEvent.runId !== null)
    brokerLoadEventFeed.publish(normalizeRunKey(fullEvent.runId), fullEvent)
  try {
    options.onLoadEvent?.(fullEvent)
  } catch {
    /* telemetry callback is best-effort */
  }
  try {
    const store = storage ?? options.storage
    const detail: Record<string, unknown> = {
      origin: fullEvent.origin,
      targetClass: fullEvent.targetClass,
      ...(fullEvent.status !== undefined ? { status: fullEvent.status } : {}),
      ...(fullEvent.statusClass !== undefined ? { statusClass: fullEvent.statusClass } : {}),
      ...(fullEvent.retryAfterSec !== undefined ? { retryAfterSec: fullEvent.retryAfterSec } : {}),
      ...(fullEvent.adaptiveRps !== undefined ? { adaptiveRps: fullEvent.adaptiveRps } : {}),
      ...(fullEvent.configuredRps !== undefined ? { configuredRps: fullEvent.configuredRps } : {}),
      ...(fullEvent.consecutiveOpens !== undefined
        ? { consecutiveOpens: fullEvent.consecutiveOpens }
        : {}),
      ...(fullEvent.backoffMs !== undefined ? { backoffMs: fullEvent.backoffMs } : {}),
      ...(fullEvent.routeTemplate !== undefined ? { routeTemplate: fullEvent.routeTemplate } : {}),
      ...(fullEvent.bucketKind !== undefined ? { bucketKind: fullEvent.bucketKind } : {}),
      ...(fullEvent.bucketKey !== undefined ? { bucketKey: fullEvent.bucketKey } : {}),
      ...(fullEvent.waitMs !== undefined ? { waitMs: fullEvent.waitMs } : {}),
    }
    store?.event(fullEvent.runId, fullEvent.kind, fullEvent.reason, detail)
  } catch {
    /* telemetry persistence is best-effort */
  }
}

/** One denial's audit record, every free-text field scrubbed of the grant's, the request's and the run's secrets. */
export function scrubbedDenialMeta(
  grant: Pick<Grant, 'personas' | 'secrets'>,
  meta: BrokerAuditMeta,
  secrets: {
    readonly request: readonly NamedSecret[] | undefined
    /** The run's registered secrets (`getRegisteredSecrets`). */
    readonly registered: readonly NamedSecret[]
  },
): BrokerAuditMeta {
  const effectiveSecrets: NamedSecret[] = [
    ...(secrets.request ?? []),
    ...(grant.personas ? personaSecrets(grant.personas) : []),
    ...(grant.secrets ?? []),
    ...secrets.registered,
  ]
  const scrub = (value: string | undefined, maxLen: number): string | undefined => {
    if (typeof value !== 'string') return undefined
    const cleaned = redact(value, effectiveSecrets)
      .replace(/[\r\n\0]+/g, ' ')
      .trim()
    if (!cleaned) return undefined
    return cleaned.length > maxLen ? `${cleaned.slice(0, maxLen)}…` : cleaned
  }
  const reason = scrub(meta.reason, 512)
  const method = scrub(meta.method, 32)
  const path = scrub(meta.path, 512)
  const persona = scrub(meta.persona, 128)
  return {
    reasonCode: meta.reasonCode,
    ...(reason !== undefined ? { reason } : {}),
    ...(method !== undefined ? { method } : {}),
    ...(path !== undefined ? { path } : {}),
    ...(persona !== undefined ? { persona } : {}),
  }
}

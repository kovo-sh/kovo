/**
 * Refcounted `local-lab` OOB canary listener lease for in-process execution cells sharing one canary broker.
 * Extracted from `in-process-execution-seam.ts`; the seam is the sole production caller.
 */
import { isLoopbackLiteral } from '../core/ports/floor-and-load.ts'
import { type FixedOrHidden, hiddenText, hideSecrets } from '../core/redact/hidden-text.ts'
import type { RunComposeDeps } from './compose/compose-run.ts'

export type CanaryListenerHost = RunComposeDeps['canaryBroker']

/** Seam-started listeners, per broker: the cells holding it + its start. */
const ownedCanaryListeners = new WeakMap<
  CanaryListenerHost,
  { holders: number; readonly ready: Promise<unknown> }
>()
/** A seam-started listener's stop in flight, per broker: acquirers await it before deciding owned vs external. */
const stoppingCanaryListeners = new WeakMap<CanaryListenerHost, Promise<void>>()

/** A `local-lab` cell's loopback-callback diagnostic sink: the run event log + the seam counter. */
export interface CanaryOriginDiagnostics {
  readonly bump: (name: string) => void
  readonly event: <const M extends string>(
    kind: string,
    message: FixedOrHidden<M>,
    detail: Record<string, unknown>,
  ) => void
}

const UNREACHABLE_LOOPBACK =
  'a target in its own container or network namespace resolves loopback to itself and can never reach this collector.'
const BIND_HOST = 'KOVO_CANARY_HOST (bind address, e.g. the docker0 bridge IP or 0.0.0.0)'
const ADVERTISE_HOST =
  'KOVO_CANARY_ADVERTISE_HOST (host minted into callback URLs, e.g. host.docker.internal)'
const SET_CANARY_HOST = hiddenText`Set ${BIND_HOST} with ${ADVERTISE_HOST}, or KOVO_CANARY_PUBLIC_URL, before the run starts.`

/**
 * Diagnose a loopback OOB callback origin: `127.0.0.1`/`localhost` callbacks only reach a target sharing the host's
 * network namespace, so a containerized target's callbacks never land and OOB leads silently starve. Points operators
 * at the `canary-host.ts` bind/advertise overrides; custody and the minted URL are unchanged.
 */
function diagnoseLoopbackCanaryOrigin(
  info: ReturnType<CanaryListenerHost['listenerInfo']>,
  diag: CanaryOriginDiagnostics,
): void {
  if (info.effectiveBaseUrl === null) return
  const callback = new URL(info.effectiveBaseUrl)
  if (!isLoopbackLiteral(callback.hostname)) return
  diag.bump('seam.in_process.canary_loopback_callback_origin')
  const origin = hideSecrets(callback.origin, [])
  diag.event(
    'canary.loopback_callback_origin',
    hiddenText`local-lab OOB callbacks advertise loopback origin ${origin}: ${UNREACHABLE_LOOPBACK} ${SET_CANARY_HOST}`,
    {
      callbackOrigin: callback.origin,
      bindHost: info.host,
      internalHttpRequests: info.internalHttpRequests,
      overrideEnv: ['KOVO_CANARY_HOST', 'KOVO_CANARY_ADVERTISE_HOST', 'KOVO_CANARY_PUBLIC_URL'],
    },
  )
}

/**
 * `local-lab` cells need a reachable OOB collector (else `mintCanary` falls back to a synthetic, unreachable URL):
 * start the broker's loopback listener when nobody has, refcounted across concurrent cells sharing the broker. The
 * returned release stops it once the last seam-started holder releases; a caller-started listener is never stopped.
 */
export async function leaseLocalLabCanaryListener(
  broker: CanaryListenerHost,
  diag: CanaryOriginDiagnostics,
): Promise<() => Promise<void>> {
  const { bump } = diag
  // Wait out every seam-started stop in flight: a stopping listener still reports `running` until `stopListener`
  // clears its server, so it must never be mistaken for a caller-started one. Loop, since a last holder may release
  // (starting a new stop) while we await; the final check and the owned/external decision below share one tick
  // (no `await` when nothing is stopping), keeping the check-then-act atomic.
  for (
    let stopping = stoppingCanaryListeners.get(broker);
    stopping;
    stopping = stoppingCanaryListeners.get(broker)
  )
    await stopping
  let entry = ownedCanaryListeners.get(broker)
  if (!entry) {
    if (broker.listenerInfo().running) {
      bump('seam.in_process.canary_listener_external')
      diagnoseLoopbackCanaryOrigin(broker.listenerInfo(), diag)
      return async () => {}
    }
    // No host/port override: the broker binds `KOVO_CANARY_HOST`/`PORT` (+ `PUBLIC_URL`) when set, else 127.0.0.1:0.
    entry = { holders: 0, ready: broker.startListener({}) }
    ownedCanaryListeners.set(broker, entry)
  }
  const held = entry
  held.holders += 1
  const release = async (): Promise<void> => {
    held.holders -= 1
    if (held.holders > 0 || ownedCanaryListeners.get(broker) !== held) return
    ownedCanaryListeners.delete(broker)
    const stopping = broker.stopListener()
    stoppingCanaryListeners.set(broker, stopping)
    try {
      await stopping
    } finally {
      if (stoppingCanaryListeners.get(broker) === stopping) stoppingCanaryListeners.delete(broker)
    }
  }
  try {
    await held.ready
  } catch (err) {
    await release()
    throw err
  }
  bump('seam.in_process.canary_listener_owned')
  diagnoseLoopbackCanaryOrigin(broker.listenerInfo(), diag)
  let released = false
  return async () => {
    if (released) return
    released = true
    await release()
  }
}

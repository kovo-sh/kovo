/**
 * Shared Rung-1 harness of the exported-artifact loopback suites: the REAL `CodingProveHost` -> `createSeamSend` ->
 * `RequestBroker` persona injection -> live egress (`createV9BrokerTransport`: `HostFactLog`) over a 127.0.0.1 app.
 * Only the outer process edges are faked (the loopback target, the exchange recorder id source).
 */
import { randomUUID } from 'node:crypto'
import { after } from 'node:test'
import { liveHostRuntime } from '../../src/server/core/fx/host-runtime.ts'
import { createSecretNeedleBuilder } from '../../src/server/boundary/custody/vault-secret-needles.ts'
import type { ResolvedPersona } from '../../src/server/boundary/custody/vault-types.ts'
import type { Grant } from '../../src/server/boundary/transport/broker.ts'
import {
  OriginBudgetBreaker,
  resolveHostTimeoutConfig,
} from '../../src/server/boundary/transport/origin-budget-breaker.ts'
import { UNTRACKED_DISPOSABLE_OBJECTS } from '../../src/server/boundary/transport/run-disposable-objects.ts'
import { createSeamSend } from '../../src/server/engine/coding-swarm/seam-runtime-assembly.ts'
import { createV9BrokerTransport, type V9EgressCtx } from '../../src/server/engine/live-egress.ts'
import { HostFactLog } from '../../src/server/host-fact-log.ts'
import {
  createCodingProveHost,
  type CodingProveHostOptions,
} from '../../src/server/verify/coding-prove/prove-host.ts'
import { bindRecordedEvidence } from '../../src/server/verify/coding-prove/prove-host-ports.ts'
import { proveHostTestPorts } from './prove-host-test-ports.ts'
import { realRunStore } from './real-run-store.ts'
import { SealedRunBroker } from './sealed-run-broker.ts'

/**
 * The real prove stack (broker -> live egress -> fact log -> prove host) over one origin: one bearer persona per
 * `tenantOf` key (its handle and host persona id), each of its tenant. `ports` binds a tap the round's kernel feeds;
 * `brokerOptions` tunes the real broker (its circuit thresholds and backoff).
 */
export function exportedArtifactLiveHost<Who extends string>(
  origin: string,
  tenantOf: Readonly<Record<Who, string>>,
  secretOf: Readonly<Record<Who, string>>,
  ports: Partial<Pick<CodingProveHostOptions, 'kernelSnapshots'>> = {},
  brokerOptions: ConstructorParameters<typeof SealedRunBroker>[0] = {},
) {
  const TENANT = tenantOf
  const runId = `ku4-live-${randomUUID()}`
  const { store } = realRunStore(after, { runs: [{ id: runId, scopeRevision: 1 }] })
  const personas = (Object.keys(TENANT) as Who[]).map((who): ResolvedPersona => ({
    id: `p-${who}`,
    handle: who,
    roleLabel: 'member',
    tenantRef: TENANT[who],
    originAllowlist: [origin],
    authKind: 'bearer',
    headerName: null,
    secret: secretOf[who],
    canaryMarkers: [],
  }))
  const needles = createSecretNeedleBuilder()
  for (const p of personas) needles.addPersona(p, { refreshFromDisk: false })
  const grant: Grant = {
    origin,
    tier: 3,
    maxRpsPerOrigin: 1000,
    allowLocalLab: true,
    canRead: o => o === origin,
    isStateChangeApproved: () => ({ kind: 'approved' as const }),
    audit: () => {},
    personas: new Map(personas.map(p => [p.handle, p] as const)),
  }
  const counters = new Map<string, number>()
  const bump = (name: string, delta = 1) =>
    void counters.set(name, (counters.get(name) ?? 0) + delta)
  const broker = new SealedRunBroker({ rejectUnauthorized: false, ...brokerOptions })
  const factLog = new HostFactLog()
  let n = 0
  const egress = {
    host: {
      runtime: liveHostRuntime,
      signal: new AbortController().signal,
      broker,
      storage: store,
      exchangeRecorder: { record: () => ({ id: `${runId}:bx-${++n}` }) },
      trace: { count: () => {} },
    },
    run: { id: runId, scopeRevision: 1 },
    assignmentId: 'a1',
    grant,
    secrets: needles.build(),
    metrics: { terminationReason: 'completed', probesSent: 0 },
    recordedExchanges: [],
    exchangeMeta: new Map(),
    disposableObjects: UNTRACKED_DISPOSABLE_OBJECTS,
    principalTiers: new Map(),
    deadlineMs: Date.now() + 60_000,
    breaker: new OriginBudgetBreaker(resolveHostTimeoutConfig()),
    factLog,
  } as unknown as V9EgressCtx
  // `createSeamSend` reads only the run's signal off the seam (none here: rounds carry their own).
  const st = {
    runId,
    seam: { hostRuntime: liveHostRuntime, signal: null },
    counters,
    refusals: new Map(),
    visited: new Set<string>(),
    bump,
  }
  const { proveSend } = createSeamSend(
    st as never,
    new Set(Object.keys(TENANT)),
    () => {},
    createV9BrokerTransport(egress),
  )
  const recording = bindRecordedEvidence(factLog, proveSend)
  const host = createCodingProveHost({
    ...proveHostTestPorts(recording.evidence),
    ...ports,
    runId,
    targetOrigin: origin,
    send: recording.send,
    personas: (Object.keys(TENANT) as Who[]).map(who => ({
      id: who,
      tenant: TENANT[who],
      role: 'member',
      authenticated: true,
      routingHeaders: {},
    })),
    onCounter: (name, delta) => bump(name, delta),
  })
  return { host, counters, close: () => broker.closeTransport() }
}

/**
 * Phase-0 GraphQL subscription transport handshake.
 *
 * When live introspection declares a subscription root (`__schema.subscriptionType`), run one anonymous,
 * read-only GraphQL-over-WS conversation per dialect through `RequestBroker.probeWebsocket` (scope, tier,
 * rate-limit lease, DNS pin, redaction: the single brokered WebSocket path) on the GraphQL mount. An
 * acknowledged conversation records the `WS` subscription endpoint so the transport enters the run's
 * surface; the anonymous `next` delivery observed on the wire is its attested auth requirement.
 *
 * Budget: every conversation counts against the origin request cap and the pre-pass ceiling exactly like
 * `safeGet`; broker denials / circuit-open / transport failures are surfaced as one structured event.
 */
import {
  BrokerCircuitOpen,
  BrokerDenied,
  type BrokerWebsocketFrame,
  type BrokerWebsocketResult,
} from '../../../../boundary/transport/broker.ts'
import type {
  GraphqlWsDialect,
  GraphqlWsSubscriptionPlan,
} from '../../../../boundary/transport/ws-broker.ts'
import type { GraphqlParsedSchema } from '../../../surface/graphql-schema-parser.ts'
import { PHASE0_GRAPHQL_WS_EVENT_BUDGETS } from '../../../../core/budgets/run-safety-budgets-transport.ts'
import type { Phase0OriginCtx, Phase0RunCtx } from '../context.ts'

const GRAPHQL_NAME_RE = /^[A-Za-z_][A-Za-z0-9_]{0,63}$/

/** Dialects in negotiation order: the current `graphql-ws` protocol first, then the legacy one. */
const DIALECT_ORDER: readonly GraphqlWsDialect[] = ['graphql-ws', 'subscriptions-transport-ws']

/** Outcomes that mean "this dialect is not spoken here" (try the next dialect). */
const DIALECT_MISMATCH: ReadonlySet<string> = new Set([
  'upgrade_rejected',
  'subprotocol_rejected',
  'ack_missing',
])

/**
 * Benign subscription document for the first root field whose arguments are all optional; object returns
 * select only `__typename`. `null` when the schema declares no subscription root or no argument-free field.
 */
export function graphqlSubscriptionProbeQuery(
  schemaObj: Record<string, unknown>,
  schema: GraphqlParsedSchema,
): string | null {
  const root = (schemaObj.subscriptionType as { name?: unknown } | null | undefined)?.name
  if (typeof root !== 'string' || !GRAPHQL_NAME_RE.test(root)) return null
  const field = (schema.types[root] ?? []).find(
    f => GRAPHQL_NAME_RE.test(f.name) && f.args.every(a => !a.isNonNull),
  )
  if (!field) return null
  const selection = schema.types[field.returnTypeName] ? ' { __typename }' : ''
  return `subscription { ${field.name}${selection} }`
}

export async function phase0GraphqlSubscriptionTransport(
  run: Phase0RunCtx,
  oc: Phase0OriginCtx,
  gqlPath: string,
  query: string,
): Promise<BrokerWebsocketResult | null> {
  const { signal, grant, broker, perOriginCap, prepassCeiling, requestTimeoutMs, storage, runId } =
    run
  const { origin } = oc
  for (const dialect of DIALECT_ORDER) {
    if (oc.originHalted || signal.aborted || oc.originUsed >= perOriginCap) return null
    if (run.requestsUsed >= prepassCeiling) {
      run.prepassBlocked += 1
      return null
    }
    if (!grant.canRead(origin)) {
      oc.originHalted = true
      run.stoppedReason = 'scope_revoked'
      return null
    }
    oc.originUsed += 1
    run.requestsUsed += 1
    const plan: GraphqlWsSubscriptionPlan = { dialect, query, untilFirstNext: true }
    let result: BrokerWebsocketResult
    try {
      result = await broker.probeWebsocket(
        { origin, pathAndQuery: gqlPath, graphqlSubscription: plan, timeoutMs: requestTimeoutMs },
        grant,
        signal,
      )
    } catch (err) {
      const reason =
        err instanceof BrokerCircuitOpen
          ? 'circuit_open'
          : err instanceof BrokerDenied
            ? 'broker_denied'
            : 'transport_error'
      if (err instanceof BrokerCircuitOpen && err.scope !== 'route') oc.originHalted = true
      if (err instanceof BrokerDenied && !grant.canRead(origin)) {
        oc.originHalted = true
        run.stoppedReason = 'scope_revoked'
      }
      storage.event(
        runId,
        'phase0.graphql_ws_probe_failed',
        `GraphQL subscription transport handshake on ${origin} did not run (${reason}).`,
        { origin, dialect, reason },
      )
      return null
    }
    const summary = result.graphqlWs
    if (!summary) throw new Error('probeWebsocket dropped the staged GraphQL-over-WS plan.')
    if (!summary.acked && DIALECT_MISMATCH.has(summary.outcome)) continue
    // `connection_ack`, or a legacy `connection_error` reply to the anonymous `connection_init`, proves the mount
    // speaks this dialect; other pre-ack terminals (timeout / closed / budget) attest no endpoint.
    const ep =
      summary.acked || summary.outcome === 'connection_error'
        ? oc.recordEndpoint('WS', gqlPath, 'graphql', {
            framework: dialect,
            riskScore: 85,
            authRequirement: summary.nextCount > 0 ? 'none' : null,
          })
        : null
    storage.event(
      runId,
      'phase0.graphql_ws_transport',
      summary.acked
        ? `GraphQL subscription transport (${dialect}) acknowledged on ${origin}.`
        : `GraphQL subscription transport (${dialect}) on ${origin} ended ${summary.outcome} before acknowledgement.`,
      {
        origin,
        endpointId: ep?.id ?? null,
        dialect,
        outcome: summary.outcome,
        acked: summary.acked,
        nextCount: summary.nextCount,
        truncatedFrames: summary.truncatedFrames,
        truncatedBytes: summary.truncatedBytes,
        ...redactedFrameSample(result.frames),
      },
    )
    return result
  }
  return null
}

/**
 * Bounded preview of the broker-redacted received frames (the server replies backing `connection_error` /
 * anonymous `next` delivery). Frames past the sample and chars past the per-frame preview are counted, never dropped silently.
 */
function redactedFrameSample(frames: readonly BrokerWebsocketFrame[]) {
  const { maxSampleFrames, maxSampleFrameChars } = PHASE0_GRAPHQL_WS_EVENT_BUDGETS
  const received = frames.filter(f => f.direction === 'received')
  return {
    redactedFrameSample: received.slice(0, maxSampleFrames).map(f => ({
      opcode: f.opcode,
      bytes: f.bytes,
      preview: f.data.slice(0, maxSampleFrameChars),
      clippedChars: Math.max(0, f.data.length - maxSampleFrameChars),
    })),
    redactedFrameSampleOmitted: Math.max(0, received.length - maxSampleFrames),
  }
}

/**
 * Fold one returned conversation into the run-scoped tally reported on `phase0.discovery`; frames the broker frame /
 * byte budget refused to record are noted as a `graphql_ws_frames` truncation (fail-closed, never silent).
 */
export function tallyPhase0GraphqlWsTransport(
  run: Phase0RunCtx,
  origin: string,
  result: BrokerWebsocketResult,
): void {
  const summary = result.graphqlWs
  if (!summary) return
  const tally = run.graphqlWsTransport
  tally.conversations += 1
  if (summary.acked) tally.acked += 1
  tally.nextDelivered += summary.nextCount
  tally.truncatedFrames += summary.truncatedFrames
  tally.truncatedBytes += summary.truncatedBytes
  tally.outcomes[summary.outcome] = (tally.outcomes[summary.outcome] ?? 0) + 1
  const recorded = result.frames.length
  run.noteTruncation('graphql_ws_frames', recorded, recorded + summary.truncatedFrames, origin)
}

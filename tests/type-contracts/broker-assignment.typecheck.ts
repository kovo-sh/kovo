/**
 * The name of an agent, or the plain id of a run session, never passes for what a request is sent under, checked by `tsc`
 * only (never executed, never a `node --test` file). If one fits again, its `@ts-expect-error` goes unused and `tsc` fails
 * with TS2578. Every refusal sits beside the right value, which is accepted.
 */
import {
  agentAssignment,
  type BrokerAssignmentId,
  runSessionAssignment,
} from '../../src/server/core/ids/broker-assignment.ts'
import type { V9QuiesceHold } from '../../src/server/engine/live-egress-ws.ts'
import type { BrokerExchangeAttribution } from '../../src/server/storage/broker-exchange-attribution.ts'

declare const leaseToken: string
const agentName = 'w3'
const sessionUuid: string = crypto.randomUUID()

const ofAgent: BrokerAssignmentId = agentAssignment(sessionUuid, agentName)
const ofSession: BrokerAssignmentId = runSessionAssignment(sessionUuid)

// --- A held lease names the assignment that opened it ---
export const agentHold: V9QuiesceHold = { assignmentId: ofAgent, leaseToken }
export const sessionHold: V9QuiesceHold = { assignmentId: ofSession, leaseToken }
// @ts-expect-error the name of an agent holds no lease
export const nameHold: V9QuiesceHold = { assignmentId: agentName, leaseToken }
// @ts-expect-error a plain uuid holds no lease
export const uuidHold: V9QuiesceHold = { assignmentId: sessionUuid, leaseToken }

// --- A stored request names what it was sent under ---
export const agentRow: BrokerExchangeAttribution = { workerId: ofAgent }
export const sessionRow: BrokerExchangeAttribution = { workerId: ofSession }
// @ts-expect-error the name of an agent is not what a request is sent under
export const nameRow: BrokerExchangeAttribution = { workerId: agentName }
// @ts-expect-error neither is a plain uuid
export const uuidRow: BrokerExchangeAttribution = { workerId: sessionUuid }

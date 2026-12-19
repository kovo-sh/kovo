/**
 * Batch B of the paired vuln / clean-twin loopback micro-app exercises (ex17..ex22): non-authz oracles and protocols
 * (query operators, XML external entities, CSRF, JWT alg, WebSocket channel scoping, linear sleep dose). Self-checked
 * by `tests/micro-exercises-batch-b.test.ts`; same `MicroExercise` contract as `index.ts`.
 */
import { ex17QueryErrorAndNosqlOps } from './ex17-query-error-and-nosql-ops.ts'
import { ex18XmlEntityOob } from './ex18-xml-entity-oob.ts'
import { ex19CsrfAndStepUp } from './ex19-csrf-and-step-up.ts'
import { ex20JwtAndAuthStateMachine } from './ex20-jwt-and-auth-state-machine.ts'
import { ex21WsAndSignedUpload } from './ex21-ws-and-signed-upload.ts'
import { ex22TimingDoseLinear } from './ex22-timing-dose-linear.ts'
import type { MicroExercise } from './types.ts'

export const MICRO_EXERCISES_BATCH_B: readonly MicroExercise[] = [
  ex17QueryErrorAndNosqlOps,
  ex18XmlEntityOob,
  ex19CsrfAndStepUp,
  ex20JwtAndAuthStateMachine,
  ex21WsAndSignedUpload,
  ex22TimingDoseLinear,
]

/**
 * C103 recall pin: the GraphQL `200 { errors }` envelope + 303 create-ack stack never regresses to
 * `sandbox_api_misuse`, part 1 of the auto-discovered part files (round-robin slice of the fixed seed chunks; the
 * reported seeds, rationale and residuals live in `tests/helpers/tp-scenarios/recall-graphql-envelope-303-sandbox-misuse.ts`).
 * Real seam pool -> broker -> prove host -> untouched kernel; 0 clean-twin FP. Split only so each file stays well
 * inside the fast-gate per-file budget.
 */
import { defineGraphqlEnvelope303Part } from './helpers/tp-scenarios/recall-graphql-envelope-303-sandbox-misuse.ts'

defineGraphqlEnvelope303Part(import.meta.url)

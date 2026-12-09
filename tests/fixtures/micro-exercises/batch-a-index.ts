/**
 * Batch A of the paired vuln / clean-twin loopback micro-app exercises (ex12..ex16): AuthZ (singleton sub-resource
 * write, cross-tenant delete, GraphQL codec IDOR, member-vs-admin role guard) and stored expression evaluation.
 * Self-checked by `tests/micro-exercises-batch-a.test.ts`.
 */
import { ex12SingletonSubresourceWrite } from './ex12-singleton-subresource-write.ts'
import { ex13DeleteCascadeAndStaleRead } from './ex13-delete-cascade-and-stale-read.ts'
import { ex14GraphqlAndTrpcIdor } from './ex14-graphql-and-trpc-idor.ts'
import { ex15RbacMemberVsAdminGuard } from './ex15-rbac-member-vs-admin-guard.ts'
import { ex16StoredComputeTwoStep } from './ex16-stored-compute-two-step.ts'
import type { MicroExercise } from './types.ts'

export const MICRO_EXERCISES_BATCH_A: readonly MicroExercise[] = [
  ex12SingletonSubresourceWrite,
  ex13DeleteCascadeAndStaleRead,
  ex14GraphqlAndTrpcIdor,
  ex15RbacMemberVsAdminGuard,
  ex16StoredComputeTwoStep,
]

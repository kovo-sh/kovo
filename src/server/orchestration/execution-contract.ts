/**
 * Explicit typed context of the `Execution` scheduler (`src/server/execution.ts`).
 *
 * `Execution` owns run state, collaborators and constructor wiring; the standalone helper modules
 * (`execution-run-lifecycle` -> `execution-grants` -> `execution-lanes` -> `execution-scheduling` ->
 * `execution-wake`) are plain functions over this context, composed directly by the facade. Members are picked off
 * the facade so every signature keeps exactly one authoritative declaration. The picked methods are the facade's
 * dispatch seams: helpers always call them through `ctx`, so a per-instance override reaches every caller.
 */
import type { Execution } from '../execution.ts'

export type ExecutionContext = Pick<
  Execution,
  // Collaborators
  | 'storage'
  | 'broker'
  | 'browser'
  | 'ownsBrowser'
  | 'ownsBroker'
  | 'canaryBroker'
  | 'backend'
  | 'personaAuth'
  | 'labRunner'
  | 'ownsLabRunner'
  | 'serverPlace'
  | 'runtime'
  | 'board'
  | 'verifier'
  | 'reconPlanner'
  | 'tier3Approvals'
  | 'claimRegistry'
  | 'wallClock'
  | 'deterministicOnly'
  | 'phaseRequestBudgets'
  // Run state
  | 'active'
  | 'runState'
  | 'coordinator'
  | 'threatModeling'
  | 'circuitNotified'
  | 'runAuthStarted'
  | 'runAuthInFlight'
  | 'stateChangeApprovals'
  | 'burstApprovalInstances'
  | 'oobDrain'
  | 'lastOobDrain'
  | 'workerSessionClones'
  | 'actors'
  | 'timedOutActors'
  | 'lastActorRunId'
  | 'disposingRuns'
  | 'livenessEmittedByRun'
  | 'maintenanceTasks'
  | 'stagingTaggedMutations'
  | 'stagingUntaggedSkipped'
  | 'stagingCleaned'
  | 'stagingCreatedEntities'
  | 'stagingGrants'
  | 'capabilityVaults'
  // Scheduler lifecycle state
  | 'startup'
  | 'releaseRejectionGuard'
  | 'unregisterRuntimeDisposer'
  | 'unsubKillSwitch'
  | 'stopPromise'
  | 'safetyTimer'
  | 'reclaimTimer'
  | 'unsubWake'
  | 'wakeScheduled'
  | 'stopped'
  // Dispatch seams
  | 'safeEvent'
  | 'scheduleWake'
  | 'wake'
  | 'ensureRunActor'
  | 'spawnRunTask'
  | 'scheduleRunDisposal'
  | 'disposeRun'
  | 'cleanupRunState'
  | 'runMaxDurationMs'
  | 'drainPendingOob'
  | 'driveVerification'
  | 'scheduleFinalReport'
  | 'startThreatModel'
>

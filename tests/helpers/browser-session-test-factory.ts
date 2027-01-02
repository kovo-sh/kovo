/**
 * R3-08 Test-Only Browser Session Refresher Factory.
 *
 * Production `refreshBrowserSession(...)` takes only the `AdmittedRefreshTarget` that `admitRefreshTarget` mints from
 * host-derived inputs (`scopePolicy`, `modifiedPaths`), with zero optional bypasses or test-only switches.
 *
 * Unit tests that exercise lower-level refresher behavior directly may use this helper to
 * construct a scoped synthetic `ScopePolicy` and default run-modification guard inputs.
 *
 * Boundary invariant (enforced statically by `scripts/check-security-optional.ts` and
 * `tests/security-entry-guards.test.ts`): NO file under `src/` may ever import this helper
 * or any module under `tests/`.
 */
import {
  admitRefreshTarget,
  refreshBrowserSession,
  type RefreshBrowserSessionOptions,
  type RefreshedBrowserSession,
} from '../../src/server/boundary/auth/browser-session-auth.ts'
import type { RefreshTargetCandidate } from '../../src/server/boundary/auth/browser-session-auth-refresh.ts'
import { liveHostRuntime } from '../../src/server/core/fx/host-runtime.ts'
import { globalKillSwitch } from '../../src/server/kill-switch.ts'
import type { ScopePolicy } from '../../src/server/core/scope/policy.ts'
import type { HeldRenewal } from '../../src/server/boundary/auth/session-liveness-refusal.ts'
import { SignInFailed, succeeded } from './sign-in-result.ts'

export type TestRefreshBrowserSessionOptions = Omit<
  RefreshBrowserSessionOptions,
  'target' | 'timers' | 'containment' | 'beginWrites'
> &
  Pick<RefreshTargetCandidate, 'targetOrigin'> &
  Partial<RefreshTargetCandidate>

export function buildTestBrowserRefreshScopePolicy(params: {
  targetOrigin: string
  originAllowlist?: readonly string[]
  idpOrigins?: readonly string[]
  allowLocalLab?: boolean
}): ScopePolicy {
  const targetOrigin = new URL(params.targetOrigin.trim()).origin
  const targetOrigins = [...new Set([targetOrigin, ...(params.originAllowlist ?? [])])]
  return {
    mode: 'ephemeral_lab',
    targetOrigins,
    authOrigins: [...new Set(params.idpOrigins ?? [])],
  }
}

export function createTestBrowserRefreshOptions(
  options: TestRefreshBrowserSessionOptions,
): RefreshBrowserSessionOptions {
  const scopePolicy = options.scopePolicy ?? buildTestBrowserRefreshScopePolicy({
    targetOrigin: options.targetOrigin,
    originAllowlist: options.originAllowlist,
    idpOrigins: options.idpOrigins,
    allowLocalLab: options.allowLocalLab,
  })
  const { targetOrigin, verifyPath, modifiedPaths, allowLocalLab, livenessCalibration, ...rest } = options
  delete rest.scopePolicy
  return {
    ...rest,
    timers: liveHostRuntime,
    beginWrites: () => () => undefined,
    containment: { killSwitch: globalKillSwitch, tenantId: null },
    target: succeeded(admitRefreshTarget({
      ...{ targetOrigin, scopePolicy, verifyPath, livenessCalibration },
      allowLocalLab: allowLocalLab ?? false,
      modifiedPaths: modifiedPaths ?? [],
    })),
  }
}

/** Whether an error of `succeeded` is a renewal that Kovo held back for `why`. */
export const isHeldFor =
  (why: HeldRenewal['why']) =>
  (error: unknown): boolean =>
    error instanceof SignInFailed &&
    error.failure.kind === 'renewal_held' &&
    error.failure.why === why

/** The refreshed session; a refresh that failed throws `SignInFailed` with its failure. */
export async function refreshBrowserSessionForTest(
  options: TestRefreshBrowserSessionOptions,
): Promise<RefreshedBrowserSession> {
  return succeeded(await refreshBrowserSession(createTestBrowserRefreshOptions(options)))
}

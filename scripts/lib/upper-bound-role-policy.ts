/**
 * Operator-declared role policy (`kovo.role-policy/v1`) for the Oracle Upper-Bound runner (`$0` LLM).
 *
 * Sources, all validated by the ONE fail-closed loader `kovo scan --policy` uses (`loadRolePolicySource`: kernel
 * grammar, host SHA-256 digest, unreviewed drafts refused):
 *   - `--policy <path>` (CLI): applies to every selected case and overrides any case-declared policy;
 *   - a `kovo.proof-gt-case/v1` case's inline `policyPremise` object, or its `policyFile` (relative to the case file).
 *
 * The validated policy is armed exactly as a scan arms it (`armDeclaredRolePolicy`), scoped to the ONE case origin for
 * the case's run, and disarmed after. The armed policy is a process-wide singleton (one per scan process), so a case
 * that arms one runs exclusively of every other case (`createRolePolicyGate`): a concurrent case never observes a
 * premise it did not declare. The settlement only binds the `declared_policy` premise; the kernel still demands the
 * full wire proof, and the bound premise is sealed into the run's kernel-input snapshot (so a `--dump-snapshot`
 * cassette replays it verbatim).
 */
import { resolve } from 'node:path'
import { loadRolePolicySource } from '../../src/server/app/cli/policy-cli.ts'
import {
  armDeclaredRolePolicy,
  disarmDeclaredRolePolicy,
  type DeclaredRolePolicy,
} from '../../src/server/boundary/policy/declared-role-policy.ts'

/** A case's declared role policy: `none` (no premise source) or the validated, digest-sealed policy. */
export type UpperBoundRolePolicy =
  | { readonly kind: 'none' }
  | { readonly kind: 'declared'; readonly policy: DeclaredRolePolicy }

export const NO_ROLE_POLICY: UpperBoundRolePolicy = Object.freeze({ kind: 'none' })

const declared = (policy: DeclaredRolePolicy): UpperBoundRolePolicy =>
  Object.freeze({ kind: 'declared', policy })

/** `--policy <path>`: the validated policy, `none` without the flag; a malformed document throws `fail(message)`. */
export function loadCliRolePolicy(
  path: string | undefined,
  fail: (message: string) => Error,
): UpperBoundRolePolicy {
  if (path === undefined) return NO_ROLE_POLICY
  try {
    return declared(loadRolePolicySource({ kind: 'file', path, label: `--policy ${path}` }))
  } catch (err) {
    throw fail(err instanceof Error ? err.message : String(err))
  }
}

/**
 * A case's `policyPremise` (inline `kovo.role-policy/v1` object) or `policyFile` (path relative to `caseDir`); both at
 * once, a non-object premise, a non-string file, or any validation failure throws `fail(message)`.
 */
export function caseRolePolicy(
  c: Readonly<Record<string, unknown>>,
  caseDir: string,
  where: string,
  fail: (message: string) => Error,
): UpperBoundRolePolicy {
  const inline = c.policyPremise,
    file = c.policyFile
  if (inline === undefined && file === undefined) return NO_ROLE_POLICY
  if (inline !== undefined && file !== undefined)
    throw fail(`${where}: set \`policyPremise\` or \`policyFile\`, not both`)
  try {
    if (inline !== undefined) {
      if (!inline || typeof inline !== 'object' || Array.isArray(inline))
        throw new Error('must be a kovo.role-policy/v1 object')
      return declared(loadRolePolicySource({ kind: 'inline', doc: inline, label: 'policyPremise' }))
    }
    if (typeof file !== 'string' || !file.trim()) throw new Error('`policyFile` must be a path')
    const path = resolve(caseDir, file)
    return declared(loadRolePolicySource({ kind: 'file', path, label: `policyFile ${path}` }))
  } catch (err) {
    throw fail(`${where}: ${err instanceof Error ? err.message : String(err)}`)
  }
}

/** Runs one case under its effective role policy (armed for `origin` only while `run` is in flight). */
export type RolePolicyGate = <T>(
  ofCase: { readonly rolePolicy: UpperBoundRolePolicy } | undefined,
  origin: string,
  run: () => Promise<T>,
) => Promise<T>

/**
 * Readers-writer gate over the process-wide armed policy. A case's effective policy is the CLI `--policy` when given,
 * else the external case's own declaration. Policy-free cases share the gate; a case with a declared policy waits until
 * no other case is in flight, arms its policy for its own origin, and disarms it before releasing.
 */
export function createRolePolicyGate(cli: UpperBoundRolePolicy): RolePolicyGate {
  let shared = 0
  let exclusive = false
  const waiters: Array<() => void> = []
  const wake = (): void => {
    for (const w of waiters.splice(0)) w()
  }
  /** Check + take in one synchronous step (never a microtask between them: no double admission). */
  const acquire = async (free: () => boolean, take: () => void): Promise<void> => {
    while (!free()) await new Promise<void>(r => waiters.push(r))
    take()
  }
  return async (ofCase, origin, run) => {
    const policy = cli.kind === 'declared' || !ofCase ? cli : ofCase.rolePolicy
    if (policy.kind === 'none') {
      await acquire(
        () => !exclusive,
        () => void (shared += 1),
      )
      try {
        return await run()
      } finally {
        shared -= 1
        wake()
      }
    }
    await acquire(
      () => !exclusive && shared === 0,
      () => void (exclusive = true),
    )
    try {
      armDeclaredRolePolicy(policy.policy, [origin])
      return await run()
    } finally {
      disarmDeclaredRolePolicy()
      exclusive = false
      wake()
    }
  }
}

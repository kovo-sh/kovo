/**
 * Systemic Quality Move Q2 (`just-bash` timeout alignment), migrated from `tests/sys-q2-repo-tools.test.ts`:
 * `worker/bridge.ts` aligns `executionLimits.maxExecutionTimeMs` with the bounded `timeoutMs` (clamped
 * `[1_000, 120_000]`) under the hardened profile, and `agent-session.ts` carries no raw dynamic `new RegExp()`.
 * The test's third assertion, `scanSourceTreeForContamination(REPO_ROOT).ok`, is the exact call
 * `scripts/check-v8-contamination.ts` makes as the gate's own static check, so it is not run twice here.
 */
import type { RepoInvariant } from '../check-repo-invariants.mts'

const BRIDGE = 'worker/bridge.ts'
const SESSION = 'src/server/agent-session.ts'
const BRIDGE_SHAPES: ReadonlyArray<readonly [string, RegExp]> = [
  ['MAX_EXEC_TIMEOUT_MS = 120_000', /MAX_EXEC_TIMEOUT_MS\s*=\s*120_000/],
  ['function clampExecTimeoutMs', /function clampExecTimeoutMs/],
  ["executionLimitProfile: 'hardened'", /executionLimitProfile:\s*'hardened'/],
  [
    'executionLimits: { maxExecutionTimeMs: boundedExecutionTimeMs }',
    /executionLimits:\s*\{\s*maxExecutionTimeMs:\s*boundedExecutionTimeMs\s*,?\s*\}/,
  ],
  ['createSandbox(effectiveTimeoutMs)', /createSandbox\(effectiveTimeoutMs\)/],
]
const RAW_REGEXP = /\bnew\s+RegExp\s*\(/

const BRIDGE_OK = [
  'const MAX_EXEC_TIMEOUT_MS = 120_000',
  'function clampExecTimeoutMs(ms) { return ms }',
  "const opts = { executionLimitProfile: 'hardened', executionLimits: { maxExecutionTimeMs: boundedExecutionTimeMs } }",
  'createSandbox(effectiveTimeoutMs)',
].join('\n')

export const invariant: RepoInvariant = {
  id: 'sys-q2-repo-tools',
  description:
    'worker/bridge.ts aligns just-bash timeouts; agent-session.ts has no raw dynamic new RegExp()',
  check(ctx) {
    const out: string[] = []
    const bridge = ctx.read(BRIDGE)
    for (const [shape, re] of BRIDGE_SHAPES)
      if (!re.test(bridge)) out.push(`${BRIDGE} lost \`${shape}\``)
    const session = ctx.canonical(SESSION)
    if (RAW_REGEXP.test(ctx.read(session)))
      out.push(`${session} must not use raw dynamic new RegExp()`)
    return out
  },
  fixtures: {
    clean: { [BRIDGE]: BRIDGE_OK, [SESSION]: 'export const re = /x/\n' },
    violating: {
      [BRIDGE]: BRIDGE_OK.replace('120_000', '30_000'),
      [SESSION]: 'export const re = new RegExp(input)\n',
    },
  },
}

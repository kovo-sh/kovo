/**
 * Deterministic simulation scope: a file whose clocks and timers run on the injected `HostRuntime` never reads the
 * ambient ones again. One `Date.now()` beside a virtual deadline makes a simulated scan (`tests/sim/sim-scan.ts`) depend
 * on the host's load, and in production compares a wall clock with a monotonic timer.
 *
 * `DST_SCOPE` is closed: a migrated file is added by hand, and one that moves or disappears is reported, never skipped.
 * `core/fx/host-runtime.ts` is the one place the ambient sources are read, so it is not in scope.
 */
import ts from 'typescript-v6'
import type { RepoInvariant } from '../check-repo-invariants.mts'

const SWARM = 'src/server/engine/coding-swarm'
const DST_SCOPE: readonly string[] = [
  'src/server/app/cli/seed-cli-ports.ts',
  'src/server/boundary/transport/broker-load-audit.ts',
  'src/server/boundary/transport/broker-origin-quiesce.ts',
  'src/server/boundary/transport/broker-recording.ts',
  'src/server/boundary/transport/broker-redaction-registry.ts',
  'src/server/boundary/transport/broker-wire-deadline.ts',
  'src/server/boundary/transport/broker.ts',
  'src/server/boundary/transport/origin-budget-breaker.ts',
  'src/server/boundary/transport/origin-outage-recovery.ts',
  'src/server/boundary/transport/origin-quiesce-barrier.ts',
  'src/server/boundary/transport/origin-recovery-probe.ts',
  `${SWARM}/coordinator-engine.ts`,
  `${SWARM}/index.ts`,
  `${SWARM}/root-provider-outage.ts`,
  `${SWARM}/run-stop-gate.ts`,
  `${SWARM}/seam-contracts.ts`,
  `${SWARM}/seam-counters-checkpoint.ts`,
  `${SWARM}/seam-kernel-port.ts`,
  `${SWARM}/seam-round-custody.ts`,
  `${SWARM}/seam-runtime-assembly.ts`,
  `${SWARM}/seam-runtime-bridge.ts`,
  `${SWARM}/seam-surface.ts`,
  `${SWARM}/swarm-worker-loop.ts`,
  `${SWARM}/worker-loop.ts`,
  `${SWARM}/worker-settlement-grace.ts`,
  'src/server/engine/live-adapters.ts',
  'src/server/engine/live-egress.ts',
  'src/server/engine/live-transcript-writer.ts',
  'src/server/engine/live-turn-attempt-support.ts',
  'src/server/engine/live-turn-call-ids.ts',
  'src/server/engine/live-turn-cooldown-wait.ts',
  'src/server/engine/live-turn-driver-deps.ts',
  'src/server/engine/live-turn-driver.ts',
  'src/server/engine/live-turn-peak-load-retry.ts',
  'src/server/engine/live-turn-timeouts.ts',
  'src/server/engine/live-turn-tool-surface.ts',
  'src/server/orchestration/run-fork-prewarm.ts',
  'src/server/orchestration/run-session-judged.ts',
  'src/server/orchestration/run-session.ts',
  'src/server/runtime/llm/llm-concurrency-governor.ts',
  'src/server/runtime/llm/model-pool.ts',
  'src/server/runtime/llm/model-settings.ts',
  'src/server/runtime/llm/pool-hard-failures.ts',
  'src/server/runtime/llm/provider-attempt-charge.ts',
  'src/server/runtime/llm/provider-circuit-config.ts',
  'src/server/runtime/llm/provider-circuit-failback.ts',
  'src/server/runtime/llm/provider-circuit-failure.ts',
  'src/server/runtime/llm/provider-circuit-record.ts',
  'src/server/runtime/llm/provider-circuit-session-pins.ts',
  'src/server/runtime/llm/provider-circuit-spillover.ts',
  'src/server/runtime/llm/provider-circuit.ts',
  'src/server/runtime/llm/provider-core-pool.ts',
  'src/server/runtime/llm/provider-failure-classifier.ts',
  'src/server/runtime/llm/provider-fetch-transport.ts',
  'src/server/runtime/llm/provider-stream-deadline.ts',
  'src/server/runtime/llm/provider-wire-fetch.ts',
  'src/server/runtime/llm/provider.ts',
  'src/server/runtime/llm/retry-backoff.ts',
  'src/server/verify/coding-prove/prove-host-core.ts',
  'src/server/verify/coding-prove/prove-realm-microtasks.ts',
  'src/server/verify/coding-prove/prove-round-origin-lease.ts',
  'src/server/verify/coding-prove/prove-round-runner.ts',
  'src/server/verify/coding-prove/prove-settlement-clock.ts',
  'src/server/verify/finding-sink.ts',
]

/** Ambient members by the global that owns them. */
const AMBIENT_MEMBERS: ReadonlyMap<string, string> = new Map([
  ['Date', 'now'],
  ['performance', 'now'],
  ['AbortSignal', 'timeout'],
])
const AMBIENT_TIMERS: ReadonlySet<string> = new Set(['setTimeout', 'setInterval'])
const TIMER_MODULE = /^(node:)?timers(\/promises)?$/

/** The ambient clock or timer `node` reads, else `null`; type positions (`ReturnType<typeof setTimeout>`) count too. */
export function ambientSourceOf(node: ts.Node): string | null {
  if (ts.isImportDeclaration(node) && ts.isStringLiteral(node.moduleSpecifier))
    return TIMER_MODULE.test(node.moduleSpecifier.text) ? node.moduleSpecifier.text : null
  if (ts.isPropertyAccessExpression(node)) {
    const owner = ts.isPropertyAccessExpression(node.expression)
      ? node.expression.name // `globalThis.performance.now`
      : node.expression
    const member = ts.isIdentifier(owner) ? AMBIENT_MEMBERS.get(owner.text) : undefined
    return member === node.name.text ? `${owner.getText()}.${member}` : null
  }
  if (ts.isIdentifier(node) && AMBIENT_TIMERS.has(node.text)) return node.text
  if (ts.isNewExpression(node) && node.expression.getText() === 'Date' && !node.arguments?.length)
    return 'new Date()'
  return null
}

function ambientReads(source: ts.SourceFile): string[] {
  const out: string[] = []
  const visit = (node: ts.Node): void => {
    const ambient = ambientSourceOf(node)
    if (ambient !== null) {
      const { line } = source.getLineAndCharacterOfPosition(node.getStart(source))
      out.push(`:${line + 1} reads the ambient ${ambient} (use the injected HostRuntime)`)
    }
    ts.forEachChild(node, visit)
  }
  visit(source)
  return out
}

const CLEAN = `// Date.now() and setTimeout() in prose are fine
export const stamp = (runtime: { wallNow(): number }) => new Date(runtime.wallNow()).toISOString()
`
const clean = Object.fromEntries(DST_SCOPE.map(rel => [rel, CLEAN]))
const [first, second, third, fourth, fifth, sixth, ...rest] = DST_SCOPE

export const invariant: RepoInvariant = {
  id: 'dst-scope-no-ambient',
  description: 'files migrated to HostRuntime read no ambient clock or timer',
  check: ctx =>
    DST_SCOPE.flatMap(rel =>
      ctx.exists(rel)
        ? ambientReads(ctx.sourceFile(rel)).map(read => `${rel}${read}`)
        : [`${rel} is in DST_SCOPE but does not exist: update the list with the move`],
    ),
  fixtures: {
    clean,
    violating: {
      [first!]: 'export const at = Date.now()\n',
      [second!]: 'export const at = globalThis.performance.now()\n',
      [third!]: 'export const arm = (f: () => void) => setTimeout(f, 1)\n',
      [fourth!]: 'export const signal = AbortSignal.timeout(1)\n',
      [fifth!]: "import { setTimeout as sleep } from 'node:timers/promises'\nexport { sleep }\n",
      [sixth!]: 'export const now = Date.now\n',
      ...Object.fromEntries(rest.map(rel => [rel, CLEAN])),
    },
  },
}

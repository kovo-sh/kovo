/**
 * The post-loop reviewer's sandbox shell (`pinned-repo-reviewer.ts`): its `bash` arguments, one command's run, and the
 * one host builtin its shell can reach, `kovo-graph` over the pinned intake commit. The builtin is served through the
 * workspace relay shim, so a plain call, a pipe and a loop share one path and the sandbox's own output spill.
 */
import type { HostRuntime } from '../core/fx/host-runtime.ts'
import type { RuntimeSandboxPort } from '../core/ports/kovo-scan-runtime.ts'
import { UNRECORDED_TURN0 } from '../observability/turn0-timeline.ts'
import { runKovoGraphBuiltin, stageCodeGraph } from '../engine/coding-swarm/code-graph-plane.ts'
import type { RunSharedPlane } from '../engine/coding-swarm/run-artifacts.ts'
import { awaitCodeGraphStage } from '../engine/coding-swarm/seam-surface.ts'
import {
  type CodingSwarmToolHandlers,
  renderSandboxResult,
  shellTimeoutMsOf,
  usageError,
} from '../engine/coding-swarm/tool-surface.ts'

/** The attorney `bash` call's parsed command line, or the tool-result text of a malformed call. */
export function attorneyCommandOf(rawArguments: string): { readonly command: string } | string {
  let command: unknown
  try {
    command = (JSON.parse(rawArguments) as { command?: unknown }).command
  } catch (err) {
    return `bash: malformed arguments (${(err as Error).message}); expected {"command": "<command line>"}`
  }
  if (typeof command !== 'string' || command === '')
    return 'bash: expected {"command": "<command line>"}'
  return { command }
}

/** One sandbox command started at `nowMs`; a sandbox fault is the tool result (never a throw). */
export async function runSandboxCommand(
  sandbox: RuntimeSandboxPort,
  command: string,
  nowMs: number,
): Promise<string> {
  try {
    const timeoutMs = shellTimeoutMsOf('default', undefined, nowMs)
    return renderSandboxResult(await sandbox.execBash({ command, timeoutMs }))
  } catch (err) {
    return `bash: sandbox error: ${err instanceof Error ? err.message : String(err)}`
  }
}

type Bump = (name: string, delta?: number) => void

/** The pass's code graph of one exported commit tree: seeded onto the reviewer's own plane, joined before teardown. */
export interface PinnedCodeGraph {
  /** Build the graph into `planeDir`; resolves once published, or fails open (`awaitCodeGraphStage`). */
  readonly seed: (planeDir: string, signal: AbortSignal) => Promise<void>
  /** Abort and join every build still running (never rejects); call before the plane or the tree is removed. */
  readonly drain: () => Promise<void>
}

/** `treeDir` is the exported pinned commit (`exportPinnedTree`): the graph's only input. */
export function createPinnedCodeGraph(
  treeDir: string,
  runtime: HostRuntime,
  bump: Bump,
): PinnedCodeGraph {
  const closing = new AbortController()
  const builds = new Set<Promise<void>>() // a failed plane preparation is retried, so it may seed again
  return {
    seed: async (planeDir, signal) => {
      const buildSignal = AbortSignal.any([signal, closing.signal])
      const build = stageCodeGraph(treeDir, planeDir, bump, buildSignal, UNRECORDED_TURN0)
      builds.add(build)
      void build.finally(() => builds.delete(build))
      await awaitCodeGraphStage(runtime, build, signal, bump)
    },
    drain: async () => {
      closing.abort(new Error('the review is closing'))
      await Promise.all([...builds])
    },
  }
}

const notServed = (name: string) =>
  usageError(`${name}: not served in this review; the only host builtin is kovo-graph (--help)`)

/** The reviewer's relay table: `kovo-graph` over its own plane; every other host builtin is refused (exit 2). */
export const attorneyBuiltinsOf = (plane: RunSharedPlane, bump: Bump): CodingSwarmToolHandlers => ({
  kovoRun: async () => notServed('kovo-run'),
  kovoBoard: () => notServed('kovo-board'),
  kovoGraph: (argv, stdin) => runKovoGraphBuiltin(plane, argv, stdin, bump),
  shell: async () => notServed('bash'), // the relay carries builtins only; commands run in `runSandboxCommand`
  counter: bump,
})

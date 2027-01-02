/**
 * The post-loop reviewer's shell (`pinned-repo-reviewer.ts`): its `bash` arguments, and one command's run over the pass's
 * warm read-only containers (`judged-attorney-sandbox.ts`), which mount `/repos` and the pass's own `/kovo-shared` plane.
 *
 * Its one host builtin is `kovo-graph` over the pinned intake commit, answered in this process:
 *   - a plain call needs no container;
 *   - inside a pipe, a chain or a loop it is the workspace relay's shim (`builtin-sandbox-relay.ts`), so the command runs
 *     once. The relay lives on the plane: the read-only mount lets a container connect to its socket, never replace it.
 * An output past the inline ceiling is kept by the host for its own lead, and put back when that lead names `/tmp`.
 */
import { existsSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { DEFAULT_SHELL_INLINE_BYTES } from '../core/budgets/run-safety-budgets-shell.ts'
import { runtimeConfigEnv } from '../core/config/index.ts'
import type { HostRuntime } from '../core/fx/host-runtime.ts'
import type { RuntimeSandboxExecOutcome } from '../core/ports/kovo-scan-runtime.ts'
import {
  mkdirShared,
  SHARED_FILE_MODE,
  writeFileAtomic,
} from '../core/scratch/shared-plane-files.ts'
import { UNRECORDED_TURN0 } from '../observability/turn0-timeline.ts'
import {
  openBuiltinSandboxRelay,
  RELAY_DIRNAME,
  type RelayDispatch,
} from '../engine/coding-swarm/builtin-sandbox-relay.ts'
import {
  CODING_SWARM_HOST_BUILTINS,
  parseCodingSwarmCommand,
} from '../engine/coding-swarm/builtin-command-parser.ts'
import { runKovoGraphBuiltin, stageCodeGraph } from '../engine/coding-swarm/code-graph-plane.ts'
import { KOVO_SDK_DOCS, KOVO_SDK_DTS_FILE } from '../engine/coding-swarm/kovo-run-render.ts'
import type { RunSharedPlane } from '../engine/coding-swarm/run-artifacts.ts'
import { awaitCodeGraphStage } from '../engine/coding-swarm/seam-surface.ts'
import {
  type CodingSwarmToolHandlers,
  dispatchCodingSwarmBuiltin,
  renderSandboxResult,
  shellTimeoutMsOf,
  usageError,
} from '../engine/coding-swarm/tool-surface.ts'
import type { WorkerShellPool } from '../engine/worker-shell-pool.ts'
import {
  prepareRunSharedDir,
  RUN_SHARED_SDK_DIRNAME,
  WORKER_SHARED_MOUNT_TARGET,
} from '../runtime/sandbox/worker-backend-mounts.ts'
import { renderSlimKovoSdkDts } from '../verify/coding-prove/kovo-sdk-dts.ts'
import {
  PROVE_SDK_DOCS_DIRNAME,
  renderProveSdkDocs,
} from '../verify/coding-prove/prove-sdk-docs.ts'
import {
  PRIOR_EXCHANGES_DIRNAME,
  type PriorExchangeBody,
} from '../verify/policy-corroboration/prior-exchange-bodies.ts'
import { assertNever } from '../../shared/run-status.ts'
import { createAttorneySandbox, type WipeFailure } from './judged-attorney-sandbox.ts'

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

/** The reviewer's builtin table: `kovo-graph` over its own plane; every other host builtin is refused (exit 2). */
const attorneyBuiltinsOf = (plane: RunSharedPlane, bump: Bump): CodingSwarmToolHandlers => ({
  kovoRun: async () => notServed('kovo-run'),
  kovoBoard: () => notServed('kovo-board'),
  kovoGraph: (argv, stdin) => runKovoGraphBuiltin(plane, argv, stdin, bump),
  shell: async () => notServed('bash'), // only builtins are dispatched here; commands run in the sandbox
  counter: bump,
})

/** A builtin run inside shell syntax, answered through the workspace relay by the same table as a plain call. */
const relayDispatchOf =
  (builtins: CodingSwarmToolHandlers): RelayDispatch =>
  async ({ builtin, argv, stdin }) => {
    const origin = { kind: 'relayed' } as const
    const r = await dispatchCodingSwarmBuiltin(builtin, [...argv], stdin, builtins, origin)
    return { outcome: 'relay_builtin', exitCode: r.exitCode, text: r.text }
  }

function publishFile(planeDir: string, file: string, text: string): void {
  const path = join(planeDir, file)
  mkdirShared(dirname(path))
  writeFileAtomic(path, text, SHARED_FILE_MODE)
}

/** The recorded bodies one case file names. A file is named by its content, so one another lead published is the same. */
function publishPriorBodies(planeDir: string, bodies: readonly PriorExchangeBody[]): void {
  for (const { name, text } of bodies) {
    const file = join(PRIOR_EXCHANGES_DIRNAME, name)
    if (!existsSync(join(planeDir, file))) publishFile(planeDir, file, text)
  }
}

/** The verifier's SDK vocabulary the prompt names. */
function publishPlane(planeDir: string): void {
  const publish = (file: string, text: string): void => publishFile(planeDir, file, text)
  for (const [file, render] of Object.entries(KOVO_SDK_DOCS))
    publish(join(RUN_SHARED_SDK_DIRNAME, file), render())
  publish(KOVO_SDK_DTS_FILE, renderSlimKovoSdkDts())
  for (const doc of renderProveSdkDocs())
    publish(join(PROVE_SDK_DOCS_DIRNAME, doc.file), doc.markdown)
}

type ShellRun =
  | { readonly kind: 'ran'; readonly result: RuntimeSandboxExecOutcome & { truncated: false } }
  | {
      readonly kind: 'spilled'
      readonly result: RuntimeSandboxExecOutcome & { truncated: true }
      readonly gz: Buffer
    }

/** One lead's shell: the text of each command's tool result (a sandbox fault is that text, never a throw). */
export type LeadShell = (command: string, signal: AbortSignal) => Promise<string>

export interface AttorneyShell {
  /**
   * Prepare the pass's plane (once; a failed preparation is retried), put the bodies the lead's case file names on it, and
   * open the lead's shell over it.
   */
  readonly open: (priorBodies: readonly PriorExchangeBody[]) => Promise<LeadShell>
  /** Join every running command, close the containers and the relay, then remove the plane. */
  readonly close: () => Promise<void>
}

export interface AttorneyShellInput {
  readonly pool: WorkerShellPool
  readonly runtime: HostRuntime
  readonly signal: AbortSignal
  readonly seedGraph: (planeDir: string, signal: AbortSignal) => Promise<void>
  readonly bump: Bump
  /** A container that could not be proven clean after a command, and is replaced. */
  readonly onWipeFailed: (failure: WipeFailure) => void
}

interface PreparedPlane {
  readonly plane: RunSharedPlane
  readonly builtins: CodingSwarmToolHandlers
  readonly remove: () => Promise<void>
}

export function createAttorneyShell(input: AttorneyShellInput): AttorneyShell {
  const { runtime, bump } = input
  const closing = new AbortController()
  const signalOfPass = AbortSignal.any([input.signal, closing.signal])
  const sandbox = createAttorneySandbox(input.pool, bump, input.onWipeFailed)
  let preparing: Promise<PreparedPlane> | null = null
  const preparePlane = async (): Promise<PreparedPlane> => {
    // No run scratch root: a fresh plane per pass, never the scan's (its wire index and worker scratch stay unseen).
    const dir = prepareRunSharedDir(runtimeConfigEnv())
    const plane = { hostDir: dir.sharedDir, mountedAt: WORKER_SHARED_MOUNT_TARGET }
    const builtins = attorneyBuiltinsOf(plane, bump)
    try {
      publishPlane(plane.hostDir)
      await input.seedGraph(plane.hostDir, signalOfPass)
      const relay = await openBuiltinSandboxRelay({
        scratchDir: plane.hostDir,
        mountedAt: plane.mountedAt,
        dispatch: relayDispatchOf(builtins),
        bump,
      })
      const remove = async (): Promise<void> => {
        await relay.close()
        dir.cleanup()
      }
      try {
        relay.rotateToken() // one token per pass: every lead reads the same pinned graph
      } catch (err) {
        await relay.close()
        throw err
      }
      return { plane, builtins, remove }
    } catch (err) {
      dir.cleanup()
      throw err
    }
  }

  const leadShellOf = ({ plane, builtins }: PreparedPlane): LeadShell => {
    /** This lead's outputs past the inline ceiling, gzipped: no other lead's container ever holds one. */
    const spills: { readonly path: string; readonly gz: Buffer }[] = []

    const runInSandbox = async (command: string, signal: AbortSignal): Promise<string> => {
      const names = (word: string): boolean => command.includes(word)
      const line = [...CODING_SWARM_HOST_BUILTINS].some(names)
        ? `export PATH=${WORKER_SHARED_MOUNT_TARGET}/${RELAY_DIRNAME}/bin:$PATH; ${command}`
        : command
      const timeoutMs = shellTimeoutMsOf('default', undefined, runtime.wallNow())
      const run = await sandbox.run(plane.hostDir, signal, async (box): Promise<ShellRun> => {
        if (names('/tmp')) for (const spill of spills) await box.put(spill.path, spill.gz)
        const result = await box.exec(line, timeoutMs)
        return result.truncated
          ? { kind: 'spilled', result, gz: await box.get(result.outputPath) }
          : { kind: 'ran', result }
      })
      switch (run.kind) {
        case 'ran':
          return renderSandboxResult(run.result)
        case 'spilled': {
          const path = `/tmp/output-${spills.length + 1}.txt`
          spills.push({ path, gz: run.gz })
          return renderSandboxResult({ ...run.result, outputPath: path })
        }
        default:
          return assertNever(run, 'attorney shell run')
      }
    }

    return async (command, signal) => {
      try {
        const parsed = parseCodingSwarmCommand(command, undefined, 'execute')
        switch (parsed.kind) {
          case 'error':
            return parsed.message
          case 'builtin': {
            const { builtin, argv, stdin } = parsed
            const origin = { kind: 'relayed' } as const
            const r = await dispatchCodingSwarmBuiltin(builtin, [...argv], stdin, builtins, origin)
            // An answer past the inline ceiling spills like any command's output.
            return Buffer.byteLength(r.text) <= DEFAULT_SHELL_INLINE_BYTES
              ? r.text
              : await runInSandbox(command, signal)
          }
          case 'relay':
          case 'shell':
            return await runInSandbox(command, signal)
          default:
            return assertNever(parsed, 'attorney command')
        }
      } catch (err) {
        return `bash: sandbox error: ${err instanceof Error ? err.message : String(err)}`
      }
    }
  }

  return {
    async open(priorBodies) {
      signalOfPass.throwIfAborted()
      preparing ??= preparePlane().catch((err: unknown) => {
        preparing = null
        throw err
      })
      const prepared = await preparing
      signalOfPass.throwIfAborted() // a closing pass is removing its plane
      publishPriorBodies(prepared.plane.hostDir, priorBodies)
      return leadShellOf(prepared)
    },
    async close() {
      closing.abort(new Error('the review is closing'))
      try {
        await sandbox.close()
      } finally {
        const [prepared] = await Promise.allSettled([preparing])
        if (prepared.status === 'fulfilled') await prepared.value?.remove()
      }
    },
  }
}

/**
 * The post-loop reviewer's shell (`pinned-repo-reviewer.ts`): its `bash` arguments, and one command's run over the pass's
 * warm read-only containers (`judged-attorney-sandbox.ts`), which mount `/repos` and the pass's own `/kovo-shared` plane.
 *
 * Its one host builtin is `kovo-graph` over the pinned intake commit, answered in this process:
 *   - a plain call needs no container;
 *   - inside a pipe, a chain or a loop it is a `/kovo-shared/bin` shim that looks its answer up in the container's
 *     `/tmp`. A query without one is noted there; once the command ended the host answers what it noted and runs the
 *     command again. The sandbox is offline and wiped, so a rerun repeats nothing but the reading.
 * An output past the inline ceiling is kept by the host for its own lead, and put back when that lead names `/tmp`.
 */
import { createHash } from 'node:crypto'
import { dirname, join } from 'node:path'
import { gunzipSync, gzipSync } from 'node:zlib'
import {
  DEFAULT_SHELL_INLINE_BYTES,
  MAX_SHELL_SPILL_BYTES,
  MAX_SHELL_TIMEOUT_MS,
  MIN_SHELL_TIMEOUT_MS,
} from '../core/budgets/run-safety-budgets-shell.ts'
import { runtimeConfigEnv } from '../core/config/index.ts'
import type { HostRuntime } from '../core/fx/host-runtime.ts'
import type { RuntimeSandboxExecOutcome } from '../core/ports/kovo-scan-runtime.ts'
import {
  mkdirShared,
  SHARED_DIR_MODE,
  SHARED_FILE_MODE,
  writeFileAtomic,
} from '../core/scratch/shared-plane-files.ts'
import { UNRECORDED_TURN0 } from '../observability/turn0-timeline.ts'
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
import { assertNever } from '../../shared/run-status.ts'
import { createAttorneySandbox, type LeasedSandbox } from './judged-attorney-sandbox.ts'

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

const SHIM_DIRNAME = 'bin'
/** Where the shim finds its answers and notes its queries (its `KOVO_GRAPH_DIR`), in the container's own `/tmp`. */
const GRAPH_DIR = '/tmp/.kovo-graph'

/**
 * `kovo-graph` inside the container. A query is `argc`, its arguments (each ending in NUL) and, for `symbols -`, stdin;
 * its key is their SHA-256. An answer is one `<key> <exit code> <base64 text>` line of `answers`.
 */
const GRAPH_SHIM = `#!/bin/bash
ask=$(mktemp "$KOVO_GRAPH_DIR/query.XXXXXX") || exit 1
{
  printf '%s\\0' "$#" "$@"
  for arg in "$@"; do [ "$arg" = - ] && { cat; break; }; done
} > "$ask"
key=$(sha256sum < "$ask")
key=\${key%% *}
if answer=$(grep -m1 "^$key " "$KOVO_GRAPH_DIR/answers"); then
  rm -f "$ask"
  read -r _ code _ <<< "$answer"
  printf %s "\${answer##* }" | base64 -d
  exit "$code"
fi
mv "$ask" "$KOVO_GRAPH_DIR/asked.$key"
`
const refusalShimOf = (name: string): string =>
  `#!/bin/bash\nprintf '%s\\n' '${notServed(name).text}'\nexit 2\n`

/** The verifier's SDK vocabulary the prompt names, and the builtin shims. */
function publishPlane(planeDir: string): void {
  const publish = (file: string, text: string, mode: number): void => {
    const path = join(planeDir, file)
    mkdirShared(dirname(path))
    writeFileAtomic(path, text, mode)
  }
  for (const [file, render] of Object.entries(KOVO_SDK_DOCS))
    publish(join(RUN_SHARED_SDK_DIRNAME, file), render(), SHARED_FILE_MODE)
  publish(KOVO_SDK_DTS_FILE, renderSlimKovoSdkDts(), SHARED_FILE_MODE)
  for (const doc of renderProveSdkDocs())
    publish(join(PROVE_SDK_DOCS_DIRNAME, doc.file), doc.markdown, SHARED_FILE_MODE)
  for (const name of CODING_SWARM_HOST_BUILTINS) {
    const shim = name === 'kovo-graph' ? GRAPH_SHIM : refusalShimOf(name)
    publish(join(SHIM_DIRNAME, name), shim, SHARED_DIR_MODE) // executable, writable by the host alone
  }
}

/** Every query the shims noted in this container, as `[key, argv, stdin]`. */
async function notedQueriesOf(box: LeasedSandbox) {
  const noted = `${GRAPH_DIR}/noted`
  const collect =
    `mkdir -p ${GRAPH_DIR} && cd ${GRAPH_DIR} && ` +
    'for f in asked.*; do if [ -f "$f" ]; then base64 -w0 "$f"; echo; fi; done > noted'
  const r = await box.exec(collect, MAX_SHELL_TIMEOUT_MS)
  if (r.exitCode !== 0) throw new Error(`kovo-graph queries unreadable (exit ${r.exitCode})`)
  const limit = { maxOutputLength: MAX_SHELL_SPILL_BYTES }
  const lines = gunzipSync(await box.get(noted), limit)
    .toString('latin1')
    .split('\n')
  return lines.filter(Boolean).map(line => {
    const query = Buffer.from(line, 'base64')
    const [argc, ...words] = query.toString('utf8').split('\0')
    const argv = words.slice(0, Number(argc))
    const stdin = words.slice(Number(argc)).join('\0')
    return { key: createHash('sha256').update(query).digest('hex'), argv, stdin }
  })
}

type ShellRun =
  | { readonly kind: 'queried'; readonly queries: Awaited<ReturnType<typeof notedQueriesOf>> }
  | { readonly kind: 'ran'; readonly result: RuntimeSandboxExecOutcome & { truncated: false } }
  | {
      readonly kind: 'spilled'
      readonly result: RuntimeSandboxExecOutcome & { truncated: true }
      readonly gz: Buffer
    }

/** One lead's shell: the text of each command's tool result (a sandbox fault is that text, never a throw). */
export type LeadShell = (command: string, signal: AbortSignal) => Promise<string>

export interface AttorneyShell {
  /** Prepare the pass's plane (once; a failed preparation is retried) and open one lead's shell over it. */
  readonly open: () => Promise<LeadShell>
  /** Join every running command, close the containers, then remove the plane. */
  readonly close: () => Promise<void>
}

export interface AttorneyShellInput {
  readonly pool: WorkerShellPool
  readonly runtime: HostRuntime
  readonly signal: AbortSignal
  readonly seedGraph: (planeDir: string, signal: AbortSignal) => Promise<void>
  readonly bump: Bump
}

export function createAttorneyShell(input: AttorneyShellInput): AttorneyShell {
  const { runtime, bump } = input
  const closing = new AbortController()
  const signalOfPass = AbortSignal.any([input.signal, closing.signal])
  const sandbox = createAttorneySandbox(input.pool, bump)
  let preparing: Promise<{ readonly plane: RunSharedPlane; readonly remove: () => void }> | null =
    null
  const preparePlane = async () => {
    // No run scratch root: a fresh plane per pass, never the scan's (its wire index and worker scratch stay unseen).
    const dir = prepareRunSharedDir(runtimeConfigEnv())
    try {
      publishPlane(dir.sharedDir)
      await input.seedGraph(dir.sharedDir, signalOfPass)
    } catch (err) {
      dir.cleanup()
      throw err
    }
    const plane = { hostDir: dir.sharedDir, mountedAt: WORKER_SHARED_MOUNT_TARGET }
    return { plane, remove: dir.cleanup }
  }

  const leadShellOf = (plane: RunSharedPlane): LeadShell => {
    const builtins = attorneyBuiltinsOf(plane, bump)
    /** This lead's outputs past the inline ceiling, gzipped: no other lead's container ever holds one. */
    const spills: { readonly path: string; readonly gz: Buffer }[] = []

    const runInSandbox = async (command: string, signal: AbortSignal): Promise<string> => {
      const names = (word: string): boolean => command.includes(word)
      const line = [...CODING_SWARM_HOST_BUILTINS].some(names)
        ? `export KOVO_GRAPH_DIR=${GRAPH_DIR} PATH=${WORKER_SHARED_MOUNT_TARGET}/${SHIM_DIRNAME}:$PATH; ${command}`
        : command
      const asksGraph = names('kovo-graph')
      const answers = new Map<string, string>()
      const runOnce = (timeoutMs: number): Promise<ShellRun> =>
        sandbox.run(plane.hostDir, signal, async box => {
          if (names('/tmp')) for (const spill of spills) await box.put(spill.path, spill.gz)
          if (asksGraph)
            await box.put(`${GRAPH_DIR}/answers`, gzipSync([...answers.values()].join('')))
          const result = await box.exec(line, timeoutMs)
          if (asksGraph) {
            const queries = await notedQueriesOf(box)
            if (queries.length > 0) return { kind: 'queried', queries }
          }
          return result.truncated
            ? { kind: 'spilled', result, gz: await box.get(result.outputPath) }
            : { kind: 'ran', result }
        })
      // A command that asks something new on every run ends at the registered shell ceiling.
      const endMs = runtime.wallNow() + MAX_SHELL_TIMEOUT_MS
      for (;;) {
        const nowMs = runtime.wallNow()
        if (endMs - nowMs < MIN_SHELL_TIMEOUT_MS)
          return 'bash: [timed out] the kovo-graph queries of this command were not all answered in time'
        const timeoutMs = Math.min(shellTimeoutMsOf('default', undefined, nowMs), endMs - nowMs)
        const run = await runOnce(timeoutMs)
        switch (run.kind) {
          case 'queried':
            for (const { key, argv, stdin } of run.queries) {
              const r = await askGraph(argv, stdin === '' ? undefined : stdin)
              const text = r.text === '' || r.text.endsWith('\n') ? r.text : `${r.text}\n`
              answers.set(key, `${key} ${r.exitCode} ${Buffer.from(text).toString('base64')}\n`)
            }
            break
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
    }
    const askGraph = (argv: readonly string[], stdin: string | undefined) =>
      dispatchCodingSwarmBuiltin('kovo-graph', [...argv], stdin, builtins, { kind: 'relayed' })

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
    async open() {
      signalOfPass.throwIfAborted()
      preparing ??= preparePlane().catch((err: unknown) => {
        preparing = null
        throw err
      })
      return leadShellOf((await preparing).plane)
    },
    async close() {
      closing.abort(new Error('the review is closing'))
      try {
        await sandbox.close()
      } finally {
        const [prepared] = await Promise.allSettled([preparing])
        if (prepared.status === 'fulfilled') prepared.value?.remove()
      }
    },
  }
}

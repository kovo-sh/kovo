/**
 * The real container engine as the fork mount tests use it (test helper, `lab-fork-*-docker.test.ts`): every `run` is
 * checked against the SANDBOX-RULE, and {@link copyRig} freezes the one mount of a live app and counts the helpers of the
 * root reader's tar stream.
 *
 * Gate: the cases run only with `KOVO_REQUIRE_DOCKER_TESTS=1`, where a missing daemon or image fails them. Every
 * container runs non-root, `--cap-drop ALL`, `no-new-privileges`, on `--network none`; every volume carries the run label
 * and `t.after` reaps whatever is left.
 */
import assert from 'node:assert/strict'
import { execFile } from 'node:child_process'
import { subscribe, unsubscribe } from 'node:diagnostics_channel'
import { mkdirSync, mkdtempSync, rmSync } from 'node:fs'
import { homedir } from 'node:os'
import { join } from 'node:path'
import type { TestContext } from 'node:test'
import { promisify } from 'node:util'
import { LAB_PROXY_IMAGE_DEFAULT, listDockerSqliteFiles } from '../../src/server/lab-proxy.ts'
import type { DockerRunner } from '../../src/server/lab-proxy.ts'
import { ContainerSupervisor } from '../../src/server/lab-runner.ts'
import { EngineArgvExitError } from '../../src/server/runtime/lab/engine-argv-exit-error.ts'
import type { AttachMount } from '../../src/server/runtime/lab/lab-attach-fork-launch.ts'
import { LabForkMountCache } from '../../src/server/runtime/lab/lab-fork-mount-cache.ts'
import { closeStack } from '../../src/server/runtime/lab/lab-fork-stack-closure.ts'
import {
  copyStackSource,
  planStackMounts,
} from '../../src/server/runtime/lab/lab-fork-stack-mounts.ts'
import type { StackSourceCopy } from '../../src/server/runtime/lab/lab-fork-stack-mounts.ts'
import { assertSandboxRuleArgv } from '../../src/server/runtime/lab/sandbox-rule.ts'
import { HERMETIC_READS } from './hermetic-db-reads.ts'
import { strangerOwned } from './owner-labels.ts'

const execFileAsync = promisify(execFile)
const REQUIRE_DOCKER = process.env.KOVO_REQUIRE_DOCKER_TESTS === '1'

/** Why `image` cannot run here (no daemon, or the image is not cached), or `null` when it can. */
async function gapOf(image: string): Promise<string | null> {
  try {
    await execFileAsync('docker', ['info', '--format', '{{json .ServerVersion}}'], {
      timeout: 10_000,
    })
  } catch (err) {
    return `no docker daemon (${(err as Error).message.split('\n')[0]})`
  }
  try {
    await execFileAsync('docker', ['image', 'inspect', image], { timeout: 10_000 })
    return null
  } catch {
    return `${image} not cached locally (never pulled here)`
  }
}

export function scratchDir(t: TestContext, prefix: string): string {
  const root = join(homedir(), '.cache', 'kovo', 'tmp')
  mkdirSync(root, { recursive: true })
  const dir = mkdtempSync(join(root, prefix))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

export const raw = async (args: readonly string[], signal?: AbortSignal): Promise<string> =>
  (await execFileAsync('docker', [...args], { signal, maxBuffer: 64 * 1024 * 1024 })).stdout

export const docker: DockerRunner = async (args, signal, role) => {
  assertSandboxRuleArgv(args, role ?? 'lab')
  return raw(args, signal)
}

/** The `--mount` value that gives a live container `mount`. */
export const mountArg = (mount: AttachMount): string => {
  const source = mount.kind === 'volume' ? mount.name : mount.source
  const access = mount.readOnly ? ',readonly' : ''
  return `type=${mount.kind},source=${source},target=${mount.target}${access}`
}

/** Runs independent probes at once; a failure surfaces only after every container exited, so the volume reap never races one. */
export async function together(...probes: readonly (() => Promise<void>)[]): Promise<void> {
  const settled = await Promise.allSettled(probes.map(probe => probe()))
  const failed = settled.find(result => result.status === 'rejected')
  if (failed) throw failed.reason
}

const gap = REQUIRE_DOCKER ? await gapOf(LAB_PROXY_IMAGE_DEFAULT) : null
/** The `skip` of a case that needs the engine and the proxy image. */
export const ENGINE_SKIP = REQUIRE_DOCKER
  ? false
  : 'live Docker contract: set KOVO_REQUIRE_DOCKER_TESTS=1 to run'
export const requireEngine = (): void =>
  assert.equal(gap, null, `KOVO_REQUIRE_DOCKER_TESTS=1 but ${gap}`)

/** A directory of the image that is `0:0` `0700` and holds a `0600` file: a volume mounted there is seeded with both. */
export const ROOT_ONLY_DIR = '/var/cache/ldconfig'
const HARDENED = [
  ...['--rm', '--pull=never', '--network', 'none', '--cap-drop', 'ALL', '--read-only'],
  ...['--security-opt', 'no-new-privileges', '--log-driver', 'none'],
]

/** `docker`, failing as the lab's own engine runner does: with the exit status and stderr of the command. */
const engineCli: DockerRunner = async (args, signal, role) => {
  try {
    return await docker(args, signal, role)
  } catch (err) {
    const { code, stderr } = err as { readonly code?: unknown; readonly stderr?: string }
    if (typeof code !== 'number') throw err
    throw new EngineArgvExitError(`docker ${args[0]}: ${stderr}`, code, (stderr ?? '').trim())
  }
}

/** Who the clones of an app that runs as root run as. */
export const OWNER = '65532:65532'

/** One run's real engine, copying the one mount of a live app that runs as root, or as `OWNER`. */
export function copyRig(t: TestContext) {
  // The test's own: a case that a loaded host starves then ends as a timeout, which the gate settles on another host.
  const { signal } = t
  const runId = `kfro-${process.pid}-${Date.now().toString(36)}`
  const label = `dev.kovo.run=${runId}`
  const apps: string[] = []
  t.after(async () => {
    if (apps.length > 0) await raw(['rm', '--force', ...apps])
    const left = await raw(['volume', 'ls', '--quiet', '--filter', `label=${label}`])
    const volumes = left.split('\n').filter(Boolean)
    if (volumes.length > 0) await raw(['volume', 'rm', '--force', ...volumes])
  })
  // The `run`s of the tar stream alone: every other one goes through this file's own `docker`.
  let streamed = 0
  let onStream = (): void => undefined
  const count = (message: unknown): void => {
    if ((message as { readonly verb: string }).verb !== 'run') return
    streamed += 1
    onStream()
  }
  subscribe('lab.sandbox_rule.allowlist_checked', count)
  t.after(() => unsubscribe('lab.sandbox_rule.allowlist_checked', count))
  const stateDir = scratchDir(t, 'kfro-state-')
  const supervisor = new ContainerSupervisor({ docker, stateDir, env: {} })
  const io = { docker: engineCli, supervisor }
  return {
    ...{ label, signal },
    streamed: () => streamed,
    onStream: (then: () => void) => void (onStream = then),
    sh: async (mount: string, script: string, user = OWNER) => {
      const argv = ['run', ...HARDENED, '--user', user, '--label', label, '--mount', mount]
      return (await docker([...argv, LAB_PROXY_IMAGE_DEFAULT, 'sh', '-c', script], signal)).trim()
    },
    volume: async (name: string, ...options: string[]): Promise<AttachMount> => {
      await raw([
        'volume',
        'create',
        ...strangerOwned,
        '--label',
        label,
        ...options,
        `${name}-${runId}`,
      ])
      return { kind: 'volume', name: `${name}-${runId}`, target: ROOT_ONLY_DIR, readOnly: false }
    },
    copy: async (live: AttachMount, primary: 'root' | 'non_root', within = signal) => {
      const name = `kovo-lab-holder-${runId}-${apps.length}`
      apps.push(name)
      const run = ['run', '--detach', ...strangerOwned, '--name', name, '--pull=never']
      const hardened = ['--cap-drop', 'ALL', '--security-opt', 'no-new-privileges', '--user', OWNER]
      const holding = [
        '--network',
        'none',
        '--mount',
        mountArg(live),
        LAB_PROXY_IMAGE_DEFAULT,
        'sleep',
        '600',
      ]
      const id = (await raw([...run, ...hardened, ...holding])).trim()
      const exec = {
        run: (argv: readonly string[]) => raw(argv, signal),
        listSqliteFiles: listDockerSqliteFiles,
        readSession: HERMETIC_READS,
      }
      const closure = await closeStack(exec, {
        ...{ runId, primary: { name, id }, hostOwnedMounts: [], signal },
        ...{ serverIds: new Set<string>(), externalBridgePeerIds: new Set<string>() },
        mountCache: new LabForkMountCache(),
      })
      if (closure.kind === 'unsettled') assert.fail(`${closure.fault}: ${closure.detail}`)
      const { stack } = closure
      const [app = assert.fail('no app')] = stack.members
      // Who it runs as is the plan's to be told: no test container runs as root for it.
      const user = primary === 'root' ? { uid: 0, gid: 0 } : { uid: 65532, gid: 65532 }
      const plan = await planStackMounts(exec, { stack, users: new Map([[app.id, user]]), signal })
      if (plan.kind === 'refused') return plan
      const [source] = plan.sources.values()
      assert.ok(source !== undefined && source.kind !== 'writer_free_ro')
      const input = { runId, helperImage: LAB_PROXY_IMAGE_DEFAULT, signal: within }
      return copyStackSource(io, input, source, [])
    },
    containers: async () => (await raw(['ps', '-aq', '--filter', `label=${label}`])).trim(),
  }
}

/** The `S_0` volume of a copy that was made. */
export function copiedTo(copy: StackSourceCopy): string {
  assert.ok(copy.kind === 'copied', JSON.stringify(copy))
  return copy.s0Volume
}

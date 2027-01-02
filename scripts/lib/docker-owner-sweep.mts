/**
 * Removes what a gone process left on a container engine: every container and network, and every volume of a test, whose
 * owner labels name a process of this host that no longer runs. A Docker suite that is stopped midway runs no clean-up of its own, and the
 * engine has address space for about 30 networks only.
 *
 * Facts, never guesses: the owner's pid, its pid namespace and its start time, judged as the lab supervisor judges them
 * (`classifyOwnerLiveness`). No age, no name, no count. Spared: a living owner's things, those of another pid namespace
 * (its pids say nothing here), and whatever carries no owner label. `ContainerSupervisor.recoverAll` cannot stand in: it
 * works by lab run, goes by age for networks and volumes, and takes a lab container without an owner for an orphan.
 *
 * A volume with Kovo's own owner labels is left: it may hold the data of somebody's lab, and it takes no address space.
 * A network that something still uses is left: a living process may own the user. Two sweeps may run at once.
 *
 *   node scripts/lib/docker-owner-sweep.mts [--pids "<pid> ..."] <docker|podman>...
 *
 * `--pids`: only what one of these processes owned, for a caller beside which others still need what a gone process left.
 *
 * One line per engine that held something of a gone owner. Exit: 0 swept, 1 an engine could not be asked, 2 usage.
 */
import { execFile } from 'node:child_process'
import { resolve } from 'node:path'
import { pathToFileURL } from 'node:url'
import { parseArgs, promisify } from 'node:util'
import type { DockerRunner } from '../../src/server/lab-proxy.ts'
import {
  LAB_OWNER_PID_LABEL,
  LAB_OWNER_PID_NS_LABEL,
  LAB_OWNER_START_TIME_LABEL,
} from '../../src/server/runtime/sandbox/container-supervisor-contract.ts'
import {
  isMissingDockerObjectError,
  removeDockerArtifact,
} from '../../src/server/runtime/sandbox/container-supervisor-proxy-denial.ts'
import { labContainerRmArgs } from '../../src/server/runtime/sandbox/sandbox-exit-hooks.ts'
import {
  classifyOwnerLiveness,
  currentPidNamespace,
  isOwnerPidAlive,
  type OwnerLiveness,
  parseOwnerPid,
} from '../../src/server/runtime/sandbox/worker-backend-owner.ts'
import {
  WORKER_OWNER_PID_LABEL,
  WORKER_OWNER_PID_NS_LABEL,
  WORKER_OWNER_START_TIME_LABEL,
} from '../../src/server/runtime/sandbox/worker-backend-types.ts'
import { pidStartTime } from './file-lock.mts'

/** The label keys of the three facts that name an owner process. */
interface OwnerKeys {
  readonly pid: string
  readonly pidNs: string
  readonly startTime: string
}
/** The keys Kovo's own lab supervisor writes. */
export const KOVO_OWNER: OwnerKeys = {
  pid: LAB_OWNER_PID_LABEL,
  pidNs: LAB_OWNER_PID_NS_LABEL,
  startTime: LAB_OWNER_START_TIME_LABEL,
}
/** The same facts on a test's own app: Kovo takes whatever carries a `dev.kovo.*` label for its own (`isKovoLabelled`). */
export const STRANGER_OWNER: OwnerKeys = {
  pid: 'kovo-test.owner-pid',
  pidNs: 'kovo-test.owner-pid-ns',
  startTime: 'kovo-test.owner-start-time',
}
/** The keys a scan's worker container carries. Scans label no network and no volume with them. */
export const SCAN_WORKER_OWNER: OwnerKeys = {
  pid: WORKER_OWNER_PID_LABEL,
  pidNs: WORKER_OWNER_PID_NS_LABEL,
  startTime: WORKER_OWNER_START_TIME_LABEL,
}

/** The labels that name this process as the owner. A fact this host cannot read is left out, and the thing is never swept. */
export function ownerLabels(keys: OwnerKeys): Record<string, string> {
  const [pidNs, startTime] = [currentPidNamespace(), pidStartTime(process.pid)]
  return {
    [keys.pid]: String(process.pid),
    ...(pidNs === null ? {} : { [keys.pidNs]: pidNs }),
    ...(startTime === null ? {} : { [keys.startTime]: startTime }),
  }
}

/** What the sweep asks of the host it runs on. */
export interface OwnerHost {
  readonly currentPidNs: string | null
  readonly isPidAlive: (pid: number) => boolean
  readonly readPidStartTime: (pid: number) => string | null
}
const thisHost = (): OwnerHost => ({
  currentPidNs: currentPidNamespace(),
  isPidAlive: isOwnerPidAlive,
  readPidStartTime: pidStartTime,
})

const OWNERS = [KOVO_OWNER, STRANGER_OWNER, SCAN_WORKER_OWNER]

/** Containers first: they hold the networks and volumes. `of`: whose things of the kind are looked at. */
const KINDS = [
  {
    ...{ kind: 'container', list: ['--all', '--no-trunc'], labels: '.Config.Labels' },
    of: OWNERS,
    remove: (id: string) => labContainerRmArgs(id),
  },
  {
    ...{ kind: 'network', list: ['--no-trunc'], labels: '.Labels' },
    of: [KOVO_OWNER, STRANGER_OWNER],
    remove: (id: string) => ['network', 'rm', id],
  },
  {
    ...{ kind: 'volume', list: [], labels: '.Labels' },
    of: [STRANGER_OWNER],
    remove: (id: string) => ['volume', 'rm', id],
  },
] as const

const ENGINE_CALL_MS = 30_000

export interface OwnerSweep {
  /** `<kind> <id>` of what this sweep removed, and of what the engine would not remove. */
  readonly removed: readonly string[]
  readonly kept: readonly string[]
}

/**
 * One sweep of `docker`'s engine. Throws when the engine cannot list or describe its things. `only`: nothing is removed
 * that none of these processes owned; null: no such limit.
 */
export async function sweepGoneOwners(
  docker: DockerRunner,
  host: OwnerHost,
  only: ReadonlySet<number> | null = null,
): Promise<OwnerSweep> {
  const [removed, kept]: [string[], string[]] = [[], []]
  const ask = (args: string[]): Promise<string> => docker(args, AbortSignal.timeout(ENGINE_CALL_MS))
  for (const { kind, list, labels, of, remove } of KINDS) {
    const ids = new Set<string>()
    for (const { pid } of of)
      for (const id of (
        await ask([kind, 'ls', ...list, '--quiet', '--filter', `label=${pid}`])
      ).split('\n'))
        if (id.trim() !== '') ids.add(id.trim())
    const fields = OWNERS.flatMap(({ pid, pidNs, startTime }) => [pid, pidNs, startTime])
    const format = fields.map(key => `{{index ${labels} "${key}"}}`).join('\t')
    for (const id of ids) {
      let facts: string[]
      try {
        facts = (await ask([kind, 'inspect', '--format', format, id])).split('\t')
      } catch (err) {
        if (isMissingDockerObjectError(err)) continue // its owner, or another sweep, removed it meanwhile
        throw err
      }
      const isOwn = (pid: number | null) => pid !== null && only?.has(pid) === true
      if (only !== null && !OWNERS.some((_, at) => isOwn(parseOwnerPid(facts[at * 3])))) continue
      const verdicts = OWNERS.flatMap((_, at): OwnerLiveness[] => {
        const pid = parseOwnerPid(facts[at * 3])
        if (pid === null) return []
        const [pidNs = '', startTime = ''] = facts.slice(at * 3 + 1)
        return [classifyOwnerLiveness({ pid, pidNs, startTime }, host)]
      })
      // A fork of a test's app carries both sets: one owner that may live is enough to keep it.
      if (verdicts.length === 0 || verdicts.some(verdict => verdict !== 'dead')) continue
      // `rm --force` alone gives a running container the stop grace (Podman: 10 s, 11 s measured) while every suite of the
      // host waits for this sweep: 53 of them took nine minutes on 2027-01-02. A failed stop never blocks the `rm`.
      if (kind === 'container') await ask([kind, 'stop', '--time', '0', id]).catch(() => '')
      switch (await removeDockerArtifact(docker, remove(id), new Set())) {
        case 'removed':
          removed.push(`${kind} ${id}`)
          break
        case 'retained':
          kept.push(`${kind} ${id}`)
          break
        case 'absent':
          break
      }
    }
  }
  return { removed, kept }
}

async function main(argv: readonly string[]): Promise<number> {
  const { values, positionals: engines } = parseArgs({
    args: [...argv],
    options: { pids: { type: 'string' } },
    allowPositionals: true,
  })
  const pids = values.pids?.split(' ').filter(Boolean)
  const badPid = pids?.some(pid => parseOwnerPid(pid) === null) ?? false
  const badEngine = engines.some(name => name !== 'docker' && name !== 'podman')
  if (engines.length === 0 || badEngine || badPid) {
    process.stderr.write('usage: docker-owner-sweep.mts [--pids "<pid> ..."] <docker|podman>...\n')
    return 2
  }
  const only = pids === undefined ? null : new Set(pids.map(Number))
  let code = 0
  for (const engine of engines) {
    const run: DockerRunner = async (args, signal) =>
      (await promisify(execFile)(engine, args, { signal, maxBuffer: Infinity })).stdout
    try {
      const { removed, kept } = await sweepGoneOwners(run, thisHost(), only)
      if (removed.length + kept.length > 0)
        process.stderr.write(
          `docker-owner-sweep: ${engine}: removed ${removed.join(', ') || 'nothing'}` +
            `${kept.length > 0 ? `; still in use: ${kept.join(', ')}` : ''}\n`,
        )
    } catch (err) {
      process.stderr.write(`docker-owner-sweep: ${engine}: ${(err as Error).message.trim()}\n`)
      code = 1
    }
  }
  return code
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href)
  process.exitCode = await main(process.argv.slice(2))

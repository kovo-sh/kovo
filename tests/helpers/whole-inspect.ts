/**
 * What every container engine answers of a container and a scripted one leaves out (test helper, no Docker): its run state,
 * network mode, network ids, host name and whether each mount is writable. A fork reads a whole stack at once and takes
 * no document for less, so {@link inspectingWhole} completes a script's documents, lists the containers it only ever
 * resolves by port, answers an inspect of several containers from its answers for each, and runs on this host.
 * {@link freezableEngine} also pauses and resumes containers, as an `S_0` freeze asks for.
 */
import { createHash } from 'node:crypto'
import { hostname, tmpdir } from 'node:os'
import type { DockerRunner } from '../../src/server/lab-proxy.ts'
import type { LabCgroupResolution } from '../../src/server/runtime/lab/lab-cgroup-resolver.ts'
import type { ContainerHost } from '../../src/server/runtime/lab/lab-container-processes.ts'

type Doc = Record<string, unknown>
const asDoc = (value: unknown): Doc =>
  value !== null && typeof value === 'object' && !Array.isArray(value) ? (value as Doc) : {}

const RUN = {
  ...{ Running: true, Restarting: false, Pid: 4242 },
  ...{ StartedAt: '2026-01-01T00:00:00Z', FinishedAt: '0001-01-01T00:00:00Z' },
}

/** `doc` with everything it leaves out; what it says stays. */
export function wholeInspect(raw: unknown, paused = false): Doc {
  const doc = asDoc(raw)
  const settings = asDoc(doc.NetworkSettings)
  const networks = Object.entries(asDoc(settings.Networks))
  const id = typeof doc.Id === 'string' ? doc.Id : ''
  return {
    ...doc,
    State: { ...RUN, Paused: paused, ...asDoc(doc.State), ...(paused ? { Paused: true } : {}) },
    Config: { Hostname: id.slice(0, 12), ...asDoc(doc.Config) },
    HostConfig: { NetworkMode: networks[0]?.[0] ?? 'none', ...asDoc(doc.HostConfig) },
    Mounts: Array.isArray(doc.Mounts)
      ? doc.Mounts.map(mount => ({ RW: true, ...asDoc(mount) }))
      : doc.Mounts,
    NetworkSettings: {
      ...settings,
      Networks: Object.fromEntries(
        networks.map(([name, ep]) => [name, { NetworkID: `net-${name}`, ...asDoc(ep) }]),
      ),
    },
  }
}

const BATCH = ['inspect', '--type', 'container']
const WHOLE = [...BATCH, '--format', '{{json .}}']
const isListing = (argv: readonly string[]): boolean =>
  argv.join(' ') === 'ps --all --quiet --no-trunc'
const isBatch = (argv: readonly string[]): boolean =>
  argv[0] === 'inspect' && argv[2] === 'container' && argv.length > 3 && argv[3] !== '--format'

/** `inner` as an engine that answers every container whole; `isPaused` says which one a freeze holds. */
export function inspectingWhole(
  inner: DockerRunner,
  isPaused: (id: string) => boolean = () => false,
): DockerRunner {
  /** Containers the script resolves an origin to, whether or not its `ps` lists them. */
  const resolved = new Set<string>()
  const whole = (answered: string): string => {
    const doc = asDoc(JSON.parse(answered))
    return JSON.stringify(wholeInspect(doc, isPaused(String(doc.Id))))
  }
  return async (argv, signal, role) => {
    if (isBatch(argv)) {
      const all = async (args: string[]): Promise<string | null> => {
        const answered = await inner(args, signal, role)
        if (!answered.startsWith('[')) return null
        return (JSON.parse(answered) as unknown[]).map(doc => whole(JSON.stringify(doc))).join()
      }
      const each = async (id: string): Promise<string> => {
        const one = await inner([...WHOLE, id], signal, role)
        if (!one.startsWith('{')) throw new Error(`Error: No such container: ${id}`)
        return whole(one)
      }
      const ids = argv.slice(3)
      const answered =
        (await all([...argv])) ??
        (
          await Promise.all(ids.map(async id => (await all([...BATCH, id])) ?? (await each(id))))
        ).join()
      return `[${answered}]`
    }
    const answered = await inner(argv, signal, role)
    if (isListing(argv)) {
      const listed = answered.split('\n').filter(id => id !== '')
      return `${[...new Set([...resolved, ...listed])].join('\n')}\n`
    }
    if (argv[0] === 'info' && answered === '')
      return JSON.stringify({ Name: hostname(), DockerRootDir: tmpdir() })
    if (argv[0] !== 'inspect') return answered
    if (argv[4]?.startsWith('[{{json .Id}},{{json .NetworkSettings.Ports}}'))
      for (const line of answered.split('\n').filter(text => text.startsWith('[')))
        resolved.add(String((JSON.parse(line) as unknown[])[0]))
    return argv[4] === '{{json .}}' && answered.startsWith('{') ? whole(answered) : answered
  }
}

/** What a freeze's host sees of a scripted container: one process of uid 1000, listening nowhere. */
export const SCRIPTED_HOST: ContainerHost = {
  resolveCgroup: async (_docker, container) => ({
    ...{ kind: 'resolved', container, cgroupPath: `/docker/${container}`, initPid: 1 },
    cgroupId: '1' as Extract<LabCgroupResolution, { kind: 'resolved' }>['cgroupId'],
  }),
  processes: async () => ({ users: [{ uid: 1000, gid: 1000 }], listening: [] }),
}

/**
 * {@link inspectingWhole} of an engine that can freeze: it pauses and resumes containers, finds no changed rootfs, no
 * health check and no damaged SQLite file, and digests each volume its own way.
 */
export function freezableEngine(inner: DockerRunner): DockerRunner {
  const paused = new Set<string>()
  const engine = inspectingWhole(inner, id => paused.has(id))
  return async (argv, signal, role) => {
    const [verb, ...ids] = argv
    if (verb === 'pause' || verb === 'unpause') {
      for (const id of ids) verb === 'pause' ? paused.add(id) : paused.delete(id)
      return ''
    }
    const answered = await engine(argv, signal, role)
    if (answered !== '') return answered
    if (verb === 'image' && ids[0] === 'inspect') return '{}'
    // The owner audit found every entry its user's.
    if (argv.some(arg => arg.includes('const foreign = path'))) return 'null'
    // SQLite found nothing wrong in a file nobody made.
    if (verb === 'exec' && argv.includes('--experimental-sqlite')) return 'whole'
    return argv.some(arg => arg.startsWith('kovo-lab-s0read-'))
      ? createHash('sha256')
          .update(argv.filter(arg => arg.startsWith('type=')).join())
          .digest('hex')
      : answered
  }
}

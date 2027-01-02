/**
 * What the engine and the server attest about one live database server before a fork clones it
 * (`lab-fork-cloned-server.ts`): its image, mounts, data directory and owner, and every DNS name it answers.
 */
import { posix } from 'node:path'
import type { DbPlantExecutor } from './db-plant.ts'
import type { AttachMount } from './lab-attach-fork-launch.ts'
import { shortId } from './lab-db-anchor.ts'
import { engineItems, readEngineList, readEngineStrings } from './lab-engine-list.ts'
import type {
  ClonedServerAdapter,
  ClonedServerLive,
  ClonedServerNetwork,
  ClonedServerSpec,
} from './lab-fork-cloned-server-contracts.ts'
import { assertSafeLabImageReference, assertValidNonRootNumericUser } from './lab-proxy-spec.ts'
import { isPlainHostAlias } from './sandbox-rule-add-host.ts'
import { assertSandboxRuleArgv } from './sandbox-rule.ts'

const asRecord = (value: unknown): Record<string, unknown> =>
  value !== null && typeof value === 'object' && !Array.isArray(value)
    ? (value as Record<string, unknown>)
    : {}
const asString = (value: unknown): string => (typeof value === 'string' ? value : '')

/** Absolute, normalized and safe inside one `--mount` / `--tmpfs` / `--env` value. */
export function assertPlainPath(path: string, what: string): string {
  const plain =
    posix.isAbsolute(path) &&
    posix.normalize(path) === path &&
    ![',', '"', ':', '\n', '\r', '\u0000'].some(ch => path.includes(ch))
  if (!plain)
    throw new Error(`lab fork server: ${what} ${JSON.stringify(path)} is not a plain path`)
  return path
}

async function runAdmitted(
  exec: DbPlantExecutor,
  argv: string[],
  signal: AbortSignal,
): Promise<string> {
  assertSandboxRuleArgv(argv, 'lab')
  return exec.run(argv, signal)
}

async function inspectDoc(
  exec: DbPlantExecutor,
  container: string,
  signal: AbortSignal,
): Promise<Record<string, unknown>> {
  const raw = await runAdmitted(
    exec,
    ['inspect', '--type', 'container', '--format', '{{json .}}', container],
    signal,
  )
  return asRecord(JSON.parse(raw.trim()) as unknown)
}

/** Every endpoint on `networkName` (by name or id) of a networks map. */
const endpointsOn = (networks: unknown, networkName: string): Record<string, unknown>[] =>
  Object.entries(asRecord(networks))
    .filter(([key, ep]) => key === networkName || asRecord(ep).NetworkID === networkName)
    .map(([, ep]) => asRecord(ep))

/** The ONE endpoint on `networkName` (by name or id) of a networks map; anything else throws. */
export function endpointOn(
  networks: unknown,
  networkName: string,
  who: string,
): Record<string, unknown> {
  const matches = endpointsOn(networks, networkName)
  const [ep] = matches
  if (matches.length !== 1 || ep === undefined)
    throw new Error(`lab fork server: ${who} has ${matches.length} endpoints on ${networkName}`)
  return ep
}

/** Every DNS name the engine answers for an inspected container on `networkName` (plain aliases, else throws). */
export function attestedNames(
  doc: Record<string, unknown>,
  networkName: string,
  who: string,
): string[] {
  const id = asString(doc.Id)
  const name = asString(doc.Name)
  if (id.length < 12 || name === '')
    throw new Error(`lab fork server: ${who} has no container id / name`)
  const ep = endpointOn(asRecord(doc.NetworkSettings).Networks, networkName, who)
  const names = [
    ...engineItems(readEngineStrings(ep.Aliases, 'Aliases')),
    ...engineItems(readEngineStrings(ep.DNSNames, 'DNSNames')),
    name.startsWith('/') ? name.slice(1) : name,
    shortId(id),
  ]
  const unplain = names.filter(alias => !isPlainHostAlias(alias))
  if (unplain.length > 0)
    throw new Error(`lab fork server: ${who} answers names ${unplain.join(', ')} no fork can alias`)
  return names
}

/** {@link attestedNames} on each of `networkNames` the inspected container is on; one on none of them throws. */
function attestedNetworks(
  doc: Record<string, unknown>,
  networkNames: readonly string[],
  who: string,
): ClonedServerNetwork[] {
  const { Networks } = asRecord(doc.NetworkSettings)
  const joined = networkNames.filter(name => endpointsOn(Networks, name).length > 0)
  if (joined.length === 0)
    throw new Error(`lab fork server: ${who} has 0 endpoints on ${networkNames.join(', ')}`)
  return joined.map(networkName => ({
    networkName,
    aliases: attestedNames(doc, networkName, who),
  }))
}

/** The live server's volume and bind mounts; a `.Mounts` that is no list throws (it would hide them all). */
function mountsOf(doc: Record<string, unknown>): AttachMount[] {
  const mounts: AttachMount[] = []
  for (const raw of engineItems(readEngineList(doc.Mounts, '.Mounts'))) {
    const m = asRecord(raw)
    const target = asString(m.Destination)
    const readOnly = m.RW === false
    if (m.Type === 'volume')
      mounts.push({ kind: 'volume', name: asString(m.Name), target, readOnly })
    else if (m.Type === 'bind')
      mounts.push({ kind: 'bind', source: asString(m.Source), target, readOnly })
  }
  return mounts
}

/** Whether absolute path `outer` is `inner` or one of its ancestors. */
export const covers = (outer: string, inner: string): boolean => {
  const o = posix.normalize(outer)
  return o === '/' || inner === o || inner.startsWith(`${o}/`)
}

/**
 * The clone volume's target: the deepest live mount target or image `VOLUME` (`Config.Volumes`) covering the data
 * directory, else the data directory itself, so an anonymous image volume (`/var/lib/<engine>`) never shadows it.
 */
function dataMountOf(
  doc: Record<string, unknown>,
  mounts: readonly AttachMount[],
  dataDir: string,
): string {
  const volumes = Object.keys(asRecord(asRecord(doc.Config).Volumes))
  let covering: string | null = null
  for (const target of [...mounts.map(m => m.target), ...volumes]) {
    const t = posix.normalize(target)
    if (covers(t, dataDir) && (covering === null || t.length > covering.length)) covering = t
  }
  return assertPlainPath(covering ?? dataDir, 'data mount')
}

/**
 * Inspect one live server on the stack's `networkNames`: its container (image, mounts, image volumes, names), each of its
 * `fronts` (the names of one on a network join the server's there, and on no other network), the adapter's engine facts and
 * the data directory owner. Any unattestable fact throws.
 */
export async function inspectClonedServerSpec<L extends ClonedServerLive, X extends object>(
  adapter: ClonedServerAdapter<L, X>,
  exec: DbPlantExecutor,
  input: {
    readonly live: L
    readonly networkNames: readonly string[]
    readonly fronts: (serverNames: readonly string[]) => readonly string[]
    readonly signal: AbortSignal
  },
): Promise<ClonedServerSpec<L, X>> {
  const { live, networkNames, signal } = input
  const doc = await inspectDoc(exec, live.container, signal)
  const image = assertSafeLabImageReference(
    asString(doc.Image),
    `lab fork ${adapter.engine} server image`,
  )
  const answered = attestedNetworks(
    doc,
    networkNames,
    `${adapter.engine} container ${live.container}`,
  )
  const serverNames = [...new Set(answered.flatMap(({ aliases }) => aliases))]
  for (const front of input.fronts(serverNames)) {
    const frontDoc = await inspectDoc(exec, front, signal)
    answered.push(...attestedNetworks(frontDoc, networkNames, `${adapter.engine} front ${front}`))
  }
  const networks = networkNames.flatMap((networkName): ClonedServerNetwork[] => {
    const here = answered.filter(at => at.networkName === networkName)
    const aliases = [...new Set(here.flatMap(at => at.aliases))].sort()
    return here.length === 0 ? [] : [{ networkName, aliases }]
  })
  const run = (argv: string[]): Promise<string> => runAdmitted(exec, argv, signal)
  const engine = await adapter.inspectEngine({ exec, live, run, signal })
  const dataDirectory = assertPlainPath(engine.dataDirectory, 'data directory')
  const socketDirs = engine.socketDirs.map(dir => assertPlainPath(dir, 'socket directory'))
  const owner = (await run(['exec', live.container, 'stat', '-c', '%u:%g', dataDirectory])).trim()
  const user = assertValidNonRootNumericUser(
    owner,
    `lab fork ${adapter.engine} data directory owner`,
  )
  const liveId = asString(doc.Id)
  // @syntactic-regex: wire-grammar (the engine's full container `Id`)
  if (!/^[0-9a-f]{64}$/.test(liveId))
    throw new Error(
      `lab fork server: ${adapter.engine} container ${live.container} has no full engine id`,
    )
  const mounts = mountsOf(doc)
  const base = {
    live,
    liveId,
    image,
    port: engine.port,
    user,
    dataDirectory,
    dataMount: dataMountOf(doc, mounts, dataDirectory),
    socketDirs,
    mounts,
    networks,
  }
  return { ...engine.facts, ...base }
}

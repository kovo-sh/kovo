/**
 * `copy` and `read` (`layer: runtime`): one closed second lab from frozen data, and the rows in it.
 *
 * A copy lives on a network of its own with no way out. Beside its app and database runs one container of Kovo's, the
 * lab egress gate (`packages/cli/assets/lab-egress/gate.mjs`) with an empty list of allowed hosts: it answers every name
 * with "does not exist", forwards nothing, and relays one port of the app to the network the server reaches copies on.
 * Nothing is published on the computer.
 */
import { setTimeout as delay } from 'node:timers/promises'
import type { CopyId, LabCopyAnswer } from '../../../domain/lab-copies.ts'
import { assertNever } from '../../../shared/run-status.ts'
import { isErr, mapResult, ok } from '../../core/fx/result.ts'
import type { Result } from '../../core/fx/result.ts'
import {
  answering,
  seesEveryDatabase,
  serverDigest,
  serverRows,
  sqliteRows,
  unlessLocked,
  withoutRows,
} from './databases.ts'
import type { ServerLogin } from './databases.ts'
import type { EngineFault } from './engine.ts'
import type { Frozen, FrozenPart } from './freeze.ts'
import { asList, asRecord, asText, refused } from './refusal.ts'
import type { Undone } from './refusal.ts'
import { demandDisk, demandMemory } from './room.ts'
import type { Room } from './room.ts'
import type { Send } from './row-sums.ts'
import { inReader, sqliteFilesNow } from './sqlite-files.ts'
import { ASK_AGAIN_MS, keptFolder, settled } from './workshop.ts'
import type { Owner, Workshop } from './workshop.ts'

/** What the installation gives the gate for copies. */
export interface CopySetup extends Room {
  /** The network the copies' egress containers share with the server: internal, and nothing else is on it. */
  readonly reachNetwork: string
  /** The text of `lab-egress/gate.mjs`. */
  readonly egressProgram: string
}

export interface Copy {
  readonly owner: Owner
  readonly app: string
  /** What the app was started as: a SQLite file may be in any folder it mounts, also one that the copy made itself. */
  readonly startedAs: FrozenPart
  readonly database:
    | { readonly kind: 'server'; readonly container: string; readonly login: ServerLogin }
    | { readonly kind: 'sqlite' }
}

/** Where a copy's egress container relays its app from. */
const RELAY_PORT = 20000

/** Shaped by `GateConfig` in `lab-egress/gate.mjs`: nothing allowed, nothing resolved, one relay. */
const egressConfig = (host: string, port: number): string =>
  JSON.stringify({
    ...{ phase: 'runtime', port: 3128, allow: [], resolve: [], fakes: [], tls: null, http: null },
    ...{ dns: [{ address: '0.0.0.0', port: 53 }], beyond: { kind: 'refuse' } },
    relays: [{ listen: RELAY_PORT, address: null, host, port }],
  })

/** Ends with 0 once the app answers HTTP through the relay, whatever it answers. */
const APP_ANSWERS =
  `require('node:http').get({ host: '127.0.0.1', port: ${RELAY_PORT} }, () => process.exit(0))` +
  `.on('error', err => { console.error(err.message); process.exit(1) })`

/**
 * Asks until `missing` names nothing the copy still lacks. It ends early when one of `containers` stops, also while a
 * question is still open, or when nobody waits any more. An app that runs and never answers is waited for until then: the
 * gate cannot tell it from a slow one, so how long is up to the caller (`src/domain/lab-copies.ts`).
 */
async function until(
  shop: Workshop,
  containers: readonly string[],
  signal: AbortSignal,
  missing: (signal: AbortSignal) => Promise<Result<unknown, Undone>>,
): Promise<Result<void, Undone>> {
  const over = new AbortController()
  const either = AbortSignal.any([signal, over.signal])
  const log = shop.changes('copy_not_ready_yet')
  const asking = async (): Promise<Result<void, Undone>> => {
    for (;;) {
      const lacks = await missing(either)
      if (isErr(lacks)) return lacks
      if (lacks.value === null) return ok(undefined)
      log(lacks.value)
      await delay(ASK_AGAIN_MS, undefined, { signal: either })
    }
  }
  const stops = containers.map(async container => {
    const end = await shop.engine.stopped(container, either)
    return isErr(end)
      ? end
      : refused('copy_did_not_start', 'A container of the copy stopped while it started.')
  })
  const steps = [asking(), ...stops]
  try {
    return await Promise.race(steps)
  } finally {
    over.abort()
    await Promise.allSettled(steps)
  }
}

async function startEgress(
  shop: Workshop,
  owner: Owner,
  network: string,
  setup: CopySetup,
  app: { readonly host: string; readonly port: number },
): Promise<Result<{ readonly name: string; readonly address: string }, EngineFault>> {
  const { reachNetwork, egressProgram } = setup
  const made = await shop.helper(owner, 'egress', {
    Entrypoint: ['node', '--input-type=module', '-e', egressProgram],
    Env: [`KOVO_EGRESS_GATE=${egressConfig(app.host, app.port)}`],
    HostConfig: {
      ...{ NetworkMode: network, ReadonlyRootfs: true, Init: true },
      // It sits on two networks, so its kernel must not pass a packet from one to the other.
      Sysctls: { 'net.ipv4.ip_unprivileged_port_start': '0', 'net.ipv4.ip_forward': '0' },
    },
    NetworkingConfig: {
      EndpointsConfig: { [network]: { Aliases: ['kovo-egress'] }, [reachNetwork]: {} },
    },
  })
  if (isErr(made)) return made
  const name = made.value
  const started = await shop.start(name)
  if (isErr(started)) return started
  const described = await shop.engine.get(['containers', name, 'json'])
  if (isErr(described)) return described
  const doc = asRecord(described.value)
  const endpoint = asRecord(asRecord(asRecord(doc.NetworkSettings).Networks)[network])
  const address = asText(endpoint.IPAddress)
  if (address === '') throw new Error("the engine names no address of a copy's egress container")
  return ok({ name, address })
}

export async function startCopy(
  shop: Workshop,
  setup: CopySetup,
  frozen: Frozen,
  id: CopyId,
  signal: AbortSignal,
): Promise<Result<{ readonly copy: Copy; readonly answer: LabCopyAnswer }, Undone>> {
  const { engine } = shop
  const { trees, keeper, database, memoryBytes } = frozen
  const memory = demandMemory(setup, memoryBytes)
  if (isErr(memory)) return memory
  const diskBytes = trees.reduce((sum, { bytes }) => sum + bytes, 0)
  const disk = demandDisk(setup, diskBytes)
  if (isErr(disk)) return disk
  const owner: Owner = { lab: frozen.owner.lab, id }

  const volumes: string[] = []
  for (const at of trees.keys()) {
    const volume = await shop.volume(owner, `data${at}`)
    if (isErr(volume)) return volume
    volumes.push(volume.value)
  }
  const filled = await shop.keeper(owner, volumes)
  if (isErr(filled)) return filled
  const filling = await settled(
    trees.map(async ({ base, sha256 }, at): Promise<Result<void, Undone>> => {
      const from = { container: keeper, path: `${keptFolder(at)}/${base}` }
      const into = { container: filled.value, dir: keptFolder(at) }
      const read = await engine.copyTree(from, into, signal)
      if (isErr(read)) return read
      return read.value.sha256 === sha256
        ? ok(undefined)
        : refused('copy_differs', 'The frozen data is not what it was when it was made.')
    }),
  )
  if (isErr(filling)) return filling

  signal.throwIfAborted()
  const closed = await shop.closedNetwork(owner)
  if (isErr(closed)) return closed
  const network = closed.value
  /** The app's name on that network; the container gets the same one. */
  const appName = `kovo-copy-${id}-app`
  const relay = await startEgress(shop, owner, network, setup, {
    ...{ host: appName, port: frozen.port },
  })
  if (isErr(relay)) return relay
  const egress = relay.value
  const start = async ({
    original,
    image,
    mounts,
  }: FrozenPart): Promise<Result<string, EngineFault>> => {
    signal.throwIfAborted()
    const own = mounts.map(({ tree, target, readOnly }) => ({
      ...{ Type: 'volume', Source: volumes[tree], Target: target, ReadOnly: readOnly },
      VolumeOptions: { NoCopy: true, Subpath: trees[tree]?.base },
    }))
    const { hostConfig } = original
    const made = await shop.container(owner, original.part, {
      ...{ ...original.config, Image: image },
      HostConfig: {
        ...{ ...hostConfig, NetworkMode: network, Dns: [egress.address] },
        Mounts: [...asList(hostConfig.Mounts), ...own],
      },
      NetworkingConfig: { EndpointsConfig: { [network]: { Aliases: original.aliases } } },
    })
    if (isErr(made)) return made
    const started = await shop.start(made.value)
    return isErr(started) ? started : made
  }

  let own: Copy['database']
  if (database.kind === 'sqlite') own = database
  else {
    const { part, login, digest } = database
    const begun = await start(part)
    if (isErr(begun)) return begun
    const container = begun.value
    let held = ''
    const counted = await until(shop, [container], signal, async waiting => {
      try {
        const read = await serverDigest(engine, container, login, waiting)
        if (!isErr(read)) {
          held = read.value
          return ok(null)
        }
        switch (read.error.kind) {
          case 'refused':
            // It answered, and asking again would get the same answer.
            return read
          case 'said_no':
          case 'missing':
          case 'unanswered':
            // A container that stops or goes ends the wait by itself.
            return ok(read.error.said)
          default:
            return assertNever(read.error)
        }
      } catch (err) {
        waiting.throwIfAborted()
        return ok(withoutRows(err))
      }
    })
    if (isErr(counted)) return counted
    if (held !== digest)
      return refused(
        'copy_differs',
        'The copied database started, but does not hold the rows the lab held when it was frozen.',
      )
    own = { kind: 'server', container, login }
  }
  const begun = await start(frozen.app)
  if (isErr(begun)) return begun
  const app = begun.value
  const running = [app, egress.name, ...(own.kind === 'server' ? [own.container] : [])]
  const serving = await until(shop, running, signal, async waiting => {
    const asked = { cmd: ['node', '-e', APP_ANSWERS], env: [] }
    return mapResult(await engine.exec(egress.name, asked, waiting), ({ exitCode, stderr }) =>
      exitCode === 0 ? null : stderr.trim(),
    )
  })
  if (isErr(serving)) return serving
  return ok({
    copy: { owner, app, startedAs: frozen.app, database: own },
    answer: { kind: 'copied', copy: id, reach: { host: egress.name, port: RELAY_PORT } },
  })
}

const OF_THE_COPY = "The copy's database does not answer Kovo's questions."

/**
 * Sends every row the copy holds at one moment, as it is read. A server's tables are read one statement after the other, and
 * SQLite's files are looked for anew each time and copied out, all while the app stands still. Then it goes on, and the files
 * are read.
 */
export async function readCopy(
  shop: Workshop,
  { owner, app, startedAs, database }: Copy,
  send: Send,
  signal: AbortSignal,
): Promise<Result<Extract<LabCopyAnswer, { readonly kind: 'rows' }>, Undone>> {
  const { engine, log } = shop
  const ofServer = async (): Promise<Result<void, Undone>> => {
    if (database.kind === 'sqlite') return ok(undefined)
    const { container, login } = database
    const read = (within: AbortSignal) => serverRows(engine, container, login, send, within)
    const ask = () => unlessLocked(engine, container, login, signal, read)
    return answering(ask, OF_THE_COPY, log, signal)
  }
  const read = await inReader(
    shop,
    owner,
    signal,
    take =>
      shop.whilePaused([app], signal, async pause => {
        const now = await shop.state(app)
        if (isErr(now)) return now
        const stands = now.value.running ? await pause([app]) : ok(null)
        if (isErr(stands)) return stands
        const [serving, searching] = [ofServer(), sqliteFilesNow(engine, app, startedAs, signal)]
        // An archive that is still open would keep the app from going on.
        await Promise.allSettled([serving, searching])
        const served = await serving
        if (isErr(served)) return served
        const files = await searching
        return isErr(files) ? files : take(files.value)
      }),
    (reader, file, name) =>
      answering(
        () => sqliteRows(engine, reader, file, name, send, signal),
        OF_THE_COPY,
        log,
        signal,
      ),
  )
  if (isErr(read)) return read
  const everyDatabase = database.kind === 'sqlite' || seesEveryDatabase(database.login)
  return ok({ kind: 'rows', everyDatabase })
}

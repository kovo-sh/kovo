/**
 * `copy` and `read` (`layer: runtime`): one closed second lab from frozen data, and the rows in it.
 *
 * A copy lives on a network of its own with no way out. Beside its app and database runs one container of Kovo's, the
 * lab egress gate (`packages/cli/assets/lab-egress/gate.mjs`) with an empty list of allowed hosts: it answers every name
 * with "does not exist", forwards nothing, and relays one port of the app to the network the server reaches copies on.
 * Nothing is published on the computer.
 */
import { posix } from 'node:path'
import { setTimeout as delay } from 'node:timers/promises'
import type { CopyId, LabCopyAnswer, LabCopyDatabase } from '../../../domain/lab-copies.ts'
import {
  SQLITE_SIDE_FILES,
  answering,
  seesEveryDatabase,
  serverDigest,
  serverRows,
  sqliteRows,
} from './databases.ts'
import type { ServerLogin } from './databases.ts'
import { isMissing } from './engine.ts'
import type { Frozen, FrozenPart } from './freeze.ts'
import { Refused, asList, asRecord, asText } from './refusal.ts'
import { ASK_AGAIN_MS, keptFolder, settled } from './workshop.ts'
import type { Owner, Workshop } from './workshop.ts'

/** What the installation gives the gate for copies. */
export interface CopySetup {
  /** The network the copies' egress containers share with the server: internal, and nothing else is on it. */
  readonly reachNetwork: string
  /** The text of `lab-egress/gate.mjs`. */
  readonly egressProgram: string
  /** Bytes the engine's machine could still give to new programs. */
  readonly freeMemory: () => number
}

export interface Copy {
  readonly owner: Owner
  readonly app: string
  readonly database:
    | { readonly kind: 'server'; readonly container: string; readonly login: ServerLogin }
    | { readonly kind: 'sqlite'; readonly files: readonly string[] }
}

/** Where a copy's egress container relays its app from. */
const RELAY_PORT = 20000

/** Shaped by `GateConfig` in `lab-egress/gate.mjs`: nothing allowed, nothing resolved, one relay. */
const egressConfig = (host: string, port: number): string =>
  JSON.stringify({
    ...{ phase: 'runtime', port: 3128, allow: [], resolve: [], fakes: [], tls: null, http: null },
    ...{ dns: [{ address: '0.0.0.0', port: 53 }], beyond: { kind: 'refuse' } },
    relays: [{ listen: RELAY_PORT, host, port }],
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
  missing: (signal: AbortSignal) => Promise<unknown>,
): Promise<void> {
  const over = new AbortController()
  const either = AbortSignal.any([signal, over.signal])
  const log = shop.changes('copy_not_ready_yet')
  const asking = async (): Promise<void> => {
    for (let lacks = await missing(either); lacks !== null; lacks = await missing(either)) {
      log(lacks)
      await delay(ASK_AGAIN_MS, undefined, { signal: either })
    }
  }
  const stops = containers.map(async container => {
    await shop.engine.stopped(container, either)
    throw new Refused('copy_did_not_start', 'A container of the copy stopped while it started.')
  })
  const steps = [asking(), ...stops]
  try {
    await Promise.race(steps)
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
): Promise<{ readonly name: string; readonly address: string }> {
  const { reachNetwork, egressProgram } = setup
  const name = await shop.helper(owner, 'egress', {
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
  await shop.start(name)
  const doc = asRecord(await shop.engine.get(['containers', name, 'json']))
  const endpoint = asRecord(asRecord(asRecord(doc.NetworkSettings).Networks)[network])
  const address = asText(endpoint.IPAddress)
  if (address === '') throw new Error("the engine names no address of a copy's egress container")
  return { name, address }
}

export async function startCopy(
  shop: Workshop,
  setup: CopySetup,
  frozen: Frozen,
  id: CopyId,
  signal: AbortSignal,
): Promise<{ readonly copy: Copy; readonly answer: LabCopyAnswer }> {
  const { engine } = shop
  const { trees, keeper, database, memoryBytes } = frozen
  if (setup.freeMemory() < memoryBytes)
    throw new Refused(
      'too_little_memory',
      `A copy needs about ${Math.ceil(memoryBytes / 2 ** 20)} MiB of memory, and that much is not free.`,
    )
  const owner: Owner = { lab: frozen.owner.lab, id }

  const volumes: string[] = []
  for (const at of trees.keys()) volumes.push(await shop.volume(owner, `data${at}`))
  const filled = await shop.keeper(owner, volumes)
  await settled(
    trees.map(async ({ base, sha256 }, at) => {
      const from = { container: keeper, path: `${keptFolder(at)}/${base}` }
      const read = await engine.copyTree(from, { container: filled, dir: keptFolder(at) }, signal)
      if (read.sha256 !== sha256)
        throw new Refused('copy_differs', 'The frozen data is not what it was when it was made.')
    }),
  )

  signal.throwIfAborted()
  const network = await shop.closedNetwork(owner)
  /** The app's name on that network; the container gets the same one. */
  const appName = `kovo-copy-${id}-app`
  const egress = await startEgress(shop, owner, network, setup, {
    ...{ host: appName, port: frozen.port },
  })
  const start = async ({ original, image, mounts }: FrozenPart): Promise<string> => {
    signal.throwIfAborted()
    const own = mounts.map(({ tree, target, readOnly }) => ({
      ...{ Type: 'volume', Source: volumes[tree], Target: target, ReadOnly: readOnly },
      VolumeOptions: { NoCopy: true, Subpath: trees[tree]?.base },
    }))
    const { hostConfig } = original
    const name = await shop.container(owner, original.part, {
      ...{ ...original.config, Image: image },
      HostConfig: {
        ...{ ...hostConfig, NetworkMode: network, Dns: [egress.address] },
        Mounts: [...asList(hostConfig.Mounts), ...own],
      },
      NetworkingConfig: { EndpointsConfig: { [network]: { Aliases: original.aliases } } },
    })
    await shop.start(name)
    return name
  }

  let own: Copy['database']
  if (database.kind === 'sqlite') own = database
  else {
    const { part, login, digest } = database
    const container = await start(part)
    let held = ''
    await until(shop, [container], signal, async waiting => {
      try {
        held = await serverDigest(engine, container, login, waiting)
        return null
      } catch (err) {
        waiting.throwIfAborted()
        // It answered, and asking again would get the same answer.
        if (err instanceof Refused) throw err
        return err
      }
    })
    if (held !== digest)
      throw new Refused(
        'copy_differs',
        'The copied database started, but does not hold the rows the lab held when it was frozen.',
      )
    own = { kind: 'server', container, login }
  }
  const app = await start(frozen.app)
  const running = [app, egress.name, ...(own.kind === 'server' ? [own.container] : [])]
  await until(shop, running, signal, async waiting => {
    const asked = { cmd: ['node', '-e', APP_ANSWERS], env: [] }
    const { exitCode, stderr } = await engine.exec(egress.name, asked, waiting)
    return exitCode === 0 ? null : stderr.trim()
  })
  return {
    copy: { owner, app, database: own },
    answer: { kind: 'copied', copy: id, reach: { host: egress.name, port: RELAY_PORT } },
  }
}

const OF_THE_COPY = "The copy's database does not answer Kovo's questions."

/** The home of the helper image's user, where a reader finds the files it reads. */
const READER_HOME = '/home/node'

/**
 * A SQLite database is read from a second copy of its files, taken while the copy's app stands still, in a container of
 * the gate's own image: the app's image need not ship a client, and no lab code runs beside the reader.
 */
async function sqliteCopyRows(
  shop: Workshop,
  { owner, app }: Copy,
  files: readonly string[],
  signal: AbortSignal,
): Promise<LabCopyDatabase[]> {
  const { engine } = shop
  const readers: { readonly reader: string; readonly file: string }[] = []
  try {
    await shop.whilePaused([app], async pause => {
      if ((await shop.state(app)).running) await pause([app])
      for (const file of files) {
        const suffix = `reader${readers.length}`
        const idle = ['node', '-e', 'setInterval(() => {}, 1 << 30)']
        const reader = await shop.helper(owner, suffix, { Entrypoint: idle })
        readers.push({ reader, file })
        for (const side of ['', ...SQLITE_SIDE_FILES])
          try {
            const tar = await engine.archive(app, `${file}${side}`, signal)
            await engine.unpack(reader, READER_HOME, tar, 'container_user', signal)
          } catch (err) {
            if (!isMissing(err) || side === '') throw err
          }
      }
    })
    const out: LabCopyDatabase[] = []
    for (const { reader, file } of readers) {
      await shop.start(reader)
      const at = posix.join(READER_HOME, posix.basename(file))
      const ask = () => sqliteRows(engine, reader, at, file, signal)
      out.push(await answering(ask, OF_THE_COPY, shop.log, signal))
    }
    return out
  } finally {
    const names = new Set(readers.map(({ reader }) => reader))
    await shop.remove(made => names.has(made.name))
  }
}

export async function readCopy(
  shop: Workshop,
  copy: Copy,
  signal: AbortSignal,
): Promise<Extract<LabCopyAnswer, { readonly kind: 'rows' }>> {
  const { database } = copy
  if (database.kind === 'sqlite') {
    const databases = await sqliteCopyRows(shop, copy, database.files, signal)
    return { kind: 'rows', databases, everyDatabase: true }
  }
  const { container, login } = database
  const ask = () => serverRows(shop.engine, container, login, 'text', signal)
  // Many tables are read one statement after the other. With the app standing still, all of them are of one moment.
  const databases = await shop.whilePaused([copy.app], async pause => {
    if ((await shop.state(copy.app)).running) await pause([copy.app])
    return answering(ask, OF_THE_COPY, shop.log, signal)
  })
  return { kind: 'rows', databases, everyDatabase: seesEveryDatabase(login) }
}

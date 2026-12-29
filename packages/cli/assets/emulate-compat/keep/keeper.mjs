// Keeps what the app stored at the stand-ins while the lab is stopped, for every service in the same way. A service's data
// is in two places: what its fixes remember in the layer (`Fix.kept`), and what Emulate holds (`emulate-state.mjs`). The
// keeper saves both as one state. A request that may change something is answered once its change is on disk; what a read or
// a webhook delivery changes follows shortly after. A state is put back only for the seed it came from: another seed asks
// for other data. A save that fails leaves the state saved before as it was: without the last changes, but whole. A mark beside it
// says so until a save works again, and a start that finds the mark tells that the state it put back is an older one. A state that
// cannot be put back is dropped once Emulate serves, the service starts anew, and the start says so; so does the next one when
// nothing could be saved since.
import { createHash } from 'node:crypto'
import { deserialize, serialize } from 'node:v8'
import { openStateFiles } from './state-files.mjs'

/**
 * @typedef {import('../proxy.mjs').Fix} Fix
 * @typedef {import('./state-files.mjs').BlobSink} BlobSink
 * @typedef {import('./state-files.mjs').BlobSource} BlobSource
 * @typedef {{ save: (blobs: BlobSink) => unknown, load: (state: any, blobs: BlobSource) => void,
 *   start: (changed: () => void) => void }} Kept what a fix remembers: `save` gives a copyable value at once, `load` puts
 *   one back before the first request, and `start` begins the work left open; `changed`: tell of a change no request made
 * @typedef {'seed_changed' | 'unreadable' | 'other_version' | 'other_emulate' | 'not_saved'} LostWhy `not_saved`: no save worked
 * @typedef {{ format: number, lost: LostWhy } | { format: number, seed: string, layer: Uint8Array, emulate: Uint8Array }} Saved
 *   what a service's file holds; `lost`: its state was dropped, and nothing was saved since
 * @typedef {{ service: string, data: 'restored' | 'older' | 'new' } | { service: string, data: 'lost', why: LostWhy }} DataReport
 *   `older`: put back, but changes made after it could not be saved
 * @typedef {{ answer: (message: any, send: (message: object) => void) => void, closed: () => void }} EmulateChannel
 */

/** The folder's name in the layer's environment: without it nothing is kept (`packages/cli/src/lab-stand-in-data.mjs`). */
export const STATE_DIR_ENV = 'KOVO_COMPAT_STATE'
/** What each service's data became at this start, in that folder. */
const REPORT_FILE = 'report.json'
/** The shape of a saved state. A change to what any fix saves needs a new number, unless `load` still reads the old shape. */
const FORMAT = 1
/** How long a change that no answer waits for may stay unsaved. */
const SAVE_SOON_MS = 250
const READS = new Set(['GET', 'HEAD', 'OPTIONS'])

const hashOf = value => createHash('sha256').update(value).digest('hex')

/**
 * Open the folder and read every service's state.
 * @param {{ dir: string, services: string[], seed: Record<string, any>, log: (line: string) => void,
 *   renew: (service: string) => Promise<readonly Fix[]> }} opts `renew`: a service's fixes, new
 */
export async function openKeeper({ dir, services, seed, log, renew }) {
  const files = await openStateFiles(dir)
  /** @type {Map<string, readonly Fix[]>} */
  const fixes = new Map()
  /** @type {Map<string, DataReport>} */
  const reports = new Map()
  /** Emulate's part of each state to put back. @type {Record<string, Buffer>} */
  const states = {}
  /** The services whose mark says that changes were not saved. @type {Set<string>} */
  const unsaved = new Set()
  const seedOf = service => hashOf(JSON.stringify([seed[service] ?? null, seed.tokens ?? null]))
  const keptOf = service => /** @type {(Fix & { kept: Kept })[]} */ ((fixes.get(service) ?? []).filter(fix => fix.kept !== undefined))

  /** @param {string} service @param {LostWhy} why */
  async function lose(service, why) {
    delete states[service]
    fixes.set(service, await renew(service))
    reports.set(service, { service, data: 'lost', why })
  }

  /** @param {string} service @param {unknown} error */
  const markFailed = (service, error) =>
    log(`kovo-compat data service=${service} mark of unsaved changes failed: ${error instanceof Error ? error.message : String(error)}`)

  /** Say on disk whether changes of a service are not saved. @param {string} service @param {boolean} on */
  async function mark(service, on) {
    if (unsaved.has(service) === on) return
    try {
      await files.setMark(service, on)
      if (on) unsaved.add(service)
      else unsaved.delete(service)
    } catch (error) {
      markFailed(service, error)
    }
  }

  /** @param {string} service */
  async function open(service) {
    fixes.set(service, await renew(service))
    const saved = await files.read(service)
    try {
      if (await files.readMark(service)) unsaved.add(service)
    } catch (error) {
      markFailed(service, error)
    }
    if (saved.kind === 'none') {
      return unsaved.has(service) ? lose(service, 'not_saved') : reports.set(service, { service, data: 'new' })
    }
    if (saved.kind === 'unreadable') return lose(service, 'unreadable')
    try {
      const state = deserialize(saved.bytes)
      if (state.format !== FORMAT) return await lose(service, 'other_version')
      if (state.lost !== undefined) return await lose(service, state.lost)
      if (state.seed !== seedOf(service)) return await lose(service, 'seed_changed')
      const layer = deserialize(state.layer)
      for (const fix of keptOf(service)) fix.kept.load(layer[fix.id], saved.blobs)
      states[service] = state.emulate
      return reports.set(service, { service, data: unsaved.has(service) ? 'older' : 'restored' })
    } catch (error) {
      log(`kovo-compat data service=${service} unreadable: ${error instanceof Error ? error.message : String(error)}`)
      return lose(service, 'unreadable')
    }
  }
  for (const service of services) await open(service)

  /** Drop the state on disk that this start could not put back: the lab runs on without it. @param {DataReport} report */
  async function drop(report) {
    if (report.data !== 'lost') return
    const { service, why } = report
    /** @type {Saved} */
    const dropped = { format: FORMAT, lost: why }
    try {
      await files.write(service, serialize(dropped), new Map())
    } catch (error) {
      log(`kovo-compat data service=${service} old data stays: ${error instanceof Error ? error.message : String(error)}`)
    }
  }

  // Emulate's part.

  /** @type {((message: object) => void) | null} */
  let toEmulate = null
  /** @type {Map<number, { resolve: (state: Buffer) => void, reject: (error: Error) => void }>} */
  const asked = new Map()
  let lastId = 0
  /** @param {string} service @returns {Promise<Buffer>} */
  const emulateState = service =>
    new Promise((resolve, reject) => {
      if (toEmulate === null) return reject(new Error('Emulate is not running'))
      const id = ++lastId
      asked.set(id, { resolve, reject })
      toEmulate({ type: 'kovo:snapshot', id, service })
    })
  /** Services whose state Emulate did not take. @type {Set<string>} */
  const refused = new Set()
  /** One Emulate process's messages. @returns {EmulateChannel} */
  const channel = () => ({
    answer(message, send) {
      switch (message?.type) {
        case 'kovo:hello':
          refused.clear()
          if (message.kind !== 'ready') {
            for (const service of services) refused.add(service)
            return
          }
          toEmulate = send
          return send({ type: 'kovo:restore', states })
        case 'kovo:not-restored':
          log(`kovo-compat data service=${message.service} not restored: ${message.why}`)
          return refused.add(message.service)
        case 'kovo:snapshot': {
          const waiting = asked.get(message.id)
          asked.delete(message.id)
          if (message.kind === 'taken') return waiting?.resolve(Buffer.from(message.state))
          return waiting?.reject(new Error(message.why))
        }
        default:
          return undefined
      }
    },
    closed() {
      toEmulate = null
      for (const { reject } of asked.values()) reject(new Error('Emulate stopped'))
      asked.clear()
    },
  })

  // Saving.

  /** The last state written, by service. @type {Map<string, string>} */
  const written = new Map()
  /** The app may have changed something since the start. */
  let serving = false
  /** @param {string} service */
  async function saveNow(service) {
    try {
      // The layer's part first: it may then miss an object that Emulate has, and never names one Emulate lacks.
      const sink = files.collect()
      const layer = serialize(Object.fromEntries(keptOf(service).map(fix => [fix.id, fix.kept.save(sink)])))
      const emulate = await emulateState(service)
      const key = hashOf(Buffer.concat([layer, emulate]))
      if (written.get(service) === key) return
      /** @type {Saved} */
      const state = { format: FORMAT, seed: seedOf(service), layer, emulate }
      await files.write(service, serialize(state), sink.all)
      written.set(service, key)
      await mark(service, false)
    } catch (error) {
      written.delete(service)
      const why = error instanceof Error ? error.message : String(error)
      log(`kovo-compat data service=${service} last changes not saved, so a restart will not have them: ${why}`)
      // Before the request that waits for this save is answered.
      if (serving) await mark(service, true)
    }
  }

  /** @param {string} service */
  function saver(service) {
    /** @type {Promise<void> | null} */
    let running = null
    /** @type {Promise<void> | null} */
    let next = null
    /** @type {NodeJS.Timeout | null} */
    let timer = null
    /** The last save, once the layer stops. @type {Promise<void> | null} */
    let last = null
    const run = () =>
      (running = saveNow(service).finally(() => {
        running = null
      }))
    /** Resolves once a state taken after this call is on disk. Calls that arrive during a save share the next one. */
    const save = () => {
      if (last !== null) return last
      if (next !== null) return next
      if (running === null) return run()
      next = running.then(() => {
        next = null
        return run()
      })
      return next
    }
    const soon = () => {
      if (last !== null) return
      timer ??= setTimeout(() => {
        timer = null
        void save()
      }, SAVE_SOON_MS).unref()
    }
    /**
     * The last save. Emulate stops after it, and a save without Emulate fails: so no timer and no request that is still under
     * way starts another one.
     */
    const finish = () => {
      if (timer !== null) clearTimeout(timer)
      return (last ??= toEmulate === null ? Promise.resolve() : save())
    }
    return { save, soon, finish }
  }
  const savers = new Map(services.map(service => [service, saver(service)]))
  const saverOf = service => /** @type {ReturnType<typeof saver>} */ (savers.get(service))

  return {
    channel,
    /**
     * Emulate serves: settle what each service's data became, save it once, and begin the work left open.
     * @returns {Promise<Map<string, readonly Fix[]>>} the fixes to serve with
     */
    async begin() {
      for (const service of refused) {
        if (toEmulate === null) reports.delete(service)
        else await lose(service, 'other_emulate')
      }
      if (toEmulate === null) {
        // Emulate's part cannot be kept, so neither is the layer's: half of a state would name objects that are gone.
        for (const service of services) fixes.set(service, await renew(service))
        log('kovo-compat data=not-kept: this is not the Emulate that Kovo knows')
        await files.report(REPORT_FILE, [])
        return fixes
      }
      await Promise.all([...reports.values()].map(drop))
      await Promise.all(services.map(service => saverOf(service).save()))
      const rows = [...reports.values()]
      for (const row of rows) log(`kovo-compat data service=${row.service} data=${row.data}${row.data === 'lost' ? ` why=${row.why}` : ''}`)
      await files.report(REPORT_FILE, rows)
      serving = true
      return new Map(services.map(service => [service, saving(fixes.get(service) ?? [], saverOf(service))]))
    },
    /** The services' ports are open: redeliver webhooks and the like. */
    resume() {
      if (toEmulate === null) return
      for (const service of services) for (const fix of keptOf(service)) fix.kept.start(saverOf(service).soon)
    },
    /** The last save, before Emulate stops. */
    async finish() {
      await Promise.all(services.map(service => saverOf(service).finish()))
    },
  }
}

/** @typedef {Awaited<ReturnType<typeof openKeeper>>} Keeper */

/**
 * A service's fixes, whose answers wait until what they changed is on disk.
 * @param {readonly Fix[]} fixes @param {{ save: () => Promise<void>, soon: () => void }} saver
 * @returns {readonly Fix[]}
 */
function saving(fixes, saver) {
  const settled = async method => (READS.has(method) ? saver.soon() : saver.save())
  /** @type {Fix} */
  const forwarded = {
    id: 'kept-data',
    probe: 'data kept over a restart',
    appliesTo: () => true,
    async onResponse(_res, req) {
      await settled(req.method)
      return { kind: 'pass' }
    },
  }
  return [
    ...fixes.map(fix => {
      const { onRequest } = fix
      if (onRequest === undefined) return fix
      return {
        ...fix,
        /** @param {import('../proxy.mjs').FixRequest} req */
        async onRequest(req) {
          const outcome = await onRequest.call(fix, req)
          if (outcome.kind === 'respond') await settled(req.method)
          return outcome
        },
      }
    }),
    forwarded,
  ]
}

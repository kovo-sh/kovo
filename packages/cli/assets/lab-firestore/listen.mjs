// What a page, or an app's server, listens to in one stream (`Listen`). Each target is read, judged and asked of the emulator under a
// number of Kovo's own, so what the emulator says late about a target that is over reaches nobody, also when the page gives its number to a
// new one.
import { CALLS } from './calls.mjs'
import { badRequest, fault, Refusal, targetElsewhere } from './refusals.mjs'

/**
 * @typedef {import('./calls.mjs').Asked} Asked
 * @typedef {{ number: number, own: number, asked: Asked, isAsking: boolean, askAgain: boolean }} Target `number`: the page's; `own`:
 *   Kovo's, at the emulator; `asked`: the same target as a plain call
 * @typedef {{ who: import('./who.mjs').Who, database: string, line: import('./streams.mjs').Line,
 *   emulator: ReturnType<typeof import('./emulator.mjs').createEmulator>, reader: ReturnType<typeof import('./messages.mjs').createReader>,
 *   note: (status: number, code: string) => void, log: (line: string) => void, isOver: () => boolean }} Opened what `Listen` and `Write`
 *   work with; `note`: one line of the log; `isOver`: nothing more is taken
 * @typedef {{ receive: (said: any) => Promise<void>, dataChanged: () => void, over: () => void }} Channel `receive` throws a
 *   {@link Refusal} that ends the stream
 */

/** The plain call that shows what a target shows. @param {Record<string, any>} target @returns {Asked} */
function plainCall({ query, documents }) {
  if (documents?.documents?.length > 0)
    return { name: 'batchGet', call: CALLS.batchGet, ids: [], query: {}, body: { documents: documents.documents } }
  if (query?.parent === undefined || query.structuredQuery === undefined) throw badRequest()
  const ids = query.parent.split('/').slice(5)
  return { name: 'runQuery', call: CALLS.runQuery, ids, query: {}, body: { structuredQuery: query.structuredQuery } }
}

/** @param {Opened} opened @returns {Channel} */
export function openListen({ who, database, line, emulator, reader, note, log }) {
  /** What the page listens to, by its numbers. @type {Map<number, Target>} */
  const open = new Map()
  /**
   * What the emulator may speak of, by Kovo's numbers: also a target the page has let go of, until the emulator has said so.
   * @type {Map<number, Target>}
   */
  const known = new Map()
  let last = 0
  /** @type {import('./emulator-channel.mjs').EmulatorChannel | null} */
  let channel = null
  const toEmulator = (/** @type {object} */ message) => {
    channel ??= emulator.listen(/** @type {import('./who.mjs').Asker} */ (who), {
      onMessage: heard,
      onLost: why => endOver(`the emulator's channel ${why}`),
      whenFree: line.whenFree,
    })
    channel.send({ database, ...message })
  }
  /**
   * The emulator did what this server does not know, or nothing. That says nothing about a target, and the library opens a new channel by
   * itself. @param {string} what never holds text of a message
   */
  function endOver(what) {
    log(`lab-firestore call="Listen": ${what}`)
    line.end(fault())
  }

  /** @param {number} number @param {Refusal} refusal */
  function tellRefusal(number, refusal) {
    note(refusal.status, refusal.code)
    line.tell({ targetChange: { targetChangeType: 'REMOVE', targetIds: [number], cause: refusal.cause() } })
  }
  /** @param {Target} target */
  function forget(target) {
    known.delete(target.own)
    if (open.get(target.number) === target) open.delete(target.number)
  }

  /** @param {Record<string, any>} given read, but not yet whether it makes sense */
  function add({ targetId: number, ...rest }) {
    if (who.kind === 'refused') {
      line.tell({ targetChange: { targetChangeType: 'ADD', targetIds: [number] } })
      if (who.refusal.code === 'UNAUTHENTICATED') throw who.refusal
      return tellRefusal(number, who.refusal)
    }
    const target = { number, own: ++last, asked: plainCall(rest), isAsking: false, askAgain: false }
    open.set(number, target)
    known.set(target.own, target)
    note(200, 'OK')
    toEmulator({ addTarget: { ...rest, targetId: target.own } })
  }
  /** @param {number} number */
  function remove(number) {
    const target = open.get(number)
    // It was refused meanwhile, and the page counts the answers to what it sent.
    if (target === undefined) return line.tell({ targetChange: { targetChangeType: 'REMOVE', targetIds: [number] } })
    open.delete(number)
    toEmulator({ removeTarget: target.own })
  }

  /** @param {any} said a `ListenRequest`, not judged yet */
  async function receive(said) {
    const number = said?.addTarget?.targetId
    try {
      const read = reader.readMessage(said, 'ListenRequest', '')
      const { addTarget, removeTarget } = read
      if (addTarget === undefined && removeTarget === undefined) throw badRequest()
      if ((read.database ?? database) !== database) throw targetElsewhere()
      if (removeTarget !== undefined) return remove(removeTarget)
      if (addTarget.targetId === undefined || open.has(addTarget.targetId)) throw badRequest()
      add(addTarget)
    } catch (error) {
      // A target that is refused ends alone. The rest is no target, or one the channel cannot tell from another.
      const isAlone = error instanceof Refusal && error.code !== 'UNAUTHENTICATED' && Number.isInteger(number) && !open.has(number)
      if (!isAlone) throw error
      tellRefusal(number, error)
    }
  }

  /** The page's numbers for those of the emulator, without what is over. @param {number[]} own */
  const numbersOf = own => own.flatMap(one => known.get(one)?.number ?? [])

  /** @param {Record<string, any>} change */
  function targetChanged({ targetIds = [], cause, ...rest }) {
    if (cause !== undefined && targetIds.length === 0) return endOver("the emulator's channel refused everything")
    const targets = /** @type {Target[]} */ (targetIds.flatMap(own => known.get(own) ?? []))
    if (targetIds.length > 0 && targets.length === 0) return
    if (rest.targetChangeType === 'REMOVE') targets.forEach(forget)
    if (cause !== undefined) return targets.forEach(({ number, asked }) => tellRefusal(number, emulator.refusalOf(asked, cause)))
    line.tell({ targetChange: { ...rest, ...(targets.length === 0 ? {} : { targetIds: targets.map(({ number }) => number) }) } })
  }
  /** @param {Record<string, any>} change */
  function documentChanged({ document, targetIds = [], removedTargetIds = [] }) {
    const [here, gone] = [numbersOf(targetIds), numbersOf(removedTargetIds)]
    const left = gone.length === 0 ? {} : { removedTargetIds: gone }
    if (here.length > 0) line.tell({ documentChange: { document, targetIds: here, ...left } })
    // What a document says that no target shows any longer is not the page's to know.
    else if (gone.length > 0) line.tell({ documentRemove: { document: document.name, ...left } })
  }
  /** @param {'documentDelete' | 'documentRemove'} what @param {Record<string, any>} gone */
  function documentGone(what, { removedTargetIds = [], ...rest }) {
    const numbers = numbersOf(removedTargetIds)
    if (numbers.length > 0) line.tell({ [what]: { ...rest, removedTargetIds: numbers } })
  }

  /** What the emulator says. @param {unknown} content */
  function heard(content) {
    for (const one of /** @type {any[]} */ (content)) {
      let read
      try {
        read = reader.readMessage(one, 'ListenResponse', '')
      } catch (error) {
        if (!(error instanceof Refusal)) throw error
        return endOver("the emulator's channel said what Kovo does not know")
      }
      if (read.targetChange) targetChanged(read.targetChange)
      if (read.documentChange) documentChanged(read.documentChange)
      if (read.documentDelete) documentGone('documentDelete', read.documentDelete)
      if (read.documentRemove) documentGone('documentRemove', read.documentRemove)
    }
  }

  /**
   * Asks the emulator whether a target may still be seen. It judges one again by itself only when a document changes that the target
   * shows, and a rule may look at others. @param {Target} target
   */
  async function askAgain(target) {
    target.askAgain = true
    if (target.isAsking) return
    target.isAsking = true
    try {
      while (target.askAgain && open.get(target.number) === target) {
        target.askAgain = false
        await emulator.ask(target.asked, /** @type {import('./who.mjs').Asker} */ (who), () => open.get(target.number) === target)
      }
    } catch (error) {
      if (open.get(target.number) !== target) return
      const isRefusal = error instanceof Refusal && error.code !== fault().code
      if (!isRefusal) return endOver(`no answer to whether a target may still be seen: ${error instanceof Error ? error.name : 'unknown'}`)
      forget(target)
      toEmulator({ removeTarget: target.own })
      tellRefusal(target.number, error)
    } finally {
      target.isAsking = false
    }
  }

  return {
    receive,
    dataChanged() {
      // No rule holds for the administrator.
      if (who.kind !== 'administrator') for (const target of open.values()) void askAgain(target)
    },
    over() {
      open.clear()
      known.clear()
      channel?.close()
    },
  }
}

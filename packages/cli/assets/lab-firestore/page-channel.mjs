// One channel of a page, the server's side of the protocol (`frames.mjs`). The page sends numbered messages in requests of their own and
// hears through one answer that lasts, or through many short ones (`CI=1`). What it was told is kept until it says that it has it, so
// nothing is lost between two answers.
//
// The only time in here is the one the protocol announces, `SIGN_OF_LIFE_MS`: no answer lasts longer, so a page that is there comes back
// for the next one and says how far it got, and one that does not come back in that time is gone.
import { randomBytes } from 'node:crypto'
import { pieceOf, SIGN_OF_LIFE_MS } from './frames.mjs'
import { writeInParts } from './write-in-parts.mjs'

/**
 * @typedef {import('./refusals.mjs').Refusal} Refusal
 * @typedef {{ now: () => number, onMessage: (text: string) => Promise<void>, onOver: () => void, onGone: () => void }} Lab `onMessage`:
 *   the next message, whole and in its order, never two at a time; `onOver`: nothing more comes or is told; `onGone`: the page has
 *   heard everything or is not there, so nobody has to know the channel any longer
 * @typedef {ReturnType<typeof createPageChannel>} PageChannel
 */

/** @param {Lab} lab */
export function createPageChannel({ now, onMessage, onOver, onGone }) {
  const id = randomBytes(16).toString('base64url')
  /** Told, and not yet confirmed. @type {{ number: number, text: string }[]} */
  let told = []
  let last = 0
  /** The last one that was written into an answer. */
  let sent = 0
  /** The answer the page listens to. @type {{ res: import('./server.mjs').Res, lasts: boolean, since: number, isWriting: boolean } | null} */
  let answer = null
  let seenAt = now()
  let isOver = false
  /** Whoever goes on when the page has taken everything. @type {(() => void)[]} */
  let waiting = []
  let next = 0
  /** Messages that came before the ones that belong before them. @type {Map<number, string>} */
  const early = new Map()
  let turn = Promise.resolve()

  const isFree = () => isOver || (sent === last && !answer?.isWriting)
  function letGoOn() {
    if (!isFree()) return
    const all = waiting
    waiting = []
    for (const goOn of all) goOn()
  }
  function endAnswer() {
    if (answer === null) return
    const { res } = answer
    answer = null
    seenAt = now()
    res.end()
  }
  /** Writes what the page has not been told, as it takes it. What is told meanwhile goes into the same answer, if that one lasts. */
  async function flush() {
    const its = answer
    if (its === null || its.isWriting || sent === last) return
    its.isWriting = true
    do {
      const texts = told.filter(({ number }) => number > sent).map(({ text }) => text)
      sent = last
      await writeInParts(its.res, Buffer.from(pieceOf(texts)))
    } while (answer === its && its.lasts && sent !== last)
    // The page left this answer, or listens to another one.
    if (answer !== its) return
    its.isWriting = false
    if (isOver || !its.lasts) endAnswer()
    if (isOver && sent === last) onGone()
    letGoOn()
  }
  /** @param {unknown} content */
  function put(content) {
    told.push({ number: ++last, text: JSON.stringify([last, content]) })
    void flush()
  }
  /** Nobody is there any more. */
  function drop() {
    const wasOver = isOver
    isOver = true
    endAnswer()
    if (!wasOver) onOver()
    onGone()
    letGoOn()
  }

  return {
    id,
    /** The answer to the page's first request. */
    opening: () => pieceOf([JSON.stringify([0, ['c', id, '', 8, 12, SIGN_OF_LIFE_MS]])]),
    /** @param {object} message one, as the library reads only the first */
    tell(message) {
      if (!isOver) put([message])
    },
    /** Ends the channel, with the reason in the form the library takes: in no list, unlike everything else. @param {Refusal} refusal */
    end(refusal) {
      if (isOver) return
      put({ __sm__: { status: [[refusal.body()]] } })
      isOver = true
      put(['close'])
      onOver()
    },
    drop,
    isOver: () => isOver,
    /** @returns {Promise<void>} */
    whenFree: () => new Promise(done => (isFree() ? done() : void waiting.push(done))),
    /** When every message that came before is judged, and done. */
    whenTaken: () => turn,
    /** The page has everything up to here. @param {number} number @returns {boolean} false: it was never told that much */
    confirm(number) {
      if (number < 0 || number > last) return false
      told = told.filter(one => one.number > number)
      return true
    },
    /** Messages of the page; one that comes again counts once. @param {number} first number of the first @param {string[]} texts */
    take(first, texts) {
      for (const [i, text] of texts.entries()) if (first + i >= next) early.set(first + i, text)
      for (let text = early.get(next); text !== undefined; text = early.get(next)) {
        early.delete(next++)
        const one = text
        turn = turn.then(() => onMessage(one))
      }
    },
    /** What a request with messages is answered: whether an answer lasts, the last number, and how much is not confirmed. */
    state() {
      const text = JSON.stringify([answer === null ? 0 : 1, last, told.reduce((sum, one) => sum + one.text.length, 0)])
      return `${text.length}\n${text}`
    },
    /** The page listens. @param {import('./server.mjs').Res} res its head is written @param {number} from @param {boolean} lasts */
    listen(res, from, lasts) {
      endAnswer()
      answer = { res, lasts, since: now(), isWriting: false }
      sent = from
      res.once('close', () => {
        if (answer?.res !== res) return
        answer = null
        seenAt = now()
        letGoOn()
      })
      // The library measures whether something on the way holds back an answer that lasts, so it gets something at once.
      if (lasts && from === last) put(['noop'])
      else void flush()
    },
    /** Time has passed. */
    look() {
      if (answer === null) {
        if (now() - seenAt >= SIGN_OF_LIFE_MS) drop()
      } else if (now() - answer.since >= SIGN_OF_LIFE_MS) {
        answer.lasts = false
        // One that is still being taken is a sign of life itself, and ends after that.
        if (!answer.isWriting) put(['noop'])
      }
    },
  }
}

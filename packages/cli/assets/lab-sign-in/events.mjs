// The signed events a sign-in service of the lab sends the app (webhooks): one queue for each receiver, the tries, and what the app
// answered. What an event says and how it is signed is each service's own (`lab-workos/events.mjs`).
//
//   first    nothing goes out before the app answers for the first time: the app waits for the service, so the service starts first. It
//            asks the receiver's front page until anything answers, or until a boot says that the app does (`open`)
//   order    the first try of each event waits for those before it. A try after a failed one does not hold up the later events
//   tries    the times of Kovo's Stripe stand-in (`DELIVERY`), each signed anew: an app refuses an old signature
//   answer   kept as an excerpt, and named in the log. The service hides in it what no log may show
import { setTimeout as sleep } from 'node:timers/promises'
import { answerExcerpt, DELIVERY } from '../emulate-compat/stripe/webhooks.mjs'

/**
 * @typedef {{ event: string, type: string, url: string, state: 'pending' | 'delivered' | 'failed', attempts: number,
 *   answer: { kind: 'none' } | { kind: 'http', status: number, body: string, bodyChars: number }
 *     | { kind: 'error', reason: string } }} Delivery one event to the app: `body` is the start of its last answer, or the
 *   title of an HTML page, `bodyChars` the whole length
 * @typedef {{ body: string, delivery: Delivery }} Outgoing
 * @typedef {import('../emulate-compat/stripe/webhooks.mjs').DeliveryPolicy} DeliveryPolicy
 */

/** One webhook and what the app answered, as a message names it. @param {Pick<Delivery, 'type' | 'answer'>} delivery */
export function deliveryLine({ type, answer }) {
  switch (answer.kind) {
    case 'http':
      return `${type}: HTTP ${answer.status}${answer.body.trim() === '' ? '' : ` ${answer.body.trim()}`}`
    case 'error':
      return `${type}: no answer (${answer.reason})`
    case 'none':
      return `${type}: not answered yet`
    default:
      throw new Error(`unexpected webhook answer ${JSON.stringify(answer)}`)
  }
}

/** @param {any} error */
const causeOf = error => String(error?.cause?.code ?? error?.name ?? 'error')

/**
 * The queue of one receiver.
 * @param {{ url: string, sign: (body: string) => Record<string, string>, hide: (text: string) => string,
 *   log: (line: string) => void, tried: (delivery: Delivery) => void, policy?: DeliveryPolicy }} receiver `sign`: the headers that
 *   sign a body now; `hide`: takes out of an answer what no log may show; `tried`: gets the event's delivery after each try
 */
export function createSender({ url, sign, hide, log, tried, policy = DELIVERY }) {
  const { retryDelaysMs, timeoutMs } = policy
  const stop = new AbortController()
  let isOpen = false
  const open = () => void (isOpen = true)
  /** @type {Promise<void> | null} the last first try, null before the first event */
  let queue = null

  /** @param {string} to @param {RequestInit} [more] */
  const ask = (to, more) =>
    fetch(to, {
      ...more,
      redirect: 'manual',
      signal: AbortSignal.any([stop.signal, AbortSignal.timeout(timeoutMs)]),
    })
  /** @param {number} ms @returns {Promise<void>} */
  const pause = ms => sleep(ms, undefined, { signal: stop.signal, ref: false })

  /** Any answer counts, as for the boot. An app may take long to start, so there is no end to this. */
  async function untilAppAnswers() {
    while (!isOpen) {
      try {
        const answer = await ask(new URL('/', url).href)
        await answer.body?.cancel()
        open()
      } catch {
        await pause(retryDelaysMs[0])
      }
    }
  }

  /** @param {string} body @returns {Promise<Delivery['answer']>} */
  async function post(body) {
    try {
      const headers = { 'content-type': 'application/json', ...sign(body) }
      const answer = await ask(url, { method: 'POST', headers, body })
      const text = await answer.text()
      return {
        kind: 'http',
        status: answer.status,
        body: answerExcerpt(hide(text)),
        bodyChars: text.length,
      }
    } catch (error) {
      return { kind: 'error', reason: causeOf(error) }
    }
  }

  /** @param {Outgoing} event @param {number} number of the try, 1 for the first @returns {Promise<void>} */
  async function attempt({ body, delivery }, number) {
    const answer = await post(body)
    // Cut off by the stop of the service: the event stays pending, and goes out after the next start.
    if (stop.signal.aborted) return
    const isTaken = answer.kind === 'http' && answer.status >= 200 && answer.status < 300
    const wait = retryDelaysMs[number - 1]
    /** @type {Delivery} */
    const now = {
      ...delivery,
      url,
      answer,
      attempts: delivery.attempts + 1,
      state: isTaken ? 'delivered' : wait === undefined ? 'failed' : 'pending',
    }
    // One line, whatever the app wrote.
    const said = deliveryLine(now).replace(/[\s\p{Cc}]+/gu, ' ')
    log(`event=${now.event} try=${number}/${retryDelaysMs.length + 1} ${said}`)
    tried(now)
    if (now.state === 'pending') void again({ body, delivery: now }, number + 1, wait)
  }

  /** @param {Promise<unknown>} work */
  const orLog = work =>
    work.then(
      () => {},
      error => {
        if (!stop.signal.aborted) log(`event not sent: ${causeOf(error)}`)
      },
    )
  /** @param {Outgoing} event @param {number} number @param {number} wait */
  const again = (event, number, wait) => orLog(pause(wait).then(() => attempt(event, number)))

  return {
    /** The app answers: do not wait for it any more. */
    open,
    /** @param {Outgoing} event */
    send(event) {
      queue ??= orLog(untilAppAnswers())
      queue = queue.then(() => (stop.signal.aborted ? undefined : orLog(attempt(event, 1))))
    },
    close: () => stop.abort(),
  }
}

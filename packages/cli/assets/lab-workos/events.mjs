// WorkOS's events for the app (`events` of the settings), signed as WorkOS signs them. Many apps fill their own tables of users,
// organizations and members from these alone.
//
//   which     every change of what the service keeps is one, whoever made it: it is read off the data before and after (`store.mjs`). A
//             sign-in only notes its time in the account, which is no `user.updated` (E `core/store.ts`, `updateWithSignIn`)
//   content   `{ id, event, data, created_at }`, and `data` is what the API answers for the object. A membership comes without the user
//             and the organization's name (S `EventSchema`; L `organization-membership.interface.ts`), and what is gone as it last was
//   signature `WorkOS-Signature: t=<milliseconds>, v1=<hex HMAC-SHA256 of "<t>.<body>">` (L `signature-provider.ts`)
//   tries     WorkOS makes up to 6 more over 3 days, in a staging environment for several minutes (workos.com/docs/events/data-syncing/
//             webhooks); the lab has those of Kovo's Stripe stand-in (`lab-sign-in/events.mjs`). As at WorkOS, one that fails may arrive
//             after a later one
//   lab file  its organizations, users and memberships are told once, in that order. One the app did not take is told again at the next
//             start, and when a boot asks. Kovo's own account and organization for the check at a boot are never told
//
// An event is on disk with the change it tells of, so a stop loses none.
// Start: `node events.mjs <settings.json>` in the service's own container, with `lab-sign-in/boot-check.mjs`'s way to the lab's gate,
// `waitMs` and `pauseMs` on standard input. The app answers by then. It prints a `Told` as JSON.
import { createHmac } from 'node:crypto'
import { readFileSync, realpathSync } from 'node:fs'
import { setTimeout as sleep } from 'node:timers/promises'
import { fileURLToPath } from 'node:url'
import { isDeepStrictEqual } from 'node:util'
import { throughGate } from '../lab-sign-in/boot-check.mjs'
import { createSender } from '../lab-sign-in/events.mjs'
import { readJsonFile } from '../lab-sign-in/files.mjs'
import { membershipOf } from './memberships.mjs'
import { CHECK_ORGANIZATION_ID, organizationOf } from './organizations.mjs'
import { timeText, userOf } from './sessions.mjs'
import { readSettings } from './settings.mjs'
import { firstMembershipId, newNumber, stateFile } from './store.mjs'
import { CHECK_ID, sessionOf } from './users.mjs'

/**
 * @typedef {import('./store.mjs').Data} Data
 * @typedef {import('./store.mjs').KeptEvent} KeptEvent
 * @typedef {import('../lab-sign-in/events.mjs').Delivery} Delivery
 * @typedef {{ kind: 'told', deliveries: Delivery[] } | { kind: 'failed', said: string }} Told `deliveries`: of the events about the lab
 *   file's accounts
 */

/** The call a boot makes once the app answers. */
export const EVENTS_PATH = '/kovo/events'

/** @param {string} secret @param {string} body @param {number} at milliseconds */
export const signatureOf = (secret, body, at) =>
  `t=${at}, v1=${createHmac('sha256', secret).update(`${at}.${body}`).digest('hex')}`

/** What Kovo makes for its own check. */
const OF_CHECK = [CHECK_ID, CHECK_ORGANIZATION_ID]

/** An address of a person, also as a part of a URL. It begins where a word does, so a long text without one takes no time. */
const ADDRESSES =
  /(?<![\p{L}\p{N}._%+-])[\p{L}\p{N}._%+-]+(?:@|%40)[\p{L}\p{N}-]+(?:\.[\p{L}\p{N}-]+)*/giu

/**
 * What came, changed and went between two lists of one kind.
 * @template {{ id: string }} T
 * @param {T[]} before @param {T[]} after @param {(own: T) => unknown} [compared] what of one counts as a change
 */
function changesOf(before, after, compared = own => own) {
  const old = new Map(before.map(own => [own.id, own]))
  const kept = new Set(after.map(({ id }) => id))
  return {
    created: after.filter(({ id }) => !old.has(id)),
    updated: after.filter(own => {
      const there = old.get(own.id)
      return there !== undefined && !isDeepStrictEqual(compared(there), compared(own))
    }),
    deleted: before.filter(({ id }) => !kept.has(id)),
  }
}

/**
 * The events between two states, in an order in which an app can take them: nothing comes before what it belongs to.
 * @param {Data} before @param {Data} after @param {number} at
 * @returns {{ type: string, id: string, data: object }[]} `id`: of the object
 */
function eventsBetween(before, after, at) {
  const organizations = changesOf(before.organizations, after.organizations)
  const users = changesOf(before.accounts, after.accounts, own => ({ ...own, lastSignInAt: null }))
  const memberships = changesOf(before.memberships, after.memberships)
  const sessions = changesOf(before.sessions, after.sessions)
  /** @template {{ id: string, userId?: string }} T @param {string} type @param {T[]} list @param {(own: T) => object} show */
  const all = (type, list, show) =>
    list
      .filter(({ id, userId }) => !OF_CHECK.some(own => own === id || own === userId))
      .map(own => ({ type, id: own.id, data: show(own) }))
  const ended = { status: 'revoked', ended_at: timeText(at), updated_at: timeText(at) }
  return [
    ...all('organization.created', organizations.created, organizationOf),
    ...all('organization.updated', organizations.updated, organizationOf),
    ...all('user.created', users.created, userOf),
    ...all('user.updated', users.updated, userOf),
    ...all('organization_membership.created', memberships.created, membershipOf),
    ...all('organization_membership.updated', memberships.updated, membershipOf),
    ...all('session.created', sessions.created, sessionOf),
    ...all('session.revoked', sessions.deleted, own => ({ ...sessionOf(own), ...ended })),
    ...all('organization_membership.deleted', memberships.deleted, membershipOf),
    ...all('user.deleted', users.deleted, userOf),
    ...all('organization.deleted', organizations.deleted, organizationOf),
  ]
}

/**
 * What the lab has of its file's accounts, in the order to tell it.
 * @param {Data} data @param {import('./settings.mjs').Settings} settings
 */
function ofLabFile({ organizations, accounts, memberships }, settings) {
  const named = settings.organizations.map(({ id }) => id)
  const people = settings.accounts.map(({ id }) => id)
  const places = settings.accounts.flatMap(own =>
    own.memberships.map(({ organizationId }) => firstMembershipId(own.id, organizationId)),
  )
  /** @template {{ id: string }} T @param {string} type @param {T[]} list @param {string[]} ids @param {(own: T) => object} show */
  const all = (type, list, ids, show) =>
    list.filter(({ id }) => ids.includes(id)).map(own => ({ type, id: own.id, data: show(own) }))
  return [
    ...all('organization.created', organizations, named, organizationOf),
    ...all('user.created', accounts, people, userOf),
    ...all('organization_membership.created', memberships, places, membershipOf),
  ]
}

/**
 * @param {{ settings: import('./settings.mjs').Settings, now: () => number, log: (line: string) => void,
 *   policy?: import('../lab-sign-in/events.mjs').DeliveryPolicy }} lab
 */
export function createEvents({ settings, now, log, policy }) {
  const { events: receiver, apiKey } = settings
  /** The service without a receiver. */
  const nothing = () => {}
  if (receiver === null)
    return {
      follow: { add: nothing, wake: nothing },
      start: nothing,
      tellAgain: nothing,
      close: nothing,
    }
  const { url, types, secret } = receiver

  /** @type {import('./store.mjs').Store} */
  let store
  /** The events that this process has taken up. @type {Set<string>} */
  const taken = new Set()

  /** @param {Data} draft @param {{ type: string, id: string, data: object }[]} said @param {boolean} isOfLabFile */
  function keep(draft, said, isOfLabFile) {
    const at = now()
    for (const { type, id: object, data } of said.filter(({ type }) => types.includes(type))) {
      const id = `event_${newNumber()}`
      draft.events.push({
        labObject: isOfLabFile ? object : null,
        body: JSON.stringify({ id, event: type, data, created_at: timeText(at) }),
        delivery: { event: id, type, url, state: 'pending', attempts: 0, answer: { kind: 'none' } },
      })
    }
  }

  const sender = createSender({
    url,
    policy,
    sign: body => ({ 'WorkOS-Signature': signatureOf(secret, body, now()) }),
    hide: text =>
      text
        .replaceAll(secret, '[webhook secret]')
        .replaceAll(apiKey, '[API key]')
        .replace(ADDRESSES, '[address]'),
    log: line => log(`lab-workos ${line}`),
    tried(delivery) {
      const isOver = delivery.state !== 'pending'
      store.change(draft => {
        // What became of the lab file's accounts is asked later, and every other event stands in the log.
        draft.events = draft.events.flatMap(own => {
          if (own.delivery.event !== delivery.event) return [own]
          if (isOver && own.labObject === null) return []
          return [{ ...own, body: isOver ? '' : own.body, delivery }]
        })
      })
      if (isOver) taken.delete(delivery.event)
    },
  })

  function tellLabFile() {
    store.change(draft => {
      draft.events = draft.events.filter(
        ({ labObject, delivery }) => labObject === null || delivery.state !== 'failed',
      )
      const told = new Set(draft.events.map(({ labObject }) => labObject))
      const untold = ofLabFile(draft, settings).filter(({ id }) => !told.has(id))
      keep(draft, untold, true)
    })
  }

  return {
    /** The hook of the store. @type {import('./store.mjs').Follower} */
    follow: {
      add(before, draft) {
        keep(draft, eventsBetween(before, draft, now()), false)
        // One of the lab file that is gone is made again at the next boot, and is then news to the app.
        const objects = [draft.organizations, draft.accounts, draft.memberships]
        const there = new Set(objects.flat().map(({ id }) => id))
        for (const own of draft.events)
          if (own.labObject !== null && !there.has(own.labObject)) own.labObject = null
        draft.events = draft.events.filter(
          ({ labObject, delivery }) => labObject !== null || delivery.state === 'pending',
        )
      },
      wake() {
        for (const { body, delivery } of store.data().events) {
          if (delivery.state !== 'pending' || taken.has(delivery.event)) continue
          taken.add(delivery.event)
          sender.send({ body, delivery })
        }
      },
    },
    /** Take up what a stop left, and tell the app of the lab file's accounts. @param {import('./store.mjs').Store} opened */
    start(opened) {
      store = opened
      tellLabFile()
    },
    /** The app answers now: tell it what it did not take before. */
    tellAgain() {
      sender.open()
      tellLabFile()
    },
    close: () => sender.close(),
  }
}

/**
 * Have the running service tell the app of the lab file's accounts, and wait until each event is taken or given up.
 * @param {{ settings: import('./settings.mjs').Settings, ask: import('../lab-sign-in/boot-check.mjs').Ask, waitMs: number,
 *   pauseMs: number }} lab `waitMs`: what the boot has left @returns {Promise<Told>}
 */
export async function toldApp({ settings, ask, waitMs, pauseMs }) {
  const end = Date.now() + waitMs
  const { status } = await ask({
    host: settings.host,
    method: 'POST',
    path: EVENTS_PATH,
    headers: { authorization: `Bearer ${settings.apiKey}` },
    body: '',
  })
  if (status !== 200)
    return { kind: 'failed', said: status === 0 ? 'gave no answer' : `answered ${status}` }
  for (;;) {
    /** @type {Data} */
    const { events } = readJsonFile(stateFile(settings))
    const deliveries = events
      .filter(({ labObject }) => labObject !== null)
      .map(({ delivery }) => delivery)
    if (deliveries.every(({ state }) => state !== 'pending') || Date.now() >= end)
      return { kind: 'told', deliveries }
    await sleep(pauseMs)
  }
}

if (
  process.argv[1] !== undefined &&
  realpathSync(process.argv[1]) === fileURLToPath(import.meta.url)
) {
  const { waitMs, pauseMs, ...way } = JSON.parse(readFileSync(0, 'utf8'))
  const settings = readSettings(process.argv[2])
  console.log(JSON.stringify(await toldApp({ settings, ask: throughGate(way), waitMs, pauseMs })))
}

// The organizations, for the app's server: list, get, make, change and remove them, and take the events of their audit log. An
// organization of the lab has no domains: the refusal of `domain_data` says so to an app that sets some.
import {
  assertKept,
  externalIdOf,
  flag,
  invalid,
  metadataAfter,
  notFound,
} from './fields.mjs'
import { isObject } from '../lab-sign-in/jwt.mjs'
import { pageOf } from './lists.mjs'
import { failed, optional, required, timeText, wrongField } from './sessions.mjs'
import { endSessions, newNumber, newOrganization, numberFrom } from './store.mjs'

/** @typedef {import('./fields.mjs').Fields} Fields */

/** The organization of Kovo's own check. Its id follows from its `external_id`, so that the next check finds one that a stopped check left. */
export const CHECK_ORGANIZATION = 'kovo-lab-check'
export const CHECK_ORGANIZATION_ID = numberFrom('org', CHECK_ORGANIZATION)

const KEPT = ['name', 'external_id', 'metadata', 'allow_profiles_outside_organization']

/** @param {import('./store.mjs').Organization} organization */
export const organizationOf = ({ id, name, externalId, metadata, stripeCustomerId, ...own }) => ({
  object: 'organization',
  id,
  name,
  allow_profiles_outside_organization: own.allowsOutsideProfiles,
  domains: [],
  external_id: externalId,
  metadata,
  ...(stripeCustomerId !== null && { stripe_customer_id: stripeCustomerId }),
  created_at: timeText(own.createdAt),
  updated_at: timeText(own.updatedAt),
})

/** @param {Fields} asked */
function nameOf(asked) {
  const name = required(asked, 'name').trim()
  if (name === '') throw wrongField('name_string_required', 'Name must be a non-empty string.')
  return name
}

/** What is wrong with an event, by WorkOS's description of it. @param {Fields} asked */
function errorsOfEvent({ event }) {
  /** @type {{ field: string, code: string }[]} */
  const errors = []
  const must = (
    /** @type {boolean} */ isRight,
    /** @type {string} */ field,
    /** @type {string} */ rule,
  ) => {
    if (!isRight) errors.push({ field, code: `${field.split('.').at(-1)} must be ${rule}` })
  }
  const isText = (/** @type {unknown} */ value) => typeof value === 'string'
  const orNone = (/** @type {unknown} */ value, /** @type {(value: any) => boolean} */ isRight) =>
    value === undefined || value === null || isRight(value)
  /** Somebody or something in the event. @param {unknown} value @param {string} at */
  const party = (value, at) => {
    if (!isObject(value)) return must(false, at, 'an object')
    must(isText(value.id), `${at}.id`, 'a string')
    must(isText(value.type), `${at}.type`, 'a string')
    must(orNone(value.name, isText), `${at}.name`, 'a string')
    must(orNone(value.metadata, isObject), `${at}.metadata`, 'an object')
  }

  if (!isObject(event)) return [{ field: 'event', code: 'event must be an object' }]
  const { action, occurred_at: at, actor, targets, context, metadata, version } = event
  must(isText(action), 'event.action', 'a string')
  must(
    at === undefined || (typeof at === 'string' && !Number.isNaN(Date.parse(at))),
    'event.occurred_at',
    'a valid ISO 8601 date string',
  )
  party(actor, 'event.actor')
  must(Array.isArray(targets), 'event.targets', 'an array')
  if (Array.isArray(targets))
    targets.forEach((target, index) => party(target, `event.targets.${index}`))
  must(isObject(context), 'event.context', 'an object')
  if (isObject(context)) {
    must(isText(context.location), 'event.context.location', 'a string')
    must(orNone(context.user_agent, isText), 'event.context.user_agent', 'a string')
  }
  must(orNone(metadata, isObject), 'event.metadata', 'an object')
  must(orNone(version, Number.isInteger), 'event.version', 'an integer number')
  return errors
}

/** @param {{ store: import('./store.mjs').Store, now: () => number }} lab */
export function createOrganizations({ store, now }) {
  /** @param {string} id */
  function organizationWith(id) {
    const organization = store.data().organizations.find(own => own.id === id)
    if (organization === undefined) throw notFound('Organization', id)
    return organization
  }
  /** @param {string | null} externalId @param {string} [id] the organization that may have it */
  function assertFree(externalId, id) {
    const isTaken = store
      .data()
      .organizations.some(own => own.externalId === externalId && own.id !== id)
    if (externalId !== null && isTaken)
      throw failed(
        400,
        'external_id_already_used',
        'The external_id provided has already been assigned to another organization.',
      )
  }

  return {
    /** @param {URLSearchParams} query */
    list(query) {
      const search = (query.get('search') ?? '').toLowerCase()
      const rows = store
        .data()
        .organizations.filter(
          ({ name }) => !query.has('domains') && name.toLowerCase().includes(search),
        )
      return pageOf(rows, query, organizationOf, { filters: ['domains', 'search'], order: 'normal' })
    },

    /** @param {string} id */
    get: id => organizationOf(organizationWith(id)),

    /** @param {string} externalId */
    getByExternalId(externalId) {
      const organization = store.data().organizations.find(own => own.externalId === externalId)
      if (organization === undefined) throw notFound('Organization', externalId)
      return organizationOf(organization)
    },

    /** @param {Fields} asked */
    create(asked) {
      assertKept(asked, KEPT, 'an organization')
      const externalId = externalIdOf(asked)
      const organization = newOrganization(
        {
          id: externalId === CHECK_ORGANIZATION ? CHECK_ORGANIZATION_ID : `org_${newNumber()}`,
          name: nameOf(asked),
          externalId,
          metadata: metadataAfter({}, asked),
          allowsOutsideProfiles: flag(asked, 'allow_profiles_outside_organization') ?? false,
        },
        now(),
      )
      assertFree(organization.externalId)
      store.change(draft => void draft.organizations.push(organization))
      return organizationOf(organization)
    },

    /** What is not named stays. @param {string} id @param {Fields} asked */
    update(id, asked) {
      assertKept(asked, [...KEPT, 'stripe_customer_id'], 'an organization')
      const there = organizationWith(id)
      const changed = {
        ...there,
        name: 'name' in asked ? nameOf(asked) : there.name,
        externalId: 'external_id' in asked ? externalIdOf(asked) : there.externalId,
        metadata: metadataAfter(there.metadata, asked),
        allowsOutsideProfiles:
          flag(asked, 'allow_profiles_outside_organization') ?? there.allowsOutsideProfiles,
        stripeCustomerId:
          'stripe_customer_id' in asked
            ? optional(asked, 'stripe_customer_id')
            : there.stripeCustomerId,
        updatedAt: now(),
      }
      assertFree(changed.externalId, id)
      store.change(draft => {
        draft.organizations = draft.organizations.map(own => (own.id === id ? changed : own))
      })
      return organizationOf(changed)
    },

    /** The places in it go with it, and the sessions in it. @param {string} id */
    remove(id) {
      organizationWith(id)
      store.change(draft => {
        const members = draft.memberships.filter(({ organizationId }) => organizationId === id)
        draft.organizations = draft.organizations.filter(own => own.id !== id)
        draft.memberships = draft.memberships.filter(own => !members.includes(own))
        for (const { userId } of members) endSessions(draft, userId, id)
      })
    },

    /** An event of an audit log: looked at, and not kept. @param {Fields} asked */
    takeEvent(asked) {
      const { organization_id: id } = asked
      const errors = errorsOfEvent(asked)
      if (typeof id !== 'string')
        throw invalid([
          { field: 'organization_id', code: 'organization_id must be a string' },
          ...errors,
        ])
      if (errors.length > 0) throw invalid(errors)
      organizationWith(id)
      return { success: true }
    },
  }
}

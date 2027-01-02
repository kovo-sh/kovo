// The places of accounts in organizations, for the app's server, and the roles they can have. A membership has one role: WorkOS's
// setting "Multiple roles" is off in the lab. The roles are those of the settings, which every organization has.
import { assertKept, invalid, notFound } from './fields.mjs'
import { pageOf, several } from './lists.mjs'
import { failed, required, timeText, userOf, wrongField } from './sessions.mjs'
import { endSessions, newMembership, newNumber, numberFrom } from './store.mjs'

/** @typedef {import('./fields.mjs').Fields} Fields */

const ROLE_FIELDS = ['role_slug', 'role_slugs']
/** `pending` is a member who was invited, and the lab has no invitations. */
const STATUSES = ['active', 'inactive', 'pending']

/** What an event has of a membership. @param {import('./store.mjs').Membership} membership */
export const membershipOf = ({ id, userId, organizationId, role, status, ...own }) => ({
  object: 'organization_membership',
  id,
  user_id: userId,
  organization_id: organizationId,
  status,
  role: { slug: role },
  roles: [{ slug: role }],
  directory_managed: false,
  custom_attributes: {},
  created_at: timeText(own.createdAt),
  updated_at: timeText(own.updatedAt),
})

/** @param {{ settings: import('./settings.mjs').Settings, store: import('./store.mjs').Store, now: () => number }} lab */
export function createMemberships({ settings, store, now }) {
  /** @param {string} id */
  function membershipWith(id) {
    const membership = store.data().memberships.find(own => own.id === id)
    if (membership === undefined) throw notFound('UserOrganizationMembership', id)
    return membership
  }
  /** @param {string} id */
  function organizationWith(id) {
    const organization = store.data().organizations.find(own => own.id === id)
    if (organization === undefined) throw notFound('Organization', id)
    return organization
  }

  /** The answer of a call. @param {import('./store.mjs').Membership} membership */
  function shown(membership) {
    const user = store.data().accounts.find(own => own.id === membership.userId)
    if (user === undefined) throw new Error('a membership of nobody was to be shown')
    return {
      ...membershipOf(membership),
      organization_name: organizationWith(membership.organizationId).name,
      user: userOf(user),
    }
  }

  /** The role a call names; null: it names none. @param {Fields} asked */
  function roleOf({ role_slug: one, role_slugs: list }) {
    if (one === undefined && list === undefined) return null
    if (one !== undefined && list !== undefined)
      throw wrongField('role_slug_not_supported', 'role_slug and role_slugs exclude each other.')
    const slugs = list ?? [one]
    if (!Array.isArray(slugs) || slugs.some(slug => typeof slug !== 'string' || slug === ''))
      throw wrongField('role_slug_string_required', 'A role must be a non-empty string.')
    const [slug, ...others] = new Set(slugs)
    if (others.length > 0)
      throw failed(
        422,
        'multiple_roles_not_enabled',
        'Multiple roles are not enabled for this environment.',
      )
    if (!settings.roles.some(own => own.slug === slug))
      throw failed(422, 'invalid_role', 'The role is invalid.')
    return slug
  }

  /** @param {string} id @param {Partial<import('./store.mjs').Membership>} changes */
  function change(id, changes) {
    const changed = { ...membershipWith(id), ...changes, updatedAt: now() }
    store.change(draft => {
      draft.memberships = draft.memberships.map(own => (own.id === id ? changed : own))
      if (changed.status !== 'active') endSessions(draft, changed.userId, changed.organizationId)
    })
    return shown(changed)
  }

  /** The roles of the settings, the first one first. */
  const roles = () => {
    const at = timeText(store.data().createdAt)
    return {
      object: 'list',
      data: settings.roles.map(({ slug, permissions }) => ({
        object: 'role',
        id: numberFrom('role', slug),
        slug,
        name: slug,
        description: null,
        type: 'EnvironmentRole',
        resource_type_slug: 'organization',
        permissions,
        created_at: at,
        updated_at: at,
      })),
    }
  }

  return {
    /** Those of an account, of an organization or of both, and only active ones unless asked. @param {URLSearchParams} query */
    list(query) {
      const [userId, organizationId] = [query.get('user_id'), query.get('organization_id')]
      const asked = several(query, 'statuses')
      if (asked.some(status => !STATUSES.includes(status)))
        throw invalid([
          {
            field: 'statuses',
            code: `each value in statuses must be one of the following values: ${STATUSES.join(', ')}`,
          },
        ])
      const statuses = asked.length > 0 ? asked : ['active']
      const rows = store
        .data()
        .memberships.filter(
          own =>
            (!userId || own.userId === userId) &&
            (!organizationId || own.organizationId === organizationId) &&
            statuses.includes(own.status),
        )
      const page = pageOf(rows, query, shown, {
        filters: ['user_id', 'organization_id', 'statuses'],
      })
      if (!userId && !organizationId)
        throw failed(
          400,
          'missing_user_id_or_organization_id',
          'At least one of organization_id or user_id must be provided.',
        )
      return page
    },

    /** @param {string} id */
    get: id => shown(membershipWith(id)),

    /** An active one stays as it is, and a deactivated one is active again, with the role of the call. @param {Fields} asked */
    create(asked) {
      assertKept(asked, ['user_id', 'organization_id', ...ROLE_FIELDS], 'a membership')
      const organizationId = required(asked, 'organization_id')
      const userId = required(asked, 'user_id')
      organizationWith(organizationId)
      if (!store.data().accounts.some(({ id }) => id === userId))
        throw failed(404, 'entities_not_found', 'User or organization not found.', {
          ids: [userId, organizationId],
        })
      const role = roleOf(asked) ?? 'member'
      const there = store
        .data()
        .memberships.find(own => own.userId === userId && own.organizationId === organizationId)
      if (there?.status === 'active') return shown(there)
      if (there !== undefined) return change(there.id, { status: 'active', role })
      const id = `om_${newNumber()}`
      const membership = newMembership(
        { id, userId, organizationId, role, status: 'active' },
        now(),
      )
      store.change(draft => void draft.memberships.push(membership))
      return shown(membership)
    },

    /** Another role, which the next token has. @param {string} id @param {Fields} asked */
    update(id, asked) {
      assertKept(asked, ROLE_FIELDS, 'a membership')
      const there = membershipWith(id)
      const role = roleOf(asked)
      return role === null ? shown(there) : change(id, { role })
    },

    /** @param {string} id */
    remove(id) {
      const { userId, organizationId } = membershipWith(id)
      store.change(draft => {
        draft.memberships = draft.memberships.filter(own => own.id !== id)
        endSessions(draft, userId, organizationId)
      })
    },

    /** One that is so already stays as it is. @param {string} id @param {import('./store.mjs').MembershipStatus} status */
    set(id, status) {
      const there = membershipWith(id)
      return there.status === status ? shown(there) : change(id, { status })
    },

    roles,
    /** @param {string} id */
    rolesOf(id) {
      organizationWith(id)
      return roles()
    },
  }
}

// The calls of an app's server that manage the environment: accounts, organizations, memberships, roles, sessions and the events of
// an audit log. Every one takes the lab's key as `Bearer` and nothing else, and the key is looked at before anything of the request.
// What each answers is in WorkOS's API description (`workos/openapi-spec` 120d54c), and where that leaves something open, in its
// emulator (`workos/emulate` 2feacdf). Every other call of an app's server is unknown here, answers 404 and stands in the log.
import { createMemberships } from './memberships.mjs'
import { createOrganizations } from './organizations.mjs'
import { json } from './page.mjs'
import { failed, fieldsOf } from './sessions.mjs'
import { isSameText } from './store.mjs'
import { createUsers } from './users.mjs'

/**
 * @typedef {{ id: string, query: URLSearchParams, fields: () => import('./fields.mjs').Fields }} Request `id`: what `*` stands for
 * @typedef {[path: string, call: string, answer: (request: Request) => import('./page.mjs').Answer]} Call `call`: its name in the log
 */

/** @type {import('./page.mjs').Answer} */
const EMPTY = { status: 200, code: 'OK', headers: {}, body: '' }

/** @param {string} part of a path. One that is no text of a path names nothing here, as it is. */
function decoded(part) {
  try {
    return decodeURIComponent(part)
  } catch {
    return part
  }
}

/**
 * @param {{ settings: import('./settings.mjs').Settings, store: import('./store.mjs').Store, now: () => number }} lab
 * @returns {[string, import('./server.mjs').Route][]}
 */
export function administration({ settings, store, now }) {
  const users = createUsers({ settings, store, now })
  const organizations = createOrganizations({ store, now })
  const memberships = createMemberships({ settings, store, now })
  const user = '/user_management/users'
  const membership = '/user_management/organization_memberships'

  /** @type {Call[]} */
  const calls = [
    [`GET ${user}`, 'list users', ({ query }) => json(users.list(query))],
    [`POST ${user}`, 'create user', ({ fields }) => json(users.create(fields()), 201)],
    [`GET ${user}/*`, 'get user', ({ id }) => json(users.get(id))],
    [
      `GET ${user}/external_id/*`,
      'get user by external id',
      ({ id }) => json(users.getByExternalId(id)),
    ],
    [`PUT ${user}/*`, 'update user', ({ id, fields }) => json(users.update(id, fields()))],
    [`DELETE ${user}/*`, 'delete user', ({ id }) => (users.remove(id), EMPTY)],
    [
      `GET ${user}/*/sessions`,
      'list sessions',
      ({ id, query }) => json(users.listSessions(id, query)),
    ],
    [
      'POST /user_management/sessions/revoke',
      'revoke session',
      ({ fields }) => json(users.endSession(fields())),
    ],

    ['GET /organizations', 'list organizations', ({ query }) => json(organizations.list(query))],
    [
      'POST /organizations',
      'create organization',
      ({ fields }) => json(organizations.create(fields()), 201),
    ],
    ['GET /organizations/*', 'get organization', ({ id }) => json(organizations.get(id))],
    [
      'GET /organizations/external_id/*',
      'get organization by external id',
      ({ id }) => json(organizations.getByExternalId(id)),
    ],
    [
      'PUT /organizations/*',
      'update organization',
      ({ id, fields }) => json(organizations.update(id, fields())),
    ],
    [
      'DELETE /organizations/*',
      'delete organization',
      ({ id }) => (organizations.remove(id), { ...EMPTY, status: 202 }),
    ],

    [`GET ${membership}`, 'list memberships', ({ query }) => json(memberships.list(query))],
    [
      `POST ${membership}`,
      'create membership',
      ({ fields }) => json(memberships.create(fields()), 201),
    ],
    [`GET ${membership}/*`, 'get membership', ({ id }) => json(memberships.get(id))],
    [
      `PUT ${membership}/*`,
      'update membership',
      ({ id, fields }) => json(memberships.update(id, fields())),
    ],
    [`DELETE ${membership}/*`, 'delete membership', ({ id }) => (memberships.remove(id), EMPTY)],
    [
      `PUT ${membership}/*/deactivate`,
      'deactivate membership',
      ({ id }) => json(memberships.set(id, 'inactive')),
    ],
    [
      `PUT ${membership}/*/reactivate`,
      'reactivate membership',
      ({ id }) => json(memberships.set(id, 'active')),
    ],

    ['GET /authorization/roles', 'list roles', () => json(memberships.roles())],
    [
      'GET /authorization/organizations/*/roles',
      'list roles of organization',
      ({ id }) => json(memberships.rolesOf(id)),
    ],

    [
      'POST /audit_logs/events',
      'audit log event',
      ({ fields }) => json(organizations.takeEvent(fields())),
    ],
  ]
  return calls.map(([path, call, answer]) => [
    path,
    {
      call,
      answer({ authorization, last, query, body, contentType }) {
        if (!isSameText(/^Bearer (.+)$/i.exec(authorization)?.[1], settings.apiKey))
          throw failed(401, 'unauthorized', 'Unauthorized')
        return answer({ id: decoded(last), query, fields: () => fieldsOf(body, contentType) })
      },
    },
  ])
}

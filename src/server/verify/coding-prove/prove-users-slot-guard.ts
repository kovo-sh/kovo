/**
 * `kovo.users` fail-fast slot guard (`layer: verify`). `kovo.users` is a fixed role-slot map (`owner`, `outsider`,
 * `peer`, `admin`, `anon`, `all`, plus the disposable members), NOT an array. A persona id that is no member name
 * ({@link bindsAsUsersKey}) also reads its user (`kovo.users.alice`), left out of the map's key enumeration. The realm
 * membrane guards the script's copy of a registered map like a response view: every own member (an unfilled slot
 * included, so `const { owner, admin } = kovo.users` still yields `undefined`) and every inherited `Object` member
 * reads through; any other string key throws a `TypeError` naming the exact fix instead of a silent `undefined` that
 * explodes one step later as `Cannot read properties of undefined (reading 'fetch')`.
 */
import type { KovoUsers, UserSlot } from './prove-actor-surface.ts'

/**
 * Every own member of the map: a `slot` names one user (`kovo.user('owner')` takes it too), any other `member` does not
 * (reading `disposableUser` claims a pool user). A persona id spelled like either never replaces it.
 */
export const USERS_MEMBERS = {
  owner: 'slot',
  outsider: 'slot',
  peer: 'slot',
  admin: 'slot',
  anon: 'slot',
  all: 'member',
  disposable: 'member',
  disposableUser: 'member',
} as const satisfies Readonly<Record<UserSlot, 'slot'> & Record<Exclude<keyof KovoUsers, UserSlot>, 'member'>>

/**
 * Whether `kovo.users.<id>` reads the persona `id`: not when the name is a map member, one an object or array has (its
 * read means that method), or one the language itself calls (`then`, `toJSON`). `kovo.user(id)` reads those ids.
 */
export const bindsAsUsersKey = (id: string): boolean =>
  !Object.hasOwn(USERS_MEMBERS, id) &&
  !(id in Object.prototype) &&
  !(id in Array.prototype) &&
  id !== 'then' &&
  id !== 'toJSON'

/** Whether `v` is a registered host `kovo.users` map (its hidden persona-id members cross the realm membrane). */
export const isUsersSlotMap = (v: object): boolean => SLOT_MAP_PERSONA_IDS.has(v)

/** Registered host `kovo.users` maps -> the run's `kovo.personas` ids. Weak: a round's map dies with the round. */
const SLOT_MAP_PERSONA_IDS = new WeakMap<object, readonly string[]>()

/** Register a host `kovo.users` map (its realm copy is guarded at the membrane); returns the map unchanged. */
export function registerUsersSlotMap<T extends object>(users: T, personaIds: readonly string[]): T {
  SLOT_MAP_PERSONA_IDS.set(users, Object.freeze([...personaIds]))
  return users
}

/** `[problem, usage]` of a script reading a missing `key` off a guarded realm copy (`kovo.users`, response views). */
export type UsersSlotMiss = (key: string) => readonly [problem: string, usage: string]

/** The fail-fast misuse text of reading a missing key off `v`, or `undefined` when `v` is no registered map. */
export function usersSlotMapMiss(v: object): UsersSlotMiss | undefined {
  const ids = SLOT_MAP_PERSONA_IDS.get(v)
  if (ids === undefined) return undefined
  const members = Object.keys(v)
    // An accessor (the lazy `disposableUser`) is never invoked here: a miss message must not claim a pool slot.
    .map(k => {
      const d = Object.getOwnPropertyDescriptor(v, k)
      return d !== undefined && 'value' in d && d.value === undefined ? `${k} (unfilled)` : k
    })
    .join(', ')
  const slotMap = `kovo.users is a fixed slot map {${members}}`
  return key => {
    const read = `kovo.users.${key}`
    if (key in Array.prototype) {
      const call = typeof Reflect.get(Array.prototype, key) === 'function' ? '(...)' : ''
      return [
        `${slotMap}, not an array: ${read} is not defined`,
        `kovo.users.all.${key}${call} (every persona) | kovo.user('<personaId>') (one persona by id)`,
      ]
    }
    if (ids.includes(key)) {
      return [
        `${slotMap}: ${read} is not the persona of that id, a built-in name wins; look the persona up by id`,
        `kovo.user(${JSON.stringify(key)})`,
      ]
    }
    return [
      `${slotMap}: ${read} is not defined (kovo.personas ids: ${ids.join(', ')})`,
      "const { owner, outsider } = kovo.users | kovo.user('<personaId>') | kovo.users.all.find(u => ...)",
    ]
  }
}

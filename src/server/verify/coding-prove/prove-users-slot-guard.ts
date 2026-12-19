/**
 * `kovo.users` fail-fast slot guard (`layer: verify`). `kovo.users` is a fixed role-slot map (`owner`, `outsider`,
 * `peer`, `admin`, `anon`, `all`, plus the disposable members): NOT an array and NOT keyed by persona id. The realm
 * membrane guards the script's copy of a registered map like a response view: every own member (an unfilled slot
 * included, so `const { owner, admin } = kovo.users` still yields `undefined`) and every inherited `Object` member
 * reads through; any other string key throws a `TypeError` naming the exact fix instead of a silent `undefined` that
 * explodes one step later as `Cannot read properties of undefined (reading 'fetch')`.
 */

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
        `${slotMap}, not keyed by persona id: ${read} is not defined; look the persona up by id`,
        `kovo.user(${JSON.stringify(key)})`,
      ]
    }
    return [
      `${slotMap}: ${read} is not defined (kovo.personas ids: ${ids.join(', ')})`,
      "const { owner, outsider } = kovo.users | kovo.user('<personaId>') | kovo.users.all.find(u => ...)",
    ]
  }
}

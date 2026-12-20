/**
 * Realm copy -> host record identity (`layer: verify`). The realm membrane copies every host data record it hands a
 * script into a fresh realm object (`toRealm`), so a host registry keyed by the host record never sees the object a
 * script hands back (`return res`). The membrane notes each copy here; a host reader resolves a realm value it already
 * holds back to its host source with one `WeakMap` lookup (no realm property read, no getter or Proxy trap runs).
 */

/** Realm copy (or guarded response view) -> the host record it was copied from. Weak on both sides of the realm. */
const HOST_RECORD_OF_REALM_COPY = new WeakMap<object, object>()

/** Record that `copy` is the realm copy of the host record `host` (the membrane's `toRealm`). */
export function noteRealmCopy(copy: object, host: object): void {
  HOST_RECORD_OF_REALM_COPY.set(copy, host)
}

/** The host record a realm value was copied from (`undefined`: not a membrane copy of a host record). */
export function hostRecordOfRealmCopy(value: unknown): object | undefined {
  return value !== null && typeof value === 'object'
    ? HOST_RECORD_OF_REALM_COPY.get(value)
    : undefined
}

/**
 * A script hands a realm copy back to a host capability (`user.fetch(req)`): the membrane snapshots it into a host-owned
 * argument copy (`materializeRealmArgument`). When the realm value is the FROZEN copy of a frozen host record (so the
 * script could not have edited it), the argument copy resolves to that same host record; a Proxy, a spread or any
 * script-built object never does.
 */
export function noteArgumentCopyOfRealmCopy(argumentCopy: object, realmValue: object): void {
  const host = HOST_RECORD_OF_REALM_COPY.get(realmValue)
  if (host !== undefined && Object.isFrozen(realmValue) && Object.isFrozen(host))
    HOST_RECORD_OF_REALM_COPY.set(argumentCopy, host)
}

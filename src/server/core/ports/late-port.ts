/**
 * Late-binding port: a module-level slot a lower layer fills at load time so the consuming layer never
 * imports it. No inert default: reading it unregistered is a composition-root wiring bug and throws.
 */
export function defineLatePort<T>(
  port: string,
  owner: string,
  unregisteredError: (message: string) => Error = message => new Error(message),
): { register(value: T): void; get(): T } {
  let slot: { value: T } | undefined
  return {
    register: value => void (slot = { value }),
    get: () => {
      if (slot) return slot.value
      throw unregisteredError(
        `${port} is not registered: load ${owner} in the composition root first.`,
      )
    },
  }
}

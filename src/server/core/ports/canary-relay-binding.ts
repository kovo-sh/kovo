/**
 * The AF_UNIX relay sockets the canary brokers of this process hold (`boundary/transport/canary-broker.ts` binds them,
 * `startListener({ relaySocketPath })`). A live socket alone does not say whose it is: a farm's own demultiplexer listens
 * on one with no canary behind it. A broker's binding does, whether or not the environment names the socket.
 *
 * One process loads this module twice (natively and in the SSR bundle, see `core/js/module-copy-brand.ts`), so the
 * bindings live in a process-wide registry: a reader in one copy sees a broker of the other.
 */
const BINDINGS = Symbol.for('kovo.canaryRelayBindings')

/** Socket path to how many bindings hold it; a path without one has no entry. */
function bindings(): Map<string, number> {
  const g = globalThis as Record<symbol, Map<string, number> | undefined>
  return (g[BINDINGS] ??= new Map())
}

/** Called before the bind, so no reader sees a broker's live socket unregistered. */
export function registerCanaryRelayBinding(socketPath: string): void {
  const held = bindings()
  held.set(socketPath, (held.get(socketPath) ?? 0) + 1)
}

/** Drops one binding of `socketPath`: once per {@link registerCanaryRelayBinding}, when its listener failed or closed. */
export function unregisterCanaryRelayBinding(socketPath: string): void {
  const held = bindings()
  const left = (held.get(socketPath) ?? 0) - 1
  if (left > 0) held.set(socketPath, left)
  else held.delete(socketPath)
}

export function hasActiveCanaryRelayBinding(): boolean {
  return bindings().size > 0
}

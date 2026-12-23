/**
 * Error identity across module copies. One Kovo server process loads this code twice: natively (`scripts/serve.ts`,
 * which composes the runtime and its services) and inside the SSR bundle (the RPC handlers and the run engine). A typed
 * error a service throws is therefore an instance of the OTHER copy's class, and a plain `instanceof` erases its type.
 *
 * A class that crosses that seam calls this from its static block with a stable tag. `instanceof` on the class then
 * asks whether the value descends from any copy's class with that tag. The tags live in a process-wide registry, never
 * on the error, so an object a sandboxed script builds cannot claim one. A subclass that is matched itself needs its own
 * tag; without one it keeps the ordinary `instanceof`. The invariant `typed-errors-across-module-copies`
 * (`scripts/static-invariants/`) fails on a class that crosses untagged.
 */
export function brandAcrossModuleCopies(cls: { readonly prototype: Error }, tag: string): void {
  const copies = prototypesTagged(tag)
  copies.add(cls.prototype)
  Object.defineProperty(cls, Symbol.hasInstance, {
    value(this: unknown, value: unknown): boolean {
      if (this !== cls) return Function.prototype[Symbol.hasInstance].call(this, value)
      if (typeof value !== 'object' || value === null) return false
      let proto: object | null = Object.getPrototypeOf(value)
      while (proto !== null && !copies.has(proto)) proto = Object.getPrototypeOf(proto)
      return proto !== null
    },
  })
}

const REGISTRY = Symbol.for('kovo.typedErrorPrototypes')

/** The prototypes every module copy of the class tagged `tag` registered in this process. */
function prototypesTagged(tag: string): WeakSet<object> {
  const g = globalThis as Record<symbol, Map<string, WeakSet<object>> | undefined>
  const registry = (g[REGISTRY] ??= new Map())
  const known = registry.get(tag) ?? new WeakSet<object>()
  registry.set(tag, known)
  return known
}

/**
 * Error identity across module copies. One Kovo server process loads this code twice: natively (`scripts/serve.ts`,
 * which composes the runtime and its services) and inside the SSR bundle (the RPC handlers). A typed error a service
 * throws is therefore an instance of the OTHER copy's class, and a plain `instanceof` in a handler erases its type.
 * A class that crosses that seam carries a process-wide `Symbol.for` brand on its prototype and answers `instanceof`
 * from it.
 */
export function hasModuleCopyBrand(value: unknown, brand: symbol): boolean {
  return typeof value === 'object' && value !== null && Reflect.get(value, brand) === true
}

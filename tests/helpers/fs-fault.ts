/**
 * Fails real `node:fs` calls with a system error the kernel can return at any time (`EMFILE`, `EIO`), for the paths
 * `when` picks. Every other call reaches the real filesystem. Dispose it to restore `node:fs`.
 */
import fs from 'node:fs'
import { syncBuiltinESMExports } from 'node:module'

export function failFs(
  method: 'openSync' | 'lstatSync' | 'rmSync',
  code: 'EMFILE' | 'EIO',
  when: (path: string) => boolean,
): Disposable {
  const real = fs[method] as (...args: unknown[]) => unknown
  const install = (fn: unknown): void => {
    Object.assign(fs, { [method]: fn })
    syncBuiltinESMExports()
  }
  install((...args: unknown[]) => {
    const path = String(args[0])
    if (!when(path)) return real(...args)
    const syscall = method.replace('Sync', '')
    throw Object.assign(new Error(`${code}: injected, ${syscall} '${path}'`), {
      code,
      syscall,
      path,
    })
  })
  return { [Symbol.dispose]: () => install(real) }
}

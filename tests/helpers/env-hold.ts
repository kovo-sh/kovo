/**
 * Refcounted `process.env` holds for shared test harnesses whose handles overlap and dispose in any order (seam cells,
 * seam pools): the first hold on a key snapshots its prior value, every hold sets it, and the last release restores
 * the snapshot (deleting a key that was absent). A file that disposes every handle it created therefore ends with the
 * env it started with, so the warm fast-test driver never flags it `process.env-leak` and re-runs it isolated.
 *
 * A held key whose live value no longer matches its hold was reset underneath it (the warm driver swaps in the next
 * file's env, or a test restored its own override), so that hold is stale: the next hold starts a fresh one and the
 * stale handles release nothing. One file's undisposed handle therefore never pins a later file's restore.
 *
 * Two live holds on one key must agree on its value: a conflicting hold throws instead of silently clobbering.
 * For one-shot scoped overrides (LIFO by construction) use `withEnv` (`with-env.ts`).
 */

type EnvOverrides = Readonly<Record<string, string | undefined>>

interface KeyHold {
  readonly value: string | undefined
  readonly prior: string | undefined
  count: number
}

const holds = new Map<string, KeyHold>()

const readEnv = (key: string): string | undefined =>
  Object.hasOwn(process.env, key) ? process.env[key] : undefined

const setEnv = (key: string, value: string | undefined): void => {
  if (value === undefined) delete process.env[key]
  else process.env[key] = value
}

/** The key's hold, unless its live value was reset underneath it (then the stale hold is dropped). */
function liveHold(key: string): KeyHold | undefined {
  const held = holds.get(key)
  if (held === undefined || readEnv(key) === held.value) return held
  holds.delete(key)
  return undefined
}

export function holdEnv(overrides: EnvOverrides): Disposable {
  const entries = Object.entries(overrides)
  for (const [key, value] of entries) {
    const held = liveHold(key)
    if (held && held.value !== value)
      throw new Error(
        `env-hold: ${key} is held as ${JSON.stringify(held.value)}, cannot hold ${JSON.stringify(value)}`,
      )
  }
  const mine = entries.map(([key, value]): readonly [string, KeyHold] => {
    let held = holds.get(key)
    if (held) held.count += 1
    else holds.set(key, (held = { value, prior: readEnv(key), count: 1 }))
    setEnv(key, value)
    return [key, held]
  })
  let released = false
  return {
    [Symbol.dispose]() {
      if (released) return
      released = true
      for (const [key, held] of mine) {
        if (holds.get(key) !== held) continue
        held.count -= 1
        if (held.count > 0) continue
        holds.delete(key)
        setEnv(key, held.prior)
      }
    },
  }
}

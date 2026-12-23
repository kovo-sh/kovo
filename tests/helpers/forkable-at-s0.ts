/**
 * The `forkability` answer of an in-memory fork port: a target the real `attestS0Forkability` mints as forkable, its
 * survey answered by the fake itself (a fake universe has no engine to read).
 */
import { attestS0Forkability } from '../../src/server/runtime/lab/lab-s0-forkability.ts'
import type { S0Reading } from '../../src/server/runtime/lab/lab-s0-forkability.ts'

export const forkableAtS0 = (signal: AbortSignal): Promise<S0Reading> =>
  attestS0Forkability({
    exec: { run: argv => Promise.reject(new Error(`no engine to run ${argv.join(' ')}`)) },
    survey: () => Promise.resolve({ kind: 'forkable' }),
    signal,
  })

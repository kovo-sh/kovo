/** Runs `changing-network-sign-in.ts` in a network namespace of its own, as the user who runs the tests. */
import { spawnSync } from 'node:child_process'
import { join } from 'node:path'
import type { TestContext } from 'node:test'
import type { SCENES } from './changing-network-sign-in.ts'
import { spawnAsync } from './spawn-async.ts'

/** What became of the sign-in, and every request that reached the app. */
export interface SeenSignIn {
  /** The chosen request met the change. */
  readonly changed: boolean
  readonly asked: readonly string[]
  readonly writes: readonly string[]
  /** How many of them carried the password. */
  readonly passwords: number
  readonly ended:
    | { readonly kind: 'signed_in' }
    | {
        readonly kind: 'failed'
        readonly code: string
        readonly message: string
        readonly cause: string | null
      }
}

// Not as root in there: Chromium keeps its sandbox. The capabilities count in that namespace alone.
const OWN_NETWORK = ['--user', '--net', '--map-current-user', '--keep-caps']

/** Why no namespace whose network a test may change can be made here; null when one can. */
export function ownNetworkGap(): string | null {
  const steps = [
    'ip link add changed0 type dummy',
    'ip link set lo up',
    'tc qdisc add dev lo root netem loss 100%',
  ].join(' && ')
  const tried = spawnSync('unshare', [...OWN_NETWORK, 'sh', '-c', steps], { encoding: 'utf8' })
  if (tried.status === 0) return null
  return `no network namespace for this test: ${tried.error?.message ?? tried.stderr.trim()}`
}

/** Marks the one line of the program's output that holds what it saw. */
export const SEEN = 'SEEN '

export async function signInWhileNetworkChanges(
  t: TestContext,
  scene: keyof typeof SCENES,
): Promise<SeenSignIn> {
  const program = join(import.meta.dirname, 'changing-network-sign-in.ts')
  // Else the test runner of this process takes the program for one of its own files.
  const { NODE_TEST_CONTEXT: _, ...env } = process.env
  const args = [...OWN_NETWORK, process.execPath, program, scene]
  const said = await spawnAsync(t, 'unshare', args, { cwd: process.cwd(), env, signal: t.signal })
  const line = said.stdout.split('\n').find(text => text.startsWith(SEEN))
  if (line === undefined)
    throw new Error(`the sign-in said nothing:\n${said.stdout}\n${said.stderr}`)
  return JSON.parse(line.slice(SEEN.length)) as SeenSignIn
}

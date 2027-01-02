/**
 * SANDBOX-RULE for the `S_0` freeze of a live sibling (`layer: runtime`): what `pause`, `unpause`, `diff` and `commit` may
 * name. A target is always one full engine id, never a name a recreated container could take over. `commit` only writes
 * the host-minted image {@link mintS0ImageName} names, never rewrites its config (`--change` stays refused), and never
 * lets the engine drop the freeze's own pause (`--pause=false` is required).
 */
import { randomBytes } from 'node:crypto'
import { isFullContainerId } from '../sandbox/container-supervisor-contract.ts'

export type S0FreezeVerb = 'pause' | 'unpause' | 'diff' | 'commit'

/** A fresh name for a sibling's committed rootfs: tagged, so `image rm` echoes it and its claim can be settled. */
export const mintS0ImageName = (): string => `kovo-lab-s0:${randomBytes(12).toString('hex')}`

/** Whether a run committed this image itself: it holds the state of that run, and goes with it. */
export const isS0ImageName = (name: string | undefined): boolean =>
  // @syntactic-regex: wire-grammar `mintS0ImageName` — the one OCI `name:tag` it writes
  name !== undefined && /^kovo-lab-s0:[0-9a-f]{24}$/.test(name)

/** Why the freeze argv is refused, or `null`. `pauseFlags` is every `--pause` value the argv carried. */
export function s0FreezeProblem(
  verb: S0FreezeVerb,
  argv: { readonly positionals: readonly string[]; readonly pauseFlags: readonly string[] },
  role: string,
): string | null {
  if (role !== 'lab') return `${verb} is not admitted for role ${role}`
  const { positionals, pauseFlags } = argv
  const [first, image, ...rest] = positionals
  switch (verb) {
    case 'pause':
    case 'unpause':
      return positionals.length > 0 && positionals.every(isFullContainerId)
        ? null
        : `${verb} takes full 64-hex container ids`
    case 'diff':
      return positionals.length === 1 && isFullContainerId(first)
        ? null
        : 'diff takes one full 64-hex container id'
    case 'commit':
      if (pauseFlags.length !== 1 || pauseFlags[0] !== 'false')
        return 'commit requires --pause=false'
      return isFullContainerId(first) && isS0ImageName(image) && rest.length === 0
        ? null
        : 'commit takes one full 64-hex container id and one kovo-lab-s0 image'
    default:
      return assertNever(verb)
  }
}

function assertNever(value: never): never {
  throw new Error(`Unhandled S_0 freeze verb ${JSON.stringify(value)}`)
}

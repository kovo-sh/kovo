/**
 * The guest's witness directory in the containers of a pod (`layer: runtime`): a bind of the guest's own `tmpfs`, at the
 * same path in each. A container on the host's engine gets none, and none ever shadows, splits or adds a directory to
 * a mount of the container's own.
 */
import { posix } from 'node:path'
import { assertNever } from '../../../shared/run-status.ts'
import type { EngineEndpoint } from '../../core/ports/engine-endpoint.ts'
import { VM_GUEST_WITNESS } from './vm/vm-guest-witness-agent.ts'

/** Whether live mount `m` sits at, above or below `target` (a fork-owned bind there would shadow or split it). */
export function occupies(m: { readonly target: string }, target: string): boolean {
  const [a, b] = [posix.normalize(m.target), posix.normalize(target)]
  return a === b || b.startsWith(`${a}/`) || a.startsWith(`${b}/`)
}

/** The `--mount` values a container on `endpoint`, which has `mounts` of its own, gets beside them. */
export function witnessMountsOn(
  endpoint: Pick<EngineEndpoint, 'kind'>,
  mounts: readonly { readonly target: string }[],
): string[] {
  const { kind } = endpoint
  const { dir } = VM_GUEST_WITNESS
  switch (kind) {
    case 'host':
      return []
    case 'guest':
      return mounts.some(m => occupies(m, dir)) ? [] : [`type=bind,source=${dir},target=${dir}`]
    default:
      return assertNever(kind)
  }
}

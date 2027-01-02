/**
 * A pool scheduler replaced at its process edge, for one pool-op.mts operation: `pick` places on `n1`, `remote-exec`
 * answers `value` as the operation's node would, `forge` changed.
 */
import {
  packJson,
  POOL_OP_ANSWER,
  questionId,
  unpackJson,
} from '../../scripts/lib/pool-op-wire.mts'
import type { PoolOpReply, PoolOpRequest } from '../../scripts/lib/pool-op-wire.mts'
import type { SchedulerSpawn } from '../../scripts/lib/post-job-remote-offload.mts'

const flag = (args: readonly string[], name: string) => args[args.indexOf(name) + 1] ?? ''

/** The script and the packed request of a `remote-exec`'s command. */
export function askedOf(args: readonly string[]) {
  const [, script = '', packed = ''] = /^node '([^']+)' '([^']+)'$/.exec(flag(args, '--cmd')) ?? []
  return { script, packed, request: unpackJson(packed) as PoolOpRequest }
}

export const answering =
  (
    value: unknown,
    forge: Partial<PoolOpReply> = {},
    onRun: (timeoutMs: number) => void = () => {},
  ): SchedulerSpawn =>
  (args, opts) => {
    if (args[0] === 'pick')
      return { status: 0, stdout: '{"action":"place","node":"n1","host":"n1"}', stderr: '' }
    if (args[0] !== 'remote-exec') return { status: 0, stdout: '{}', stderr: '' }
    onRun(opts.timeoutMs)
    const { script, packed, request } = askedOf(args)
    const own = { script, code: flag(args, '--base-ref'), tree: request.tree }
    const reply: PoolOpReply = { ...own, question: questionId(packed), value, ...forge }
    return { status: 0, stdout: '{}', stderr: `${POOL_OP_ANSWER}${packJson(reply)}` }
  }

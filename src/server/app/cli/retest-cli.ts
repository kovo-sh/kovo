/**
 * `kovo retest --run <id> --finding <id> --wait [--lab-origin <origin>] [--json]` (c58 M6): `$0` re-execution of a
 * confirmed finding's persisted proof against the current target, printed as ONE redacted `kovo.agent/v1` envelope.
 * The retest port has no model port at all: the persisted prove script is re-settled by the untouched confirmation
 * kernel (`retestReplaySpec`), so `data.llmCalls` is structurally `0`.
 *
 * `--lab-origin` replays onto a restarted loopback lab: the recorded artifact origin (logical) is remapped onto the
 * new ephemeral port (physical) through a grant-scoped `createGrantLoopbackOriginRemap`, so admission, scope, jars,
 * and recording keep seeing the recorded origin. A non-loopback / non-HTTP origin is refused at construction.
 *
 * Exit algebra: `fixed` -> `ok` (0), `reproduced` -> `findings_or_reproduced` (2), else `inconclusive` (7). `fixed`
 * additionally needs a passing control leg (the target answered the replay); a `fixed` without one is `inconclusive`.
 */
import { parseArgs } from 'node:util'
import { z } from 'zod'
import type {
  AgentEnvelope,
  AgentEnvelopeInput,
  AgentExitStatus,
} from '../../../shared/agent-contract/index.ts'
import { assertNever } from '../../../shared/run-status.ts'
import {
  createGrantLoopbackOriginRemap,
  type GrantLoopbackOriginRemap,
} from '../../boundary/transport/broker-origin-remap.ts'
import { BrokerDenied } from '../../boundary/transport/broker-types.ts'
import type { RetestReplayResult } from '../../verify/replay/replay-verifier.ts'
import { type AgentEnvelopeSink, emitAgentEnvelope } from './agent-envelope.ts'

const COMMAND = 'kovo retest'
const USAGE =
  'Usage: kovo retest --run <id> --finding <id> --wait [--lab-origin <http://127.0.0.1:port>] [--json]'

export interface RetestCliRequest {
  readonly runId: string
  readonly findingId: string
  /** Grant-scoped loopback remap for this retest only; `null` replays against the recorded origin. */
  readonly originRemap: GrantLoopbackOriginRemap | null
  readonly signal: AbortSignal
}

export interface RetestCliPorts {
  /** The finding's recorded prove-artifact origin (the remap's logical origin); `null` = no prove artifact. */
  readonly artifactOrigin: (runId: string, findingId: string) => Promise<string | null>
  /** `$0` retest of one finding under its run's retest grant (with `originRemap` bound to that grant). */
  readonly retest: (request: RetestCliRequest) => Promise<RetestReplayResult>
  readonly signal: AbortSignal
  readonly sink: AgentEnvelopeSink
  readonly now: () => number
}

const controlLegSchema = z.object({
  passed: z.boolean(),
  answered: z.int().nonnegative(),
  exchanges: z.int().nonnegative(),
})

type ParsedArgs =
  | {
      readonly kind: 'ok'
      readonly runId: string
      readonly findingId: string
      readonly labOrigin: string | null
    }
  | { readonly kind: 'usage'; readonly message: string }

function parseRetestArgs(argv: readonly string[]): ParsedArgs {
  let values: { run?: string; finding?: string; 'lab-origin'?: string; wait?: boolean }
  try {
    values = parseArgs({
      args: [...argv],
      options: {
        run: { type: 'string' },
        finding: { type: 'string' },
        'lab-origin': { type: 'string' },
        wait: { type: 'boolean' },
        json: { type: 'boolean' },
      },
      strict: true,
    }).values
  } catch (err) {
    if (!(err instanceof TypeError)) throw err
    return { kind: 'usage', message: err.message }
  }
  const runId = values.run?.trim() ?? ''
  const findingId = values.finding?.trim() ?? ''
  if (!runId || !findingId) return { kind: 'usage', message: '--run and --finding are required' }
  if (values.wait !== true) {
    return { kind: 'usage', message: '--wait is required (the retest settles synchronously)' }
  }
  return { kind: 'ok', runId, findingId, labOrigin: values['lab-origin']?.trim() || null }
}

/** Retest verdict -> agent status; a `fixed` without a passing control leg is never reported as fixed. */
function retestStatus(result: RetestReplayResult): AgentExitStatus {
  switch (result.verdict) {
    case 'fixed':
      return result.replay.outcome.controlPassed ? 'ok' : 'inconclusive'
    case 'reproduced':
      return 'findings_or_reproduced'
    case 'inconclusive':
      return 'inconclusive'
    default:
      return assertNever(result.verdict)
  }
}

/** `kovo retest --wait`: the envelope is the only output; the process exit code is its `exitCode`. */
export async function runRetestCli(
  argv: readonly string[],
  ports: RetestCliPorts,
): Promise<AgentEnvelope> {
  const startedAt = ports.now()
  const args = parseRetestArgs(argv)
  const emit = (rest: Omit<AgentEnvelopeInput, 'command' | 'telemetry'>): AgentEnvelope =>
    emitAgentEnvelope(
      {
        command: COMMAND,
        ...rest,
        telemetry: {
          durationMs: Math.max(0, ports.now() - startedAt),
          runId: args.kind === 'ok' ? args.runId : null,
        },
      },
      ports.sink,
    )
  if (args.kind === 'usage') {
    return emit({
      status: 'usage',
      data: { verdict: null },
      warnings: [{ code: 'usage', message: args.message }],
      remediation: [{ code: 'usage', message: USAGE, command: null }],
    })
  }
  const base = { runId: args.runId, findingId: args.findingId, llmCalls: 0 }
  let originRemap: GrantLoopbackOriginRemap | null = null
  if (args.labOrigin) {
    const logical = await ports.artifactOrigin(args.runId, args.findingId)
    if (logical === null) {
      return emit({
        status: 'inconclusive',
        data: {
          ...base,
          verdict: 'inconclusive',
          reasonCode: 'no_prove_artifact',
          originRemap: null,
        },
        warnings: [
          {
            code: 'no_prove_artifact',
            message: 'The finding has no persisted prove artifact to replay.',
          },
        ],
        remediation: [],
      })
    }
    const physical = URL.canParse(args.labOrigin) ? new URL(args.labOrigin).origin : args.labOrigin
    if (physical !== logical) {
      try {
        originRemap = createGrantLoopbackOriginRemap({
          logicalOrigin: logical,
          physicalOrigin: args.labOrigin,
        })
      } catch (err) {
        if (!(err instanceof BrokerDenied)) throw err
        return emit({
          status: 'usage',
          data: { ...base, verdict: null, originRemap: null },
          warnings: [{ code: 'origin_remap_refused', message: err.message }],
          remediation: [{ code: 'usage', message: USAGE, command: null }],
        })
      }
    }
  }
  const remapData = originRemap
    ? { logicalOrigin: originRemap.logicalOrigin, physicalOrigin: originRemap.physicalOrigin }
    : null
  let result: RetestReplayResult
  try {
    result = await ports.retest({
      runId: args.runId,
      findingId: args.findingId,
      originRemap,
      signal: ports.signal,
    })
  } catch (err) {
    const interrupted = ports.signal.aborted
    return emit({
      status: interrupted ? 'interrupted' : 'error',
      data: { ...base, verdict: null, originRemap: remapData },
      warnings: [
        {
          code: interrupted ? 'interrupted' : 'retest_failed',
          message: err instanceof Error ? err.message : String(err),
        },
      ],
      remediation: [],
    })
  }
  const status = retestStatus(result)
  const controlLeg = controlLegSchema.safeParse(result.replay.evidencePayload.controlLeg)
  const verdict = status === 'inconclusive' ? 'inconclusive' : result.verdict
  const controlDowngrade = result.verdict === 'fixed' && status === 'inconclusive'
  return emit({
    status,
    data: {
      ...base,
      verdict,
      reasonCode: controlDowngrade
        ? 'control_leg_unverified'
        : (result.replay.outcome.reason ?? null),
      controlLeg: {
        passed: result.replay.outcome.controlPassed,
        answered: controlLeg.success ? controlLeg.data.answered : null,
      },
      exchanges: result.replay.exchanges.length,
      evidenceSha256: result.replay.evidenceSha256,
      originRemap: remapData,
    },
    warnings: controlDowngrade
      ? [
          {
            code: 'control_leg_unverified',
            message: 'Refuted without a passing control leg; not reported fixed.',
          },
        ]
      : [],
    remediation:
      status === 'inconclusive'
        ? [
            {
              code: 'check_lab',
              message:
                'Confirm the lab is up (kovo doctor) and rerun the retest against its current origin.',
              command: 'kovo doctor --json',
            },
          ]
        : [],
  })
}

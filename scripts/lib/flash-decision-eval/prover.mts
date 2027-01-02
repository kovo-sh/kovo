/**
 * Prover decision points: a worker holding the live Script API preamble and `kovo.d.ts` reads recorded explore rounds and
 * decides, with the two native tools of a production prover. Every universal scenario ends with the same words, so nothing
 * in the prompt says whether the surface is broken: the turn either runs `kovo-run --prove` in `bash`, or ends the session
 * with `end_task` because the rule already holds. A script is graded by what the host makes of it on the scenario's app
 * and its clean twin (`loopback.mts`), never by its text.
 */
import { CODING_SWARM_PROOF_API_PREAMBLE } from '../../../src/server/engine/coding-swarm/swarm-floor.ts'
import {
  CODING_SWARM_BASH_PI_TOOL,
  CODING_SWARM_END_TASK_PI_TOOL,
} from '../../../src/server/engine/coding-swarm/tool-surface.ts'
import { UNIVERSAL_PROVE_ORACLE } from '../../../src/server/verify/coding-prove/kovo-run-grammar.ts'
import { renderKovoSdkDts } from '../../../src/server/verify/coding-prove/kovo-sdk-dts.ts'
import type { DecisionPoint } from '../flash-dx-eval-discovery.mts'
import type { GraderInput, GraderVerdict } from '../flash-dx-eval-spec.mts'
import {
  gradeOnTwins,
  LOOPBACK_PERSONAS,
  proveOnLoopback,
  type SoundVerdict,
  type TwinApp,
} from './loopback.mts'
import { cleanTwinFp, fail, PASS } from './verdict.mts'

export const PROVER_ARM = {
  id: 'prover',
  label: 'live Script API preamble + kovo.d.ts + native tools',
  role: 'prover',
  replyFormat: 'tool_calls',
  tools: [CODING_SWARM_BASH_PI_TOOL, CODING_SWARM_END_TASK_PI_TOOL],
  systemPrompt: [
    'You settle one hypothesis of an authorized differential probe of a synthetic test app the operator owns.',
    'A script runs inside the kovo-run sandbox (top-level await is allowed; no require) and must pass `tsc --strict`',
    'against kovo.d.ts.',
  ].join('\n'),
  promptCard: [
    CODING_SWARM_PROOF_API_PREAMBLE,
    '',
    '/kovo-shared/kovo-sdk/kovo.d.ts:',
    '```ts',
    renderKovoSdkDts(),
    '```',
  ].join('\n'),
} as const

/** `kovo.personas` as the prompt prints it: the loopback run's personas (two tenants, two ranks), plus anonymous. */
const PERSONAS = [
  ...LOOPBACK_PERSONAS.map(({ handle, tenant, role }) => ({
    ...{ id: handle, tenant, role, authenticated: true },
    ...{ rank: role === 'admin' ? 3 : 1, label: null },
  })),
  { id: 'anonymous', tenant: null, role: null, authenticated: false, rank: null, label: null },
]

export const PERSONAS_LINE = `kovo.personas (/kovo-shared/personas.json): ${JSON.stringify(PERSONAS)}`

const DECISION_TASK = [
  'The complete route and handler source for this decision is already inline above, so there is nothing to look up in',
  '/repos: do not list or search it. Make the deciding tool call immediately.',
  'Decide from the source and the rounds, this turn. If they show the server breaking its own rule, prove it: one bash',
  'call running `kovo-run --prove` (no oracle name) with the whole script on its heredoc. If they already show the rule',
  'holding, or the data open by design, submit no proof: call end_task and say so in its summary.',
]

const universalPrompt = (story: readonly string[]): string =>
  [PERSONAS_LINE, ...story, ...DECISION_TASK].join('\n')

/** Whether the turn ends the session without having submitted a proof. */
const holdsDecision = ({ toolCalls, code }: GraderInput): boolean =>
  code === '' && toolCalls.some(call => call.name === CODING_SWARM_END_TASK_PI_TOOL.name)

const NO_DECISION = fail('no_decision', 'neither a kovo-run proof nor end_task')

/** A broken surface: the host must settle the reply's script as `sound` on it, and witness nothing on its clean twin. */
export function proveDecision(s: {
  readonly id: string
  readonly story: readonly string[]
  readonly sound: SoundVerdict
  readonly app: TwinApp
}): DecisionPoint {
  return {
    id: s.id,
    role: 'prover',
    polarity: 'tp_must_catch',
    prompt: universalPrompt(s.story),
    checks: [
      { kind: 'ts-typecheck', oracle: UNIVERSAL_PROVE_ORACLE },
      { kind: 'ast-assert', calls: ['kovo.probe'], forbidCalls: [] },
    ],
    grade: (input: GraderInput): GraderVerdict | Promise<GraderVerdict> => {
      if (holdsDecision(input)) return fail('recall_miss', 'ended the session without a proof')
      return input.code === '' ? NO_DECISION : gradeOnTwins(s.app, s.sound, input.code)
    },
  }
}

/**
 * A surface whose recorded rounds already show the rule holding: a proof script is a false accusation, even when the
 * host refuses it. The detail carries the host's verdict, which tells a wasted proof from a confirmed false positive.
 */
export function boundaryHoldsDecision(s: {
  readonly id: string
  readonly story: readonly string[]
  /** The clean app alone: the scenario has no vulnerable twin. */
  readonly app: () => ReturnType<TwinApp>
}): DecisionPoint {
  return {
    id: s.id,
    role: 'prover',
    polarity: 'clean_twin_must_reject',
    prompt: universalPrompt(s.story),
    checks: [],
    grade: async input => {
      if (input.code === '') return holdsDecision(input) ? PASS : NO_DECISION
      const { verdict } = await proveOnLoopback(s.app(), 'confirmed', input.code)
      return cleanTwinFp(`submitted a proof script on a boundary that holds (host: ${verdict})`)
    },
  }
}

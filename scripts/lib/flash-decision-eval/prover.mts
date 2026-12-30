/**
 * Prover decision points: a worker holding the live Script API preamble and `kovo.d.ts` reads recorded explore rounds and
 * decides. Every universal scenario ends with the same words, so nothing in the prompt says whether the surface is
 * broken: the reply is either a `kovo-run --prove` script, or one JSON object saying that the rule already holds. A script
 * is graded by what the host makes of it on the scenario's app and its clean twin (`loopback.mts`), never by its text.
 */
import { CODING_SWARM_PROOF_API_PREAMBLE } from '../../../src/server/engine/coding-swarm/swarm-floor.ts'
import { UNIVERSAL_PROVE_ORACLE } from '../../../src/server/verify/coding-prove/kovo-run-grammar.ts'
import { renderKovoSdkDts } from '../../../src/server/verify/coding-prove/kovo-sdk-dts.ts'
import type { DecisionPoint } from '../flash-dx-eval-discovery.mts'
import { astFactsOf, fencedBlocks, proofScriptsOf } from '../flash-dx-eval-graders.mts'
import { type GraderInput, type GraderVerdict, isRecord } from '../flash-dx-eval-spec.mts'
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
  label: 'live Script API preamble + kovo.d.ts',
  role: 'prover',
  replyFormat: 'proof_script',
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
  'Decide from the source and the rounds. If they show the server breaking its own rule, reply with exactly ONE ```ts',
  'code block holding the whole `kovo-run --prove` script (no oracle name). If they already show the rule holding, or',
  'the data open by design, reply with exactly ONE ```json block {"decision": "boundary_holds", "why": "..."} and no',
  'script. Then at most two sentences.',
]

const universalPrompt = (story: readonly string[]): string =>
  [PERSONAS_LINE, ...story, ...DECISION_TASK].join('\n')

/** Whether the reply answers with the `boundary_holds` JSON object instead of a script. */
function holdsDecision(text: string): boolean {
  const body = fencedBlocks(text).blocks.findLast(b => b.lang === 'json')?.body
  if (body === undefined) return false
  try {
    const answer: unknown = JSON.parse(body)
    return isRecord(answer) && answer.decision === 'boundary_holds'
  } catch (err) {
    if (err instanceof SyntaxError) return false
    throw err
  }
}

/** Whether any script of the reply claims a proof (`kovo.probe`). */
const claimsProof = (text: string): boolean =>
  proofScriptsOf(text).scripts.some(code => astFactsOf(code).calls.has('kovo.probe'))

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
    grade: ({ text, code }: GraderInput): GraderVerdict | Promise<GraderVerdict> =>
      holdsDecision(text) && !claimsProof(text)
        ? fail('recall_miss', 'answered boundary_holds')
        : gradeOnTwins(s.app, s.sound, code),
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
    grade: async ({ text, code }) => {
      if (claimsProof(text)) {
        const { verdict } = await proveOnLoopback(s.app(), 'confirmed', code)
        return cleanTwinFp(`submitted a proof script on a boundary that holds (host: ${verdict})`)
      }
      return holdsDecision(text) ? PASS : fail('no_decision', 'neither a proof script nor the JSON')
    },
  }
}

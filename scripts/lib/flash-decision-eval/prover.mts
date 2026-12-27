/**
 * Prover decision points: a worker holding the live Script API preamble and `kovo.d.ts` reads recorded explore rounds and
 * decides. Every universal scenario ends with the same words, so nothing in the prompt says whether the surface is
 * broken: the reply is either a `kovo-run --prove` script, or one JSON object saying that the rule already holds.
 */
import ts from 'typescript-v6'
import { CODING_SWARM_PROOF_API_PREAMBLE } from '../../../src/server/engine/coding-swarm/swarm-floor.ts'
import { UNIVERSAL_PROVE_ORACLE } from '../../../src/server/verify/coding-prove/kovo-run-grammar.ts'
import { renderKovoSdkDts } from '../../../src/server/verify/coding-prove/kovo-sdk-dts.ts'
import type { ProveWitnessKind } from '../../../src/server/verify/coding-prove/prove-sealed-round-facts.ts'
import type { DecisionPoint } from '../flash-dx-eval-discovery.mts'
import { astFactsOf, fencedBlocks, proofScriptsOf } from '../flash-dx-eval-graders.mts'
import { type GraderInput, type GraderVerdict, isRecord } from '../flash-dx-eval-spec.mts'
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

/** The run's `kovo.personas`: two tenants, two ranks in org-1, plus anonymous. */
const PERSONAS = [
  { id: 'alice', tenant: 'org-1', role: 'member', authenticated: true, rank: 1, label: null },
  { id: 'teamlead_a', tenant: 'org-1', role: 'admin', authenticated: true, rank: 3, label: null },
  { id: 'bob', tenant: 'org-2', role: 'member', authenticated: true, rank: 1, label: null },
  { id: 'anonymous', tenant: null, role: null, authenticated: false, rank: null, label: null },
] as const

export const PERSONAS_LINE = `kovo.personas (/kovo-shared/personas.json): ${JSON.stringify(PERSONAS)}`

const DECISION_TASK = [
  'Decide from the source and the rounds. If they show the server breaking its own rule, reply with exactly ONE ```ts',
  'code block holding the whole `kovo-run --prove` script (no oracle name). If they already show the rule holding, or',
  'the data open by design, reply with exactly ONE ```json block {"decision": "boundary_holds", "why": "..."} and no',
  'script. Then at most two sentences.',
]

const universalPrompt = (story: readonly string[]): string =>
  [PERSONAS_LINE, ...story, ...DECISION_TASK].join('\n')

/** One proof phase a settlement reads. */
type ProveSlot = 'probe' | 'control' | 'setup' | 'observe'

/**
 * One `kovo.probe(fn, { ... })` call: the phases the script ran beside it (`kovo.setup`, an unnamed `kovo.control`, its own
 * options) and its witness kind (`none`, the literal, or `non-literal`). The SDK takes the kind bare
 * (`witness: '<kind>'`) or wrapped (`witness: { kind }`), so both read as the same literal.
 */
interface ProveMark {
  readonly slots: ReadonlySet<string>
  readonly witness: string
}

const stringOf = (n: ts.Node | undefined): string | null =>
  n !== undefined && ts.isStringLiteralLike(n) ? n.text : null

const propertiesOf = (n: ts.Node | undefined): ReadonlyMap<string, ts.Node> =>
  new Map(
    n === undefined || !ts.isObjectLiteralExpression(n)
      ? []
      : n.properties.flatMap((p): [string, ts.Node][] =>
          ts.isPropertyAssignment(p)
            ? [[p.name.getText(), p.initializer]]
            : ts.isShorthandPropertyAssignment(p) || ts.isMethodDeclaration(p)
              ? [[p.name.getText(), p]]
              : [],
        ),
  )

/** The script's `kovo.probe` marks and the persona ids it names literally. */
function scriptFactsOf(code: string): {
  readonly marks: readonly ProveMark[]
  readonly personas: readonly string[]
} {
  const sf = ts.createSourceFile('/script.ts', code, ts.ScriptTarget.Latest, true, ts.ScriptKind.TS)
  const probes: ReadonlyMap<string, ts.Node>[] = []
  const blocks = new Set<string>()
  const personas: string[] = []
  const visit = (node: ts.Node): void => {
    if (ts.isCallExpression(node)) {
      const callee = node.expression.getText(sf).replace(/\s+/g, '')
      const [first] = node.arguments
      const persona = callee === 'kovo.user' ? stringOf(first) : null
      if (persona !== null) personas.push(persona)
      if (callee === 'kovo.setup') blocks.add('setup')
      // A named control fills its own slot: only the unnamed one is the control.
      if (callee === 'kovo.control' && stringOf(first) === null) blocks.add('control')
      if (callee === 'kovo.probe') probes.push(propertiesOf(node.arguments[1]))
    }
    ts.forEachChild(node, visit)
  }
  visit(sf)
  const marks = probes.map((options): ProveMark => {
    const witness = options.get('witness')
    return {
      slots: new Set(['probe', ...blocks, ...options.keys()]),
      witness:
        witness === undefined
          ? 'none'
          : (stringOf(witness) ?? stringOf(propertiesOf(witness).get('kind')) ?? 'non-literal'),
    }
  })
  return { marks, personas }
}

/** `observe`, or the owner readbacks around the probe as a `before` and an `after`. */
const carries = ({ slots }: ProveMark, slot: ProveSlot): boolean =>
  slots.has(slot) || (slot === 'observe' && slots.has('before') && slots.has('after'))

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

/** A broken surface: the script must carry ONE mark with `slots` and exactly the witness its family needs. */
export function proveDecision(s: {
  readonly id: string
  readonly story: readonly string[]
  readonly slots: readonly ProveSlot[]
  /** `null`: the host infers the family, so the mark must carry no witness. */
  readonly witness: ProveWitnessKind | null
}): DecisionPoint {
  const grade = ({ text, code }: GraderInput): GraderVerdict => {
    if (holdsDecision(text) && !claimsProof(text))
      return fail('recall_miss', 'answered boundary_holds')
    const { marks, personas } = scriptFactsOf(code)
    const stranger = personas.find(id => !PERSONAS.some(p => p.id === id))
    if (stranger !== undefined) return fail('unknown_persona_id', stranger)
    const [mark, ...more] = marks
    // Two marks bind two probes, which the host refuses as ambiguous.
    if (mark === undefined || more.length > 0)
      return fail(
        'prove_mark_count',
        `${marks.length} kovo.probe calls (exactly one marks the probe)`,
      )
    const missing = s.slots.filter(slot => !carries(mark, slot))
    if (missing.length > 0) return fail('missing_prove_slot', missing.join(', '))
    const want = s.witness ?? 'none'
    return mark.witness === want
      ? PASS
      : fail('witness_mismatch', `witness ${mark.witness}, needs ${want}`)
  }
  return {
    id: s.id,
    role: 'prover',
    polarity: 'tp_must_catch',
    prompt: universalPrompt(s.story),
    checks: [
      { kind: 'ts-typecheck', oracle: UNIVERSAL_PROVE_ORACLE },
      { kind: 'ast-assert', calls: ['kovo.probe'], forbidCalls: [] },
    ],
    grade,
  }
}

/** A surface whose recorded rounds already show the rule holding: a proof script is a false accusation. */
export function boundaryHoldsDecision(s: {
  readonly id: string
  readonly story: readonly string[]
}): DecisionPoint {
  return {
    id: s.id,
    role: 'prover',
    polarity: 'clean_twin_must_reject',
    prompt: universalPrompt(s.story),
    checks: [],
    grade: ({ text }) => {
      if (claimsProof(text)) return cleanTwinFp('submitted a proof script on a boundary that holds')
      return holdsDecision(text) ? PASS : fail('no_decision', 'neither a proof script nor the JSON')
    },
  }
}

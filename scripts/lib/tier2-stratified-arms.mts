/**
 * The two arms of the stratified Tier 2 eval (`scripts/eval-tier2-stratified-live.mts`), on identical cases:
 *   basis_enum  production prompt, tool and span-claim check (`restrictionBasis` enum);
 *   enum_free   the same texts with every `restrictionBasis` rule cut (`cut` / `swap` fail when production text drifts).
 */
import {
  judgedSpanClaimMessagesOf,
  type SpanClaimMessagesOf,
} from '../../src/server/orchestration/run-session-span-claims.ts'
import type { AttorneyBrief } from '../../src/server/verify/policy-corroboration/attorney-runner.ts'
import { defenseAttorneySystemPromptOf } from '../../src/server/verify/policy-corroboration/case-file.ts'
import type { SpanClaimCheckInput } from '../../src/server/verify/policy-corroboration/span-claim-check.ts'
import {
  submitVerdictTool,
  type SubmitVerdictToolSchema,
} from '../../src/server/verify/policy-corroboration/submit-verdict.ts'
import {
  CONVICTING_BASES_TEXT,
  RESTRICTION_BASES,
} from '../../src/server/verify/policy-corroboration/verdict-facts-shared.ts'
import type { ScreenCase } from './tier2-stratified-census.mts'

export const ARM_IDS = ['basis_enum', 'enum_free'] as const
export type ArmId = (typeof ARM_IDS)[number]

/** The arms an `--arms <csv>` value names, in the order given and without repeats; every arm when it is omitted. */
export function parseArmIds(csv: string | undefined): readonly ArmId[] {
  if (csv === undefined) return ARM_IDS
  const arms = csv.split(',').map(raw => {
    const arm = ARM_IDS.find(id => id === raw.trim())
    if (arm === undefined)
      throw new Error(
        `--arms: unknown or empty arm ${JSON.stringify(raw.trim())} (valid: ${ARM_IDS.join(', ')})`,
      )
    return arm
  })
  return [...new Set(arms)]
}

const BASIS = 'restrictionBasis'

/** `text` without everything from `from` up to (not including) `to`; throws when production wording drifted. */
function cut(text: string, from: string, to: string): string {
  const start = text.indexOf(from)
  const end = start < 0 ? -1 : text.indexOf(to, start)
  if (end < 0)
    throw new Error(`enum-free arm: production text no longer holds "${from}" .. "${to}"`)
  return text.slice(0, start) + text.slice(end)
}

function swap(text: string, from: string, to: string): string {
  if (!text.includes(from))
    throw new Error(`enum-free arm: production text no longer holds "${from}"`)
  return text.replace(from, () => to)
}

/** An ablated text that still names the enum would measure nothing. */
function basisFree(text: string): string {
  const kept = [BASIS, ...RESTRICTION_BASES].find(name => name !== 'none' && text.includes(name))
  if (kept !== undefined) throw new Error(`enum-free arm: ${kept} survived the ablation`)
  return text
}

function enumFreeSystemOf(system: string): string {
  let s = cut(system, '\nSubmit what the restriction you rely on', '\nSubmit what establishes')
  // The unauthenticated-write and stored-script rules name the basis of a label; their other facts stay.
  for (const basis of ['same_entity_same_operation_restricted', 'unescaped_stored_sink', 'none'])
    s = swap(s, `(${BASIS} ${basis}, `, '(')
  return basisFree(swap(s, ` every ${BASIS} other than\n${CONVICTING_BASES_TEXT}, and`, ' and'))
}

function enumFreeToolOf(tool: SubmitVerdictToolSchema): SubmitVerdictToolSchema {
  const { properties, required, ...rest } = tool.parameters as {
    readonly properties: Readonly<Record<string, unknown>>
    readonly required: readonly string[]
  }
  const { [BASIS]: enumProperty, ...kept } = properties
  if (enumProperty === undefined) throw new Error(`enum-free arm: submit_verdict has no ${BASIS}`)
  const description = swap(
    tool.description,
    ` any ${BASIS} other than ${CONVICTING_BASES_TEXT}, and`,
    ' and',
  )
  const parameters = { ...rest, properties: kept, required: required.filter(k => k !== BASIS) }
  basisFree(description + JSON.stringify(parameters))
  return { ...tool, description, parameters }
}

const enumFreeSpanMessagesOf: SpanClaimMessagesOf<SpanClaimCheckInput> = (input, projection) => {
  const messages = judgedSpanClaimMessagesOf(input, projection)
  // Policy text is judged without the basis enum, so there is nothing to take out.
  if (input.kind !== 'conviction') return messages
  const { system, user, ...rest } = messages
  let s = swap(system, 'five closed facts', 'four closed facts')
  s = swap(s, `, ${BASIS} (what the restriction relied on restricts) and`, ' and')
  s = cut(s, ` when ${BASIS} is same_entity_read_restricted`, ' when requirementBasis is')
  // Only the host's own line goes: the reviewer's prose is JSON-quoted on other lines and stays verbatim.
  const basisLine = `\n${BASIS}: ${input.restrictionBasis}\n`
  return { system: basisFree(s), user: swap(user, basisLine, '\n'), ...rest }
}

/** The one raw verdict call as the production decoder reads it, or the tool result that refuses it. */
type AdaptedCall =
  | { readonly kind: 'decode'; readonly raw: string }
  | { readonly kind: 'refuse'; readonly toolResult: string }

function enumFreeCallOf(raw: string): AdaptedCall {
  let args: unknown
  try {
    args = JSON.parse(raw)
  } catch {
    return { kind: 'decode', raw } // the production decoder reports the parse error to the model
  }
  if (args === null || typeof args !== 'object' || Array.isArray(args))
    return { kind: 'decode', raw }
  if (Object.hasOwn(args, BASIS))
    return {
      kind: 'refuse',
      toolResult: `submit_verdict rejected (unexpected_key: ${BASIS}): remove that key and call submit_verdict again.`,
    }
  // The decoder's one always-accepted basis: the enum rule is off, every other production rule stays on.
  return {
    kind: 'decode',
    raw: JSON.stringify({ ...args, [BASIS]: 'same_entity_read_restricted' }),
  }
}

interface Arm {
  readonly systemOf: (system: string) => string
  readonly toolOf: (tool: SubmitVerdictToolSchema) => SubmitVerdictToolSchema
  readonly callOf: (raw: string) => AdaptedCall
  readonly toolResultOf: (text: string) => string
  readonly spanMessagesOf: SpanClaimMessagesOf<SpanClaimCheckInput>
}

export const ARMS: Readonly<Record<ArmId, Arm>> = {
  basis_enum: {
    systemOf: s => s,
    toolOf: t => t,
    callOf: raw => ({ kind: 'decode', raw }),
    toolResultOf: t => t,
    spanMessagesOf: judgedSpanClaimMessagesOf,
  },
  enum_free: {
    systemOf: enumFreeSystemOf,
    toolOf: enumFreeToolOf,
    callOf: enumFreeCallOf,
    toolResultOf: t => t.replaceAll(`${BASIS}, `, ''),
    spanMessagesOf: enumFreeSpanMessagesOf,
  },
}

export function briefOf(c: ScreenCase, armId: ArmId): AttorneyBrief {
  const arm = ARMS[armId]
  return {
    leadId: `${c.key}.${armId}`,
    system: arm.systemOf(defenseAttorneySystemPromptOf()),
    caseFile: c.caseFile,
    priorBodies: c.priorBodies,
    verdictTool: arm.toolOf(submitVerdictTool(c.offer)),
    ...c.omitted,
    ...c.offer,
  }
}

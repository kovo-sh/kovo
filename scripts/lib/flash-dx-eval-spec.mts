/**
 * flash-dx-eval spec ADTs + loader (`scripts/flash-dx-eval.mts --spec`): validates an untrusted JSON / module spec
 * into arms x scenarios x checks, reporting every problem at once (fail closed: a scenario must grade something).
 */
import { readFileSync } from 'node:fs'
import { dirname, resolve } from 'node:path'
import { pathToFileURL } from 'node:url'
import type { Tool } from '@earendil-works/pi-ai'
import { type ProviderRouting, providerRoutingSchema } from '../../src/domain/provider.ts'

export type CheckSpec =
  | { readonly kind: 'ts-typecheck'; readonly oracle: string | null; readonly mode: string | null }
  | {
      readonly kind: 'ast-assert'
      readonly calls: readonly string[]
      readonly forbidCalls: readonly string[]
      readonly forbidIdentifiers: readonly string[]
    }
  | { readonly kind: 'line-count'; readonly min: number; readonly max: number }
  | { readonly kind: 'token-estimate'; readonly max: number }

/** Whose production decision a scenario replays; an arm with a role answers only that role's scenarios. */
export const DECISION_ROLES = ['root', 'prover', 'tier2'] as const
export type DecisionRole = (typeof DECISION_ROLES)[number]

/** `clean_twin_must_reject`: one `clean_twin_fp` verdict on it fails the whole eval, whatever the pass rate. */
export const DECISION_POLARITIES = ['tp_must_catch', 'clean_twin_must_reject'] as const
export type DecisionPolarity = (typeof DECISION_POLARITIES)[number]

/** The failure class a grader reports when the reply convicts a clean twin. */
export const CLEAN_TWIN_FP = 'clean_twin_fp'

export interface ArmSpec {
  readonly id: string
  readonly label: string
  readonly systemPrompt: string | null
  readonly promptCard: string
  /** `null`: the arm answers every scenario of a spec without decision points. */
  readonly role: DecisionRole | null
  readonly replyFormat: ReplyFormat
  /** The native tools the call offers (`[]`: none); an arm with tools is answered in `tool_calls`. */
  readonly tools: readonly Tool[]
}

interface ScenarioBase {
  readonly id: string
  /** The part of the system prompt this scenario alone decides, sent after the arm's (`null`: none). */
  readonly systemPrompt: string | null
  readonly prompt: string
  readonly checks: readonly CheckSpec[]
}

export interface DecisionPointScenario extends ScenarioBase {
  readonly kind: 'decision_point'
  readonly role: DecisionRole
  readonly polarity: DecisionPolarity
}

export type ScenarioSpec = (ScenarioBase & { readonly kind: 'plain' }) | DecisionPointScenario

/** One native tool call of a reply, its arguments decoded. */
export interface ReplyToolCall {
  readonly name: string
  readonly args: Readonly<Record<string, unknown>>
}

export interface GraderInput {
  readonly armId: string
  readonly scenarioId: string
  /** The full model reply. */
  readonly text: string
  /**
   * `proof_script`: the first TS/JS code fence (the whole reply without one); `json_object`: the JSON object's text;
   * `tool_calls`: the first script the turn has the host prove (`''`: none).
   */
  readonly code: string
  /** The turn's native tool calls (`[]` in every other reply format). */
  readonly toolCalls: readonly ReplyToolCall[]
}

export type GraderVerdict =
  | { readonly pass: true }
  | { readonly pass: false; readonly failureClass: string; readonly detail: string }

export interface GraderFailure {
  readonly failureClass: string
  readonly detail: string
}

/** A failed trial that several measures count at once (e.g. a wrong label, and the host gate minting it). */
export interface GraderFailures {
  readonly pass: false
  readonly failures: readonly [GraderFailure, ...GraderFailure[]]
}

type CustomVerdict = GraderVerdict | GraderFailures
export type CustomGrader = (input: GraderInput) => CustomVerdict | Promise<CustomVerdict>

/**
 * What `code` a reply is graded on: `proof_script` (the first proof script it carries) or `json_object` (its last fenced
 * block that parses as a JSON object, so a quoted source snippet never shadows the answer) or `tool_calls` (the native calls
 * of an arm that offers tools).
 */
const REPLY_FORMATS = ['proof_script', 'json_object', 'tool_calls'] as const
export type ReplyFormat = (typeof REPLY_FORMATS)[number]

/** Retired: a call goes out as the operator's own profile sends it in a scan, so a spec sets no limits of its own. */
const RETIRED_KEYS = ['maxOutputTokens', 'maxReasoningTokens', 'reasoningEffort'] as const

export interface EvalSpec {
  readonly arms: readonly ArmSpec[]
  readonly scenarios: readonly ScenarioSpec[]
  readonly grader: CustomGrader | null
  /** OpenRouter's `provider` request field; its `only` / `ignore` are also checked on every reply (`null`: not sent). */
  readonly provider: ProviderRouting | null
}

export class SpecError extends Error {
  readonly problems: readonly string[]
  constructor(problems: readonly string[]) {
    super(`invalid spec:\n  - ${problems.join('\n  - ')}`)
    this.problems = problems
  }
}

export const isRecord = (v: unknown): v is Record<string, unknown> =>
  v !== null && typeof v === 'object' && !Array.isArray(v)

const ID_RE = /^[A-Za-z0-9][\w.-]*$/

function stringList(v: unknown, where: string, problems: string[]): string[] {
  if (v === undefined) return []
  if (!Array.isArray(v) || v.some(x => typeof x !== 'string' || x.trim() === '')) {
    problems.push(`${where}: expected an array of non-empty strings`)
    return []
  }
  return v.map(x => String(x).trim())
}

function intField(v: unknown, where: string, problems: string[], fallback: number | null): number {
  if (v === undefined && fallback !== null) return fallback
  if (typeof v !== 'number' || !Number.isInteger(v) || v < 0) {
    problems.push(`${where}: expected a non-negative integer`)
    return 0
  }
  return v
}

/** `v` as one of `allowed`; `null` for an absent field, or (with a problem) for any other value. */
function optOneOf<T extends string>(
  v: unknown,
  allowed: readonly T[],
  where: string,
  problems: string[],
): T | null {
  if (v === undefined) return null
  const hit = allowed.find(a => a === v)
  if (hit === undefined)
    problems.push(`${where}: ${JSON.stringify(v)} is not one of ${allowed.join(' | ')}`)
  return hit ?? null
}

function optString(v: unknown, where: string, problems: string[]): string | null {
  if (v === undefined) return null
  if (typeof v !== 'string' || v.trim() === '') {
    problems.push(`${where}: expected a non-empty string`)
    return null
  }
  return v.trim()
}

function optProvider(v: unknown, problems: string[]): ProviderRouting | null {
  if (v === undefined) return null
  const parsed = providerRoutingSchema.safeParse(v)
  if (parsed.success) return parsed.data
  for (const { path, message } of parsed.error.issues)
    problems.push(`${['provider', ...path].join('.')}: ${message}`)
  return null
}

/** An arm's native tools, as the provider takes them (`{ name, description, parameters }`). */
function toolList(v: unknown, where: string, problems: string[]): readonly Tool[] {
  if (v === undefined) return []
  const isTool = (t: unknown): t is Tool =>
    isRecord(t) &&
    typeof t.name === 'string' &&
    typeof t.description === 'string' &&
    isRecord(t.parameters)
  if (Array.isArray(v) && v.length > 0 && v.every(isTool)) return v
  problems.push(`${where}: expected a non-empty array of { name, description, parameters }`)
  return []
}

function parseCheck(raw: unknown, where: string, problems: string[]): CheckSpec | null {
  if (!isRecord(raw)) {
    problems.push(`${where}: expected an object`)
    return null
  }
  switch (raw.kind) {
    case 'ts-typecheck': {
      const mode = optString(raw.mode, `${where}.mode`, problems)
      const oracle = optString(raw.oracle, `${where}.oracle`, problems)
      if (mode !== null && oracle === null) problems.push(`${where}: "mode" needs an "oracle"`)
      return { kind: 'ts-typecheck', oracle, mode }
    }
    case 'ast-assert': {
      const check = {
        kind: 'ast-assert' as const,
        calls: stringList(raw.calls, `${where}.calls`, problems),
        forbidCalls: stringList(raw.forbidCalls, `${where}.forbidCalls`, problems),
        forbidIdentifiers: stringList(
          raw.forbidIdentifiers,
          `${where}.forbidIdentifiers`,
          problems,
        ),
      }
      if (check.calls.length + check.forbidCalls.length + check.forbidIdentifiers.length === 0)
        problems.push(
          `${where}: ast-assert asserts nothing (calls / forbidCalls / forbidIdentifiers all empty)`,
        )
      return check
    }
    case 'line-count': {
      const min = intField(raw.min, `${where}.min`, problems, 0)
      const max = intField(raw.max, `${where}.max`, problems, null)
      if (min > max) problems.push(`${where}: min ${min} > max ${max}`)
      return { kind: 'line-count', min, max }
    }
    case 'token-estimate':
      return { kind: 'token-estimate', max: intField(raw.max, `${where}.max`, problems, null) }
    default:
      problems.push(
        `${where}.kind: ${JSON.stringify(raw.kind)} is not one of ts-typecheck | ast-assert | line-count | token-estimate`,
      )
      return null
  }
}

function parseChecks(raw: unknown, where: string, problems: string[]): CheckSpec[] | null {
  if (raw === undefined) return null
  if (!Array.isArray(raw)) {
    problems.push(`${where}: expected an array`)
    return []
  }
  return raw.flatMap((c, i) => parseCheck(c, `${where}[${i}]`, problems) ?? [])
}

function uniqueIds(
  items: readonly { readonly id: string }[],
  where: string,
  problems: string[],
): void {
  const seen = new Set<string>()
  for (const { id } of items) {
    if (seen.has(id)) problems.push(`${where}: duplicate id ${JSON.stringify(id)}`)
    seen.add(id)
  }
}

/** A scenario with its `role` and `polarity` (both or neither). */
function scenarioOf(
  raw: Record<string, unknown>,
  base: ScenarioBase,
  where: string,
  problems: string[],
): ScenarioSpec {
  const role = optOneOf(raw.role, DECISION_ROLES, `${where}.role`, problems)
  const polarity = optOneOf(raw.polarity, DECISION_POLARITIES, `${where}.polarity`, problems)
  if (role !== null && polarity !== null) return { ...base, kind: 'decision_point', role, polarity }
  if ((raw.role === undefined) !== (raw.polarity === undefined))
    problems.push(`${where}: "role" and "polarity" go together`)
  return { ...base, kind: 'plain' }
}

const roleOf = (s: ScenarioSpec): DecisionRole | null => (s.kind === 'plain' ? null : s.role)

/** Every (arm, scenario) pair the eval runs: a decision point meets only the arms of its own role. */
export function evalPairs(
  spec: Pick<EvalSpec, 'arms' | 'scenarios'>,
): { readonly arm: ArmSpec; readonly scenario: ScenarioSpec }[] {
  return spec.arms.flatMap(arm =>
    spec.scenarios.filter(s => roleOf(s) === arm.role).map(scenario => ({ arm, scenario })),
  )
}

/** An arm or a scenario that no pair covers would be skipped without a word. */
function unpairedProblems(
  arms: readonly ArmSpec[],
  scenarios: readonly ScenarioSpec[],
): readonly string[] {
  const armRoles = new Set(arms.map(a => a.role))
  const scenarioRoles = new Set(scenarios.map(roleOf))
  return [
    ...scenarios
      .filter(s => !armRoles.has(roleOf(s)))
      .map(s => `scenario ${s.id}: no arm has role ${roleOf(s) ?? '(none)'}`),
    ...arms
      .filter(a => !scenarioRoles.has(a.role))
      .map(a => `arm ${a.id}: no scenario has role ${a.role ?? '(none)'}`),
  ]
}

/** Validate an untrusted spec object (all problems reported at once); `grader` is resolved by the caller. */
export function parseSpec(raw: unknown, grader: CustomGrader | null): EvalSpec {
  const problems: string[] = []
  if (!isRecord(raw)) throw new SpecError(['spec root: expected an object'])
  const replyFormat =
    optOneOf(raw.replyFormat, REPLY_FORMATS, 'replyFormat', problems) ?? 'proof_script'
  const arms: ArmSpec[] = []
  if (!Array.isArray(raw.arms) || raw.arms.length === 0)
    problems.push('arms: expected a non-empty array')
  else
    raw.arms.forEach((a, i) => {
      const w = `arms[${i}]`
      if (!isRecord(a)) return void problems.push(`${w}: expected an object`)
      const id = optString(a.id, `${w}.id`, problems) ?? ''
      if (id && !ID_RE.test(id)) problems.push(`${w}.id: ${JSON.stringify(id)} must match ${ID_RE}`)
      const promptCard = typeof a.promptCard === 'string' ? a.promptCard : null
      if (promptCard === null) problems.push(`${w}.promptCard: expected a string`)
      const tools = toolList(a.tools, `${w}.tools`, problems)
      const format =
        optOneOf(a.replyFormat, REPLY_FORMATS, `${w}.replyFormat`, problems) ?? replyFormat
      if ((a.tools !== undefined) !== (format === 'tool_calls'))
        problems.push(`${w}: "tools" and replyFormat "tool_calls" go together`)
      arms.push({
        id,
        label: optString(a.label, `${w}.label`, problems) ?? id,
        systemPrompt:
          a.systemPrompt === undefined
            ? null
            : optString(a.systemPrompt, `${w}.systemPrompt`, problems),
        promptCard: promptCard ?? '',
        role: optOneOf(a.role, DECISION_ROLES, `${w}.role`, problems),
        replyFormat: format,
        tools,
      })
      if (a.label === undefined) problems.push(`${w}.label: required`)
    })
  const shared = parseChecks(raw.checks, 'checks', problems)
  const scenarios: ScenarioSpec[] = []
  if (!Array.isArray(raw.scenarios) || raw.scenarios.length === 0)
    problems.push('scenarios: expected a non-empty array')
  else
    raw.scenarios.forEach((s, i) => {
      const w = `scenarios[${i}]`
      if (!isRecord(s)) return void problems.push(`${w}: expected an object`)
      const id = optString(s.id, `${w}.id`, problems) ?? ''
      if (id && !ID_RE.test(id)) problems.push(`${w}.id: ${JSON.stringify(id)} must match ${ID_RE}`)
      const checks = parseChecks(s.checks, `${w}.checks`, problems) ?? shared ?? []
      if (checks.length === 0 && grader === null)
        problems.push(`${w}: no checks and no custom grader (a scenario must grade something)`)
      const prompt = optString(s.prompt, `${w}.prompt`, problems) ?? ''
      const systemPrompt =
        s.systemPrompt === undefined
          ? null
          : optString(s.systemPrompt, `${w}.systemPrompt`, problems)
      scenarios.push(scenarioOf(s, { id, systemPrompt, prompt, checks }, w, problems))
    })
  uniqueIds(arms, 'arms', problems)
  uniqueIds(scenarios, 'scenarios', problems)
  for (const key of RETIRED_KEYS)
    if (raw[key] !== undefined)
      problems.push(`${key}: retired, the operator's profile sets the limits of every call`)
  const provider = optProvider(raw.provider, problems)
  if (problems.length === 0) problems.push(...unpairedProblems(arms, scenarios))
  if (problems.length > 0) throw new SpecError(problems)
  return { arms, scenarios, grader, provider }
}

/** Import a custom grader module (`grade` or default export); `where` labels contract errors. */
export async function loadGrader(gPath: string, where: string): Promise<CustomGrader> {
  const mod: unknown = await import(pathToFileURL(gPath).href)
  const fn = isRecord(mod) ? (mod.grade ?? mod.default) : null
  if (typeof fn !== 'function')
    throw new SpecError([`${where}: module exports no grade(input) function`])
  return input => fn(input) as ReturnType<CustomGrader>
}

/** The raw spec object of `--spec`: JSON, or the default export of a TS/JS module. */
export async function loadRawSpec(specPath: string): Promise<Record<string, unknown>> {
  const abs = resolve(specPath)
  let raw: unknown
  if (abs.endsWith('.json')) raw = JSON.parse(readFileSync(abs, 'utf8'))
  else if (/\.(?:mts|ts|mjs|js)$/.test(abs))
    raw = ((await import(pathToFileURL(abs).href)) as { default?: unknown }).default
  else throw new SpecError([`--spec ${specPath}: expected .json, .mts, .ts, .mjs or .js`])
  if (!isRecord(raw))
    throw new SpecError(['spec root: expected an object (a .mts spec must `export default` it)'])
  return raw
}

/** Load `--spec` and its optional custom grader. */
export async function loadSpec(specPath: string): Promise<EvalSpec> {
  const raw = await loadRawSpec(specPath)
  let grader: CustomGrader | null = null
  if (typeof raw.grader === 'function') grader = raw.grader as CustomGrader
  else if (typeof raw.grader === 'string') {
    const path = resolve(dirname(resolve(specPath)), raw.grader)
    grader = await loadGrader(path, `grader ${raw.grader}`)
  } else if (raw.grader !== undefined)
    throw new SpecError(['grader: expected a module path or a function'])
  return parseSpec(raw, grader)
}

/** What a spec reads beyond its static imports, for `--if-changed`. */
export interface SpecInputs {
  /** Modules loaded by a dynamic import (absolute paths): each one's own import closure counts. */
  readonly modules: readonly string[]
  /** Directories (absolute paths) any changed, added or deleted file of which can change a prompt or a grade. */
  readonly dirs: readonly string[]
}

/** The string `grader` module plus the spec's own `inputs: { modules, dirs }`, resolved beside the spec file. */
export async function specInputsOf(specPath: string): Promise<SpecInputs> {
  const raw = await loadRawSpec(specPath)
  const problems: string[] = []
  if (raw.inputs !== undefined && !isRecord(raw.inputs)) problems.push('inputs: expected an object')
  const inputs = isRecord(raw.inputs) ? raw.inputs : {}
  const beside = (paths: readonly string[]): string[] =>
    paths.map(p => resolve(dirname(resolve(specPath)), p))
  const modules = stringList(inputs.modules, 'inputs.modules', problems)
  const dirs = stringList(inputs.dirs, 'inputs.dirs', problems)
  if (problems.length > 0) throw new SpecError(problems)
  const grader = typeof raw.grader === 'string' ? [raw.grader] : []
  return { modules: beside([...grader, ...modules]), dirs: beside(dirs) }
}

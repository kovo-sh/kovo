/**
 * The two read-only tools of the span-claim check (`span-claim-check.ts`), for the few claims that turn on what its one
 * message does not show: `read_probe_body` returns part of a recorded body the host shortened (`span-claim-probe-fit.ts`),
 * and `read_pinned_lines` returns committed lines beside a cited span.
 *
 * Neither reaches anything the check may not see. A body comes from the redacted probe the message was made from, never
 * from the store. A line is resolved like a citation (`span-attestor.ts`): path-jailed, at the pinned intake commit, never
 * the working tree, and with comments and docstrings masked. A read that cannot be served says why.
 */
import { assertNever } from '../../../shared/run-status.ts'
import type { CaseBody } from './blindness.ts'
import {
  maskedSpanText,
  rejectedSpanText,
  STRING_LITERAL_MARK,
  verifyCitedSpans,
  type PinnedRepo,
  type SourceLiveness,
} from './span-attestor.ts'
import type { SpanClaimProbe } from './span-claim-check.ts'

/** The name of one recorded exchange, as the PROBE's JSON shows it. */
export type BodyRef =
  | 'probe'
  | `x${number}`
  | `r${number}`
  | `actorIdentity[${number}]`
  | `ownerIdentity[${number}]`

const BODY_SIDES = ['request', 'response'] as const
type BodySide = (typeof BODY_SIDES)[number]

export type FactCheckToolCall =
  | {
      readonly name: 'read_probe_body'
      readonly exchangeId: BodyRef
      readonly side: BodySide
      readonly offset: number
      readonly maxChars: number
    }
  | {
      readonly name: 'read_pinned_lines'
      readonly path: string
      readonly startLine: number
      readonly endLine: number
    }

/** What the reads of one check are served from. */
export interface FactCheckToolContext {
  readonly repo: PinnedRepo
  readonly liveness: SourceLiveness
  /** The redacted probe, its bodies whole as recorded. */
  readonly probe: SpanClaimProbe
}

export type FactCheckToolResult =
  | {
      readonly ok: true
      /** The evidence alone, verbatim: what a contradiction may quote. */
      readonly text: string
      /** The length of the whole recorded body, or of the lines read. */
      readonly totalChars: number
    }
  | { readonly ok: false; readonly text: ''; readonly error: string }

const failed = (error: string): FactCheckToolResult => ({ ok: false, text: '', error })

const integer = (description: string, minimum: number) => ({
  type: 'integer',
  minimum,
  description,
})

const toolOf = <Name extends FactCheckToolCall['name']>(
  name: Name,
  description: string,
  properties: Readonly<Record<string, object>>,
) =>
  Object.freeze({
    name,
    description,
    parameters: {
      type: 'object',
      properties,
      required: Object.keys(properties),
      additionalProperties: false,
    },
  })

/** The tools as the check is offered them, beside its report. */
export const FACT_CHECK_READ_TOOLS = [
  toolOf(
    'read_probe_body',
    'Read part of a recorded body of the PROBE that the host shortened (its hostOmittedCharacters counts what is not ' +
      'shown). Only for a claim that turns on text not shown: most checks need no read. What it returns is part of the ' +
      'PROBE, and an opposingQuote may copy it.',
    {
      exchangeId: {
        type: 'string',
        description:
          'probe, the x<n> or r<n> of a timeline step, actorIdentity[i] or ownerIdentity[i] (i counts from 0).',
      },
      side: { type: 'string', enum: [...BODY_SIDES], description: 'Which body of that exchange.' },
      offset: integer('The first character to read, counted from 0.', 0),
      maxChars: integer('How many characters to read at most.', 1),
    },
  ),
  toolOf(
    'read_pinned_lines',
    'Read committed source lines beside a cited span, masked like the CITED SPANS. Only for a claim that turns on a line ' +
      'next to a cited one: most checks need no read. A line it returns can refute a claim, and an opposingQuote may copy ' +
      'it. It establishes no restriction: a cited restriction span has to.',
    {
      path: { type: 'string', description: 'The repo-relative path, as a cited span names it.' },
      startLine: integer('The first line, counted from 1.', 1),
      endLine: integer('The last line, inclusive.', 1),
    },
  ),
] as const

/** Whether a tool call of the check is a read, not its report. */
export const isFactCheckRead = (name: string): boolean =>
  FACT_CHECK_READ_TOOLS.some(tool => tool.name === name)

const isIndex = (text: string): boolean => text !== '' && String(Number(text)) === text

function isBodyRef(text: string): text is BodyRef {
  if (text === 'probe') return true
  const open = text.indexOf('[')
  if (open < 0) return (text[0] === 'x' || text[0] === 'r') && isIndex(text.slice(1))
  const list = text.slice(0, open)
  const isList = list === 'actorIdentity' || list === 'ownerIdentity'
  return isList && text.endsWith(']') && isIndex(text.slice(open + 1, -1))
}

const isCount = (value: unknown, least: number): value is number =>
  typeof value === 'number' && Number.isSafeInteger(value) && value >= least

export type DecodedFactCheckRead =
  | { readonly kind: 'read'; readonly call: FactCheckToolCall }
  | { readonly kind: 'malformed'; readonly error: string }

/** One raw read call of the model, or what is wrong with it. */
export function decodeFactCheckRead(name: string, rawArguments: string): DecodedFactCheckRead {
  const malformed = (error: string): DecodedFactCheckRead => ({ kind: 'malformed', error })
  let raw: unknown
  try {
    raw = JSON.parse(rawArguments)
  } catch (err) {
    return malformed(`arguments are not JSON: ${(err as Error).message}`)
  }
  if (raw === null || typeof raw !== 'object') return malformed('arguments are not an object')
  const args = raw as Readonly<Record<string, unknown>>
  if (name === 'read_probe_body') {
    const { exchangeId, offset, maxChars } = args
    const side = BODY_SIDES.find(s => s === args['side'])
    if (typeof exchangeId !== 'string' || !isBodyRef(exchangeId))
      return malformed('exchangeId must be probe, x<n>, r<n>, actorIdentity[i] or ownerIdentity[i]')
    if (side === undefined) return malformed('side must be request or response')
    if (!isCount(offset, 0) || !isCount(maxChars, 1))
      return malformed('offset must be an integer from 0, and maxChars one from 1')
    return { kind: 'read', call: { name, exchangeId, side, offset, maxChars } }
  }
  if (name === 'read_pinned_lines') {
    const { path, startLine, endLine } = args
    if (typeof path !== 'string') return malformed('path must be a string')
    if (!isCount(startLine, 1) || !isCount(endLine, 1))
      return malformed('startLine and endLine must be integers from 1')
    return { kind: 'read', call: { name, path, startLine, endLine } }
  }
  return malformed(`unknown tool ${name}`)
}

type Bodies = Readonly<Record<BodySide, CaseBody>>

function bodiesOf(probe: SpanClaimProbe, ref: BodyRef): Bodies | null {
  if (ref === 'probe') return probe
  for (const list of ['actorIdentity', 'ownerIdentity'] as const) {
    const at = probe[list].findIndex((_, i) => ref === `${list}[${i}]`)
    if (at >= 0) return probe[list][at]!
  }
  const step = probe.timeline.find(({ exchangeId }) => exchangeId === ref)
  if (step === undefined) return null
  return 'same_as_top_level_probe' in step ? probe : step
}

function readProbeBody(
  {
    exchangeId,
    side,
    offset,
    maxChars,
  }: Extract<FactCheckToolCall, { readonly name: 'read_probe_body' }>,
  probe: SpanClaimProbe,
): FactCheckToolResult {
  const bodies = bodiesOf(probe, exchangeId)
  if (bodies === null) return failed(`the PROBE records no exchange ${exchangeId}`)
  const body = bodies[side]
  switch (body.kind) {
    case 'none':
      return failed(`no ${side} body was recorded for ${exchangeId}`)
    case 'binary':
      return failed(`the ${side} body of ${exchangeId} is binary and is not shown`)
    case 'full':
    case 'cut': {
      const totalChars = body.text.length
      if (offset >= totalChars)
        return failed(
          `the recorded ${side} body of ${exchangeId} has ${totalChars} characters` +
            (body.kind === 'cut' ? ' (only a prefix was recorded)' : ''),
        )
      // Half of a surrogate pair at either end is no text a request can carry.
      return {
        ok: true,
        text: body.text.slice(offset, offset + maxChars).toWellFormed(),
        totalChars,
      }
    }
    default:
      return assertNever(body, 'CaseBody')
  }
}

/** Serve one read. */
export function executeFactCheckTool(
  call: FactCheckToolCall,
  { repo, liveness, probe }: FactCheckToolContext,
): FactCheckToolResult {
  switch (call.name) {
    case 'read_probe_body':
      return readProbeBody(call, probe)
    case 'read_pinned_lines': {
      const { path, startLine, endLine } = call
      const [check] = verifyCitedSpans(liveness, repo, [{ path, startLine, endLine }])
      if (check === undefined) return failed('nothing was read')
      if (check.kind === 'rejected') return failed(rejectedSpanText(check))
      const text = maskedSpanText(liveness, repo, check.span)
      return { ok: true, text, totalChars: text.length }
    }
    default:
      return assertNever(call, 'FactCheckToolCall')
  }
}

/** Source lines as the check's message shows them, each behind its number. */
export const numberedLinesOf = (text: string, startLine: number): readonly string[] =>
  text
    .replace(/\n$/, '')
    .split('\n')
    .map((line, i) => `${startLine + i}| ${line}`)

/** How to read `STRING_LITERAL_MARK`: stated beside the lines that carry it, so every other check reads the same text as ever. */
export const STRING_LITERAL_LEGEND = `\
A line tagged ${STRING_LITERAL_MARK} holds text of a string the code uses, e.g. a query. What the query selects, filters or
interpolates is what the code does; prose or a comment inside the string states nothing about the code.`

/** The tool result the check reads: what was read, then the evidence. */
export function factCheckReadText(call: FactCheckToolCall, result: FactCheckToolResult): string {
  if (!result.ok) return `${call.name} read nothing: ${result.error}`
  const { text, totalChars } = result
  switch (call.name) {
    case 'read_probe_body': {
      const { exchangeId, side, offset } = call
      const end = offset + text.length
      return `=== ${exchangeId} ${side} characters ${offset}-${end} of ${totalChars}\n${text}`
    }
    case 'read_pinned_lines': {
      const { path, startLine, endLine } = call
      return [
        ...(text.includes(STRING_LITERAL_MARK) ? [STRING_LITERAL_LEGEND] : []),
        `=== ${path}:${startLine}-${endLine}`,
        ...numberedLinesOf(text, startLine),
      ].join('\n')
    }
    default:
      return assertNever(call, 'FactCheckToolCall')
  }
}

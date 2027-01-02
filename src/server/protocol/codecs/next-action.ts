/**
 * V10-P1 Next.js Server Action codec — fail-closed Flight response classification, pure and zero I/O; a well-formed
 * `Next-Action` id is `next-action:<id>` scoped to its page path so actions on one page never share dedup state.
 */
import { headerCI } from '../../core/http/header-read.ts'
import { readFlightPayload } from '../../core/http/flight-payload-read.ts'
import { extractNextActionHeader } from '../../core/http/next-flight.ts'
import { RESERVED_PROTO_KEYS } from '../../core/js/proto-keys.ts'
import type {
  ArgSlot,
  CodecRequestMatch,
  CodecResponseDecode,
  ProtocolRequestView,
  ProtocolResponseView,
} from '../operation-types.ts'
import { isRecord } from '../wire-error.ts'
import { bodyJsonOf, PROTOCOL_DECODE_BUDGETS } from '../wire-payload.ts'
import {
  assignArgs,
  flightReadDecode,
  oversizedMultipartFields,
  parseMultipartFields,
  setArg,
  slotsFromRecord,
  valueTypeOf,
} from './rest.ts'

const { maxActionArgs, maxNestedActionArgs } = PROTOCOL_DECODE_BUDGETS
/**
 * Recognition grammar for a *claimed* action id (identity, not egress): broader than the canonical egress
 * `NEXT_ACTION_ID_RE` on purpose, so a non-canonical claimed id keeps its own `next-action:<id>` key and two distinct
 * claimed actions on one URL never collapse into one REST operation (the REST key carries no action id).
 */
const CLAIMED_ACTION_ID_RE = /^[0-9a-z_-]{1,128}$/i
const NO_JS_ACTION_ID_RE = /^[0-9a-f]{8,128}$/i
const NO_JS_ACTION_FIELD_RE = /^\$ACTION_ID_(.*)$/is
const NESTED_ARG_DEPTH = 8

function nestedArgSlots(v: unknown, p: string, out: ArgSlot[], d = 0): void {
  if (out.length >= maxNestedActionArgs || d >= NESTED_ARG_DEPTH) return
  const push = (x: unknown, name: string): void => {
    out.push({ name, location: 'body', valueType: valueTypeOf(x) })
    nestedArgSlots(x, name, out, d + 1)
  }
  if (Array.isArray(v))
    for (let i = 0; i < Math.min(v.length, maxActionArgs); i += 1) push(v[i], `${p}[${i}]`)
  else if (isRecord(v))
    for (const [k, x] of Object.entries(v))
      if (!RESERVED_PROTO_KEYS.has(k) && out.length < maxNestedActionArgs) push(x, `${p}.${k}`)
}

/** The one action a no-JS form names; a `Next-Action` header, even a malformed one, outranks the form. */
function formActionIdOf(
  headers: ProtocolRequestView['headers'],
  fields: ReadonlyArray<readonly [string, string]> | null,
): string | null {
  // Every `$ACTION_ID_` field counts toward ambiguity (the server resolves last-wins); grammar is checked after.
  const formIds = new Set(
    (fields ?? []).flatMap(([k]) => {
      const id = NO_JS_ACTION_FIELD_RE.exec(k)?.[1]
      return id === undefined ? [] : [id.toLowerCase()]
    }),
  )
  return !Object.keys(headers).some(k => k.trim().toLowerCase() === 'next-action') &&
    formIds.size === 1 &&
    NO_JS_ACTION_ID_RE.test([...formIds][0]!)
    ? [...formIds][0]!
    : null
}

/** c60-2046d38526: the action a no-JS form past the parse bound names (`null`: none, or the form is within it). */
export function oversizedFormActionOpId(req: ProtocolRequestView): string | null {
  const id = formActionIdOf(req.headers, oversizedMultipartFields(req))
  return id === null ? null : `next-action:${id}`
}

export function decodeNextActionRequest(
  req: ProtocolRequestView,
): CodecRequestMatch<'next-action'> | null {
  const fields = parseMultipartFields(req)
  const header = extractNextActionHeader(req.headers)
  const actionId = header ?? formActionIdOf(req.headers, fields)
  if (actionId === null || !CLAIMED_ACTION_ID_RE.test(actionId)) return null
  const args: Record<string, unknown> = {}
  const argSlots: ArgSlot[] = []
  const bodyJson = bodyJsonOf(req.body)
  if (Array.isArray(bodyJson)) {
    bodyJson.slice(0, maxActionArgs).forEach((v, i) => {
      setArg(args, `$${i}`, v)
      argSlots.push({ name: `$${i}`, location: 'body', valueType: valueTypeOf(v) })
      nestedArgSlots(v, `$${i}`, argSlots)
    })
  } else if (isRecord(bodyJson)) {
    assignArgs(args, bodyJson)
    argSlots.push(...slotsFromRecord(bodyJson, 'body'))
    for (const [k, v] of Object.entries(bodyJson)) nestedArgSlots(v, k, argSlots)
  } else if (fields) {
    for (const [k, v] of fields) {
      if (Object.hasOwn(args, k)) continue
      setArg(args, k, v)
      argSlots.push({ name: k, location: 'body', valueType: 'string' })
    }
  }
  const id = actionId.toLowerCase()
  return {
    transport: 'next-action',
    actionId: id,
    actionSource: header === null ? 'form_field' : 'header',
    fidelity: { kind: 'exact' },
    opId: `next-action:${id}`,
    isReadOperation: false,
    args,
    argSlots,
  }
}

/**
 * Whether a Server Action body decodes to the full args `decodeNextActionRequest` reads: a JSON argument array within
 * `maxActionArgs` (the decoder keeps only the `$0..$31` prefix of a longer one) or a multipart body whose field names
 * are all distinct (the decoder keeps the first of a repeated name; the server may read another, like a REST form).
 * Anything else fails closed, never a silently truncated or first-wins reading.
 */
export function nextActionArgsDecodable(
  req: Pick<ProtocolRequestView, 'headers' | 'body'>,
): boolean {
  const bodyJson = bodyJsonOf(req.body)
  if (Array.isArray(bodyJson)) return bodyJson.length <= maxActionArgs
  if (bodyJson !== undefined) return true
  const fields = parseMultipartFields(req)
  return fields !== null && new Set(fields.map(([k]) => k)).size === fields.length
}

/** Request facts the Flight classifier reads; the decoded action id outranks whatever header `headers` carries. */
interface NextActionRequestFacts {
  readonly actionId: string
  readonly origin: string
  readonly headers: Readonly<Record<string, string>>
}

export function decodeNextActionResponse(
  req: NextActionRequestFacts,
  res: ProtocolResponseView,
): CodecResponseDecode {
  if (headerCI(res.headers, 'x-nextjs-action-not-found'))
    return { outcome: 'invalid', hasSubstantiveData: false }
  const read = readFlightPayload(
    {
      status: res.status,
      headers: res.headers,
      body: res.bodyText ?? null,
      requestHeaders: { ...req.headers, 'next-action': req.actionId },
      ...(req.origin ? { requestOrigin: req.origin } : {}),
    },
    true,
  )
  return flightReadDecode(read, res.status)
}

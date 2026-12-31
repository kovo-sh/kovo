/**
 * The one protocol call a recorded request makes, and which object its decoded arguments name. A multiplexed endpoint
 * (`/graphql`, `/rpc`) names its object there and never in its path. Pure over recorded host facts; structural only:
 * an argument is read by the shape of its key (`referent-names.ts`), never against a field wordlist.
 */
import { assertNever } from '../../../shared/run-status.ts'
import { isObservedOperation } from '../../kernel/support/observed-operation.ts'
import { selfIdNorm } from '../../kernel/support/response-leaves.ts'
import { operationCallIds } from '../../protocol/operation-calls.ts'
import { inspectGraphqlRequestSlots } from '../../protocol/operation-ir.ts'
import { readGraphqlOpId } from '../../protocol/graphql-op-id.ts'
import { protocolOpIdOf } from '../../protocol/operation-key.ts'
import type { KisFact } from '../replay/kernel-input-snapshot.ts'
import { NUMERAL_SLOT } from './exact-object-args.ts'
import { perFact } from './per-fact-memo.ts'
import { foldedName, isIdListKey, leafKeyOf } from './referent-names.ts'
import { decodedRequestOf, objectArgsOf, protocolInputOf } from './wire-request.ts'

type Args = Readonly<Record<string, unknown>>

export interface ProtocolCall {
  /** The decoded protocol opId (`gql:query:record`, `trpc:record.byId`). */
  readonly opId: string
  /**
   * The call's own arguments by name. `null`: several calls, arguments the host cannot read in full, or a nested field
   * that names an object of its own, so no one object can be told.
   */
  readonly args: Args | null
}

/** An argument that names an object of a call. */
export interface ProtocolArgument {
  readonly opId: string
  /** Its key path among the call's arguments (`recordId`, `input.recordId`). */
  readonly key: string
  /** Folded like every id corroboration compares (`selfIdNorm`). */
  readonly id: string
}

type ArgumentLeaf = readonly [key: string, value: string]

/** The scalar text and numbers of `args` by key path, array positions dropped; a numeral keeps its wire text. */
export function argumentLeavesOf(args: Args): readonly ArgumentLeaf[] {
  const walk = (key: string, value: unknown): readonly ArgumentLeaf[] => {
    if (typeof value === 'string') return value === '' ? [] : [[key, value]]
    if (typeof value === 'number') return [[key, String(value)]]
    if (Array.isArray(value)) return value.flatMap(v => walk(key, v))
    if (value === null || typeof value !== 'object') return []
    return Object.entries(value).flatMap(([k, v]) =>
      walk(k === NUMERAL_SLOT ? key : `${key}.${k}`, v),
    )
  }
  return Object.entries(args).flatMap(([key, value]) => walk(key, value))
}

const isIdKey = (key: string): boolean => leafKeyOf(`.${key}`).kind !== 'plain'

/**
 * The arguments of a GraphQL document's only root field. The codec keys them `<response key>.<argument>`, those of a
 * nested field by a longer path, and the variables, whose names the client chose, by a bare name.
 */
function rootFieldArgsOf(args: Args): Args | null {
  const own: [string, unknown][] = []
  for (const [path, value] of Object.entries(args)) {
    const [, ...names] = path.split('.')
    const [name, ...nested] = names
    if (name === undefined) continue
    if (nested.length === 0) own.push([name, value])
    else if (argumentLeavesOf({ [names.at(-1)!]: value }).some(([key]) => isIdKey(key))) return null
  }
  return Object.fromEntries(own)
}

/** The protocol call a recorded request makes; `null`: REST, or a request naming no observed operation. */
export const protocolCallOf: (f: KisFact) => ProtocolCall | null = perFact(f => {
  const decoded = decodedRequestOf(f)
  const opId = protocolOpIdOf(decoded.opId)
  if (opId === '' || !isObservedOperation(decoded)) return null
  const args = objectArgsOf(f, decoded)
  const slots = inspectGraphqlRequestSlots(protocolInputOf(f))
  if (slots === null) return { opId, args: operationCallIds(decoded).length === 1 ? args : null }
  if (slots.some(slot => slot.truncated)) return null
  const [slot, ...others] = slots
  if (args === null || slot === undefined || others.length > 0) return { opId, args: null }
  // A persisted operation shows no field: its arguments are the variables the application itself declared.
  if (slot.rootSelections.length === 0) return { opId, args }
  return { opId, args: slot.rootSelections.length === 1 ? rootFieldArgsOf(args) : null }
})

const transportOf = (opId: string): string => opId.slice(0, opId.indexOf(':'))

/**
 * A Server Action is posted to the page it was rendered on, so a path naming an object names the one the page is about. Every
 * other call goes to an endpoint shared by all objects, whose path names at most a container (`/orgs/1/graphql`).
 */
export const isPostedToItsPage = ({ opId }: Pick<ProtocolCall, 'opId'>): boolean =>
  transportOf(opId) === 'next-action'

/** What a call is named after (folded): its GraphQL root field, or the namespace of its RPC procedure. */
export function calledResourceOf(opId: string): string {
  const named = opId.slice(opId.lastIndexOf(':') + 1).split('.')
  return foldedName(named.at(-2) ?? named[0]!)
}

/** The one root field a GraphQL call selects; `null`: another transport, or no one field to tell. */
function rootFieldOf(opId: string): string | null {
  const reading = readGraphqlOpId(opId)
  if (reading.kind !== 'single' || reading.call.kind !== 'root_fields') return null
  const [field, ...others] = reading.call.fields
  return field === undefined || others.length > 0 ? null : field
}

/** `name` starts a word at `at`: an upper-case letter, or either side of an underscore. */
const isWordStart = (name: string, at: number): boolean => {
  const [before, first] = [name[at - 1] ?? '_', name[at] ?? '_']
  return before === '_' || first === '_' || (first >= 'A' && first <= 'Z')
}

/** `whole` opens or closes with `part`, as words of its own (`order` in `orderRefundUpdate`, `record` in `updateRecord`). */
function isNamedAfter(whole: string, part: string): boolean {
  const [folded, sought] = [whole.toLowerCase(), part.toLowerCase()]
  const end = folded.length - sought.length
  if (end < 0) return false
  return (
    (folded.startsWith(sought) && isWordStart(whole, sought.length)) ||
    (folded.endsWith(sought) && isWordStart(whole, end))
  )
}

/**
 * Two GraphQL calls are about one resource: the root field of one is named after that of the other. A word both merely
 * share (`orderUpdate`, `invoiceUpdate`) may be the verb, so it groups nothing.
 */
export function callsSameResource(a: string, b: string): boolean {
  const [ofA, ofB] = [rootFieldOf(a), rootFieldOf(b)]
  return ofA !== null && ofB !== null && (isNamedAfter(ofA, ofB) || isNamedAfter(ofB, ofA))
}

/**
 * What an id argument refers to: `recordId` a record, and the bare `id` of a call what the call is named after. `null`:
 * the key states no reference, as an `id` inside an input object, which may be of anything.
 */
export function referentOfArgument({
  opId,
  key,
}: Pick<ProtocolArgument, 'opId' | 'key'>): string | null {
  const leaf = leafKeyOf(`.${key}`)
  switch (leaf.kind) {
    case 'suffixed_id':
      return leaf.referent
    case 'bare_id':
      return leaf.enclosing === null ? calledResourceOf(opId) || null : null
    case 'plain':
      return null
    default:
      return assertNever(leaf, 'LeafKeyKind')
  }
}

/** The key an argument binds under: what it refers to on any call of its transport, else its own name on its own call. */
export function argumentBindingKeyOf(argument: Pick<ProtocolArgument, 'opId' | 'key'>): string {
  const referent = referentOfArgument(argument)
  return referent === null
    ? `${argument.opId}?${argument.key}`
    : `${transportOf(argument.opId)}#${referent}`
}

/**
 * The arguments naming the call's objects: among the outermost id arguments the bare `id`, else every one there is
 * (`link(recordId, invoiceId)` acts on both). `[]`: none, or any of them is a list of ids or states no reference.
 */
export function protocolArgumentsOf({ opId, args }: ProtocolCall): readonly ProtocolArgument[] {
  if (args === null) return []
  const depthOf = (key: string): number => key.split('.').length
  const ids = argumentLeavesOf(args).filter(([key]) => isIdKey(key))
  const outermost = Math.min(...ids.map(([key]) => depthOf(key)))
  const candidates = ids.filter(([key]) => depthOf(key) === outermost)
  const bare = candidates.filter(([key]) => leafKeyOf(`.${key}`).kind === 'bare_id')
  const named = bare.length > 0 ? bare : candidates
  const isUntold = ([key]: ArgumentLeaf): boolean =>
    isIdListKey(`.${key}`) || referentOfArgument({ opId, key }) === null
  return named.some(isUntold)
    ? []
    : named.map(([key, value]) => ({ opId, key, id: selfIdNorm(value) }))
}

/** The id of the one argument a call sends (`user(id: 7)`); `null`: it sends none, others too, or no single id. */
export function soleArgumentIdOf(call: ProtocolCall): string | null {
  if (call.args === null || argumentLeavesOf(call.args).length !== 1) return null
  return Object.keys(call.args).length === 1 ? (protocolArgumentsOf(call)[0]?.id ?? null) : null
}

/** Two arguments name one object: the same id of the same referent, on one transport. */
export const isSameArgument = (a: ProtocolArgument, b: ProtocolArgument): boolean =>
  a.id === b.id && argumentBindingKeyOf(a) === argumentBindingKeyOf(b)

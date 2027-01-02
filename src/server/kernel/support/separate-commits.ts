/**
 * FP-36 separate commits behind a `lost_update` (pure kernel support, zero I/O). A server may coalesce identical
 * concurrent writes and answer all of them with ONE commit's reply: the leaf then moves once for two accepted requests
 * and nothing was lost.
 *
 * A reply leaf (body, or the `Location` of a created resource) that differs on every serial commit names the commit. When
 * the app serves such leaves, one of them must name burst commits worth more than the leaf moved. Two kinds of leaf name
 * no commit: one the request itself sent, and a readout of the conserved state (`{"balance":90}` twice is what a real
 * lost update answers). Replies with no such leaf (`{"ok":true}`) do not show either reading, and are not refused.
 */
import { carriesToken } from './carries-token.ts'
import { responseWireLeaves, type WitnessedWireExchange } from '../wire-leaves.ts'

/** The conserved leaf: its path and the value both twins start from. */
export interface ConservedLeaf {
  readonly path: string
  readonly start: number
}
/** One twin's settled writes (serial: in their proven order), each one's sealed request and how far it moves the leaf. */
interface SettledWrites {
  readonly writes: readonly WitnessedWireExchange[]
  readonly requests: readonly (string | null)[]
  readonly moved: readonly number[]
}
export interface SeparateCommitsInput {
  readonly leaf: ConservedLeaf
  readonly serial: SettledWrites
  readonly burst: SettledWrites
  /** How far the burst moved the leaf. */
  readonly effect: number
}

const near = (a: number, b: number): boolean =>
  Math.abs(a - b) <= 1e-9 * Math.max(1, Math.abs(a), Math.abs(b))
const sum = (xs: readonly number[]): number => xs.reduce((a, b) => a + b, 0)

type Reply = ReadonlyMap<string, string>

/** Every reply value by path (a repeated path keeps its values in order); transport headers name no commit. */
function replyOf(m: WitnessedWireExchange): Reply {
  const values = new Map<string, string[]>()
  for (const { format, path, value } of responseWireLeaves(m).leaves) {
    if ((format === 'hdr' && path !== 'hdr:location') || format === 'cookie') continue
    values.set(path, [...(values.get(path) ?? []), value.trim()])
  }
  return new Map([...values].map(([p, vs]) => [p, vs.length === 1 ? vs[0]! : JSON.stringify(vs)]))
}

const fieldOf = (path: string): string => path.slice(path.lastIndexOf('.') + 1)

/**
 * The serial replies read the conserved state out, just before or just after each write. A leaf of another name that
 * steps by one reads the same as a sequence id (`{"id":1}`, `{"id":2}`), so only the state's own field name is a readout.
 */
function readsState(
  path: string,
  values: readonly string[],
  { leaf, serial: { moved } }: SeparateCommitsInput,
): boolean {
  const states = [0, ...moved].map((_, i) => leaf.start + sum(moved.slice(0, i)))
  const at = (lag: 0 | 1) => values.every((v, i) => v !== '' && near(Number(v), states[i + lag]!))
  if (!at(0) && !at(1)) return false
  return !moved.every(d => near(Math.abs(d), 1)) || fieldOf(path) === fieldOf(leaf.path)
}

/** Whether the replies leave room for a lost commit (see the module doc). */
export function provesSeparateCommits(input: SeparateCommitsInput): boolean {
  const { serial, burst, effect } = input
  // One serial reply tells no commit id from a constant.
  if (serial.writes.length < 2) return true
  const [serialReplies, burstReplies] = [serial.writes.map(replyOf), burst.writes.map(replyOf)]
  // Each request sends its own reply's value and no other's: equal requests never explain replies that differ.
  const echoes = (values: readonly string[]) =>
    serial.requests.every((q, i) =>
      values.every((v, j) => q !== null && carriesToken(q, v) === (i === j)),
    )
  const commitPaths = [...serialReplies[0]!.keys()].filter(path => {
    const values = serialReplies.flatMap(r => r.get(path) ?? [])
    return (
      values.length === serialReplies.length &&
      new Set(values).size === values.length &&
      !echoes(values) &&
      !readsState(path, values, input)
    )
  })
  if (commitPaths.length === 0) return true
  return commitPaths.some(path => {
    const ids = burstReplies.map(reply => reply.get(path))
    if (ids.includes(undefined)) return false
    const named = sum(burst.moved.filter((_, i) => ids.indexOf(ids[i]) === i))
    return Math.abs(named) > Math.abs(effect) && !near(named, effect)
  })
}

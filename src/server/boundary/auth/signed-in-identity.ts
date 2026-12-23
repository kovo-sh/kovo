/**
 * Whom a replayed `GET` was signed in as, read from where its JSON answer names an account. Naming one anywhere is not
 * enough: a tenant selector swapped on a vulnerable app also brings the other account into the answer, as a member or the
 * owner of the selected tenant. An answer speaks for its caller only when, compared with the caller's own answer:
 *   - it names one of the two accounts, at exactly the same places, none of them in a list;
 *   - no record around those places changed with it (`{ name: 'Org B', owner: { email } }` describes the org, while
 *     `{ ok: true, user: { email } }` only wraps the account).
 * A flat record of a tenant that names its owner and nothing of the tenant's id looks like an account's own record; the
 * proof also refuses a value the answer repeats ({@link reflects}), which is how such a record names its tenant.
 */
import { accountOf } from './issued-header-peers.ts'
import { jsonLeaves, type JsonLeaf, type JsonPlace } from './issued-session-headers.ts'

/** A replay's answer body, as text and as its JSON leaves. */
export interface AnswerBody {
  readonly text: string
  readonly leaves: readonly JsonLeaf[]
}

export const readAnswerBody = (text: string): AnswerBody => ({ text, leaves: jsonLeaves(text) })

/** The places that name `account`, by path; null when there is none, or one is inside a list. */
function placesNaming(body: AnswerBody, account: string): Map<string, JsonPlace | null> | null {
  const places = new Map<string, JsonPlace | null>()
  for (const { value, place } of body.leaves) {
    if (accountOf(value) !== account) continue
    const path: string[] = []
    for (let at = place; at !== null; at = at.parent) {
      if (Array.isArray(at.container)) return null
      path.push(at.key)
    }
    places.set(JSON.stringify(path), place)
  }
  return places.size > 0 ? places : null
}

const mentions = (body: AnswerBody, account: string): boolean =>
  body.leaves.some(({ value }) => accountOf(value) === account)

/** Whether every scalar directly in the two containers is the same. */
function sameScalars(a: JsonPlace['container'], b: JsonPlace['container']): boolean {
  const [left, right] = [new Map(Object.entries(a)), new Map(Object.entries(b))]
  const nested = (value: unknown) => value !== null && typeof value === 'object'
  return [...new Set([...left.keys(), ...right.keys()])].every(key => {
    const [x, y] = [left.get(key), right.get(key)]
    return x === y || (nested(x) && nested(y))
  })
}

/** Whether `answer` can say who is signed in: it names `account` outside any list. */
export const namesCaller = (answer: AnswerBody, account: string): boolean =>
  placesNaming(answer, account) !== null

/** Who `swapped` was signed in as, given the answer `own` to `account`'s unchanged request (see the module doc). */
export function signedInAs(
  own: AnswerBody,
  swapped: AnswerBody,
  account: string,
  peer: string,
): 'own' | 'peer' | 'unread' {
  const before = placesNaming(own, account)
  if (before === null || mentions(own, peer)) return 'unread'
  const isPeer = mentions(swapped, peer)
  if (isPeer === mentions(swapped, account)) return 'unread'
  const after = placesNaming(swapped, isPeer ? peer : account)
  if (after?.size !== before.size || [...before.keys()].some(path => !after.has(path)))
    return 'unread'
  if (!isPeer) return 'own'
  const records = new Set([...before.values()].map(place => place?.container))
  for (const [path, place] of before) {
    let a = place?.parent ?? null
    let b = after.get(path)?.parent ?? null
    for (; a !== null && b !== null; a = a.parent, b = b.parent)
      if (!records.has(a.container) && !sameScalars(a.container, b.container)) return 'unread'
  }
  return 'peer'
}

/** Whether the answer repeats a header value sent to it, as a lookup by that value does. */
export function reflects(body: AnswerBody, value: string): boolean {
  const needle = value.toLowerCase()
  return [body.text, ...body.leaves.map(leaf => leaf.value)].some(text =>
    text.toLowerCase().includes(needle),
  )
}

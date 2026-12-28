/** A stored `browser_exec` round on an append-only create route: `POST /posts` creates the `/posts/42` bob then opens. */
import assert from 'node:assert/strict'
import { liveRound, type PriorHop } from './live-witness-round.ts'

type RoundOptions = NonNullable<Parameters<typeof liveRound>[3]>

/** Where the create names its new record: a `201` / `303` `Location`, or the JSON body. */
type CreatedVia = 'location' | 'redirect' | 'json'

function createWrite(via: CreatedVia): Omit<PriorHop, 'persona'> {
  const hop = { method: 'POST', path: '/posts' } as const
  if (via === 'json') return { ...hop, status: 201, answer: { responseBody: '{"id":42}' } }
  const answer = {
    responseHeaders: { location: '/posts/42' },
    responseBody: '',
    headerCustody: { locationCount: 1, headerTruncated: false },
  }
  return { ...hop, status: via === 'location' ? 201 : 303, answer }
}

export const appendOnly = ({
  created = 'json',
  ...opts
}: Pick<RoundOptions, 'before' | 'controlPage'> & { readonly created?: CreatedVia }) =>
  liveRound('bob', 1, undefined, {
    before: [],
    ...opts,
    probePath: '/posts/42',
    write: createWrite(created),
  })

/** The hint steers to a harmless sibling of `/posts/:id`, never to a pre-write read of the created record. */
export function assertSiblingHint(hint: string): void {
  assert.match(hint, /create a harmless sibling record \(plain text, no nonce\) in kovo\.setup\(\)/)
  assert.match(hint, /have 'bob' GET that sibling URL with a 2xx answer/)
  assert.ok(hint.includes("same route template '/posts/:id' and query keys"), hint)
  assert.match(hint, /as a DIFFERENT user in kovo\.probe\(\)/)
  assert.doesNotMatch(hint, /GET the exact URL|fetch\('|<clean url>/)
  assert.doesNotMatch(hint, /kovo\.(http|bind|prove|diff|browser)\b|browser\.visit/)
}

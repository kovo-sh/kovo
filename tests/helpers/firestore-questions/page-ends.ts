/**
 * Group X: a page whose document is deleted while it listens, and one that says goodbye right after it handed over changes. "Handed over":
 * the service has answered the request with them.
 */
import type { OpenChannel } from './channel.ts'
import type { Lab, Reply } from './lab.ts'
import type { Json } from './values.ts'
import { sleep } from './values.ts'

/** So long a page waits for more, once it has heard something. */
const MORE_MS = 5000

export async function pageEndQuestions(lab: Lab, asks: (group: string) => boolean): Promise<void> {
  if (!asks('X')) return
  const { q, seed, look, remove, listen, oneDocument, openForChanges, personOf, w } = lab
  const owner = personOf('ada').uid

  /** What the page hears from now on: until something comes, and then for a while. */
  const hears = async (page: OpenChannel, change: () => Promise<unknown>) => {
    const before = page.events.length
    await change()
    await page.until((_, at) => at >= before, 30_000)
    await sleep(MORE_MS)
    return page.events.slice(before)
  }
  /** Listens to one document, which is deleted and then made again: a target that has ended does not hear of that. */
  const deleted = async (path: string, who: string): Promise<Reply> => {
    const data = { owner, text: 'here' }
    await seed({ [path]: data })
    const page = await listen('ada', oneDocument(path))
    const first = [...page.events]
    const whenDeleted = await hears(page, () => remove(who, path))
    const whenMadeAgain = await hears(page, () => seed({ [path]: { ...data, text: 'again' } }))
    await page.close()
    return { status: page.opened.status, facts: { first, whenDeleted, whenMadeAgain } }
  }
  await q('X01', 'One document whose rule looks at its data is deleted by somebody else', () =>
    deleted('kc_notes/x1', 'admin'),
  )
  await q('X02', 'The page of its owner deletes it', () => deleted('kc_notes/x2', 'ada'))
  await q('X03', 'One document open to everybody is deleted', () => deleted('kc_open/x3', 'admin'))

  /** Hands over changes, one list for each request, and says goodbye as soon as all are answered. Which are there afterwards? */
  const goodbye = async (id: string, requests: readonly (readonly string[])[]): Promise<Reply> => {
    const page = await openForChanges('ada')
    const { streamToken } = page
    const heard = page.events.length
    const change = (name: string): Json => ({
      streamToken,
      writes: [w.set(`kc_open/${id}-${name}`, { name })],
    })
    const answers = []
    for (const names of requests) answers.push(await page.send(...names.map(change)))
    const heardBefore = page.events.length - heard
    await page.close()
    await sleep(MORE_MS)
    const there = []
    for (const name of requests.flat()) if (await look(`kc_open/${id}-${name}`)) there.push(name)
    return { facts: { answers, there }, varies: { heardBefore } }
  }
  await q('X04', 'Three changes in one request, and goodbye once it is answered', () =>
    goodbye('x4', [['a', 'b', 'c']]),
  )
  await q('X05', 'Three changes in three requests, and goodbye once they are answered', () =>
    goodbye('x5', [['a'], ['b'], ['c']]),
  )
  const many = Array.from({ length: 10 }, (_, i) => `n${i}`)
  await q('X06', 'Ten changes in one request, and goodbye once it is answered', () =>
    goodbye('x6', [many]),
  )
}

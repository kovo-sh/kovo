/** Group U: a genuine ID token that runs out, by REST and on a page that keeps listening. Comes last: the place's time moves on. */
import type { Lab } from './lab.ts'
import { claimsOf } from './values.ts'

export async function tokenEndQuestions(lab: Lab, asks: (group: string) => boolean): Promise<void> {
  if (!asks('U')) return
  const { q, seed, get, patch, signIn, personOf, listen, listenOnce, oneDocument, place, wants } =
    lab
  const ada = personOf('ada')
  await seed({ 'kc_notes/u': { owner: ada.uid, text: 'u' }, 'kc_open/u': { a: 1 } })
  await signIn('ada')
  const end: number = claimsOf(ada.token).exp
  const channel = wants('U05') ? await listen('ada', oneDocument('kc_notes/u')) : null
  const first = channel?.events.length ?? 0
  /** Changes the document the page listens to. Did the page hear of it? */
  const isHeard = async (text: string): Promise<boolean> => {
    await patch('admin', 'kc_notes/u', { text }, { mask: ['text'] })
    return channel?.until(event => event.includes(`"${text}"`), 10_000) ?? false
  }

  await place.passUntil(end - 30)
  const early = channel === null ? false : await isHeard('before')
  await q('U01', 'REST: 30 seconds before the end', async () => ({
    ...(await get('ada', 'kc_notes/u')),
    fields: false,
  }))
  const heard: string[] = []
  for (const [id, late, when] of [
    ['U02', 5, '5 seconds after the end'],
    ['U03', 240, '4 minutes after the end'],
    ['U04', 400, 'almost 7 minutes after the end'],
  ] as const) {
    await place.passUntil(end + late)
    await q(id, `REST: ${when}`, async () => {
      const own = await get('ada', 'kc_notes/u')
      const open = await get('ada', 'kc_open/u')
      return { ...own, fields: false, facts: { own: own.status, open: open.status } }
    })
    if (channel === null) continue
    if (channel.ended) heard.push('channel ended')
    else heard.push((await isHeard(`after${late}`)) ? 'new data came' : 'nothing came')
  }
  if (channel !== null)
    await q('U05', 'A page that keeps listening over the end of its token', async () => {
      await channel.until(event => /^REMOVE|^error|^channel/.test(event), 10_000)
      const events = channel.events.slice(first).filter(event => !event.startsWith('document'))
      await channel.close()
      return { status: channel.opened.status, facts: { early, heard, events } }
    })
  await q('U06', 'Opening a channel with the run-out token', () =>
    listenOnce('ada', oneDocument('kc_notes/u')),
  )
}

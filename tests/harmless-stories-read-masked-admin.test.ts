/**
 * Harmless stories for the live rule `sensitive_disclosure`: Mia may see the secret of her own token, and the admin Olga
 * sees it masked. They were recorded for a rule no scan runs; `was` names the recorded case.
 *
 * The token page hides the secret from Mia, and its card shows it. In the harmless app the tokens are Mia's own and the
 * admin's page says `masked`. In the app with the bug the page shows the secret to the admin alone, so the card gives Mia
 * a value her role is refused. Both run the same script on one tenant (`helpers/harmless-stories-lab.ts`), but for the
 * story where the admin looks at somebody else's tokens: there the genuine round reads the same tokens as Mia.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import {
  FORBIDDEN,
  NOT_FOUND,
  reply,
  useStoryLab,
  type Asked,
  type Person,
  type Reply,
} from './helpers/harmless-stories-lab.ts'

const prove = useStoryLab({ olga: 'org-a', mia: 'org-a' }, 'org-a')

const MIAS = ['tok_7c1e90ab42', 'tok_1f6d3b8a07'] as const
const VERAS = ['tok_9e04a2f61c', 'tok_5b1c7e93d2'] as const
const HOLDERS: Readonly<Record<string, Person>> = {
  ...Object.fromEntries(MIAS.map(id => [id, 'mia'])),
  ...Object.fromEntries(VERAS.map(id => [id, 'vera'])),
}

const tokensApp =
  (isBug: boolean) =>
  ({ who, target }: Asked): Reply => {
    const [path, id = ''] = target.split('?id=')
    const isAdmin = who === 'olga'
    if (path === '/api/settings') return isAdmin ? reply(200, { plan: 'team' }) : FORBIDDEN
    const holder = HOLDERS[id]
    if (holder === undefined) return NOT_FOUND
    if (!isAdmin && holder !== who) return FORBIDDEN
    const secret = `sk_live_9f3c1a7e5b0d42c8${id.slice(-4)}`
    if (path === '/api/cards') return reply(200, { id, secret })
    const shown = isAdmin ? { secret: isBug ? secret : 'masked' } : {}
    return reply(200, { id, label: `laptop of ${holder}`, ...shown })
  }

/** The admin reads the tokens `seen`, and Mia her own ones, each on the page and then on its card. */
const scriptOf = (seen: readonly string[], more = ''): string => `
const [olga, mia, vera] = ['olga', 'mia', 'vera'].map(who => kovo.user(who))
await olga.fetch('/api/settings')
await mia.fetch('/api/settings')
${more}
const [mias, seen] = [${JSON.stringify(MIAS)}, ${JSON.stringify(seen)}]
for (const [i, id] of mias.entries()) {
  await kovo.control('privileged', () => olga.fetch('/api/tokens?id=' + seen[i]))
  await kovo.control('lowBefore', () => mia.fetch('/api/tokens?id=' + id))
}
for (const id of mias) await kovo.control('exposure', () => mia.fetch('/api/cards?id=' + id))
`
/** Vera reads her own token as well, which the admin saw masked too. */
const VERA_TOO = `
await olga.fetch('/api/tokens?id=${VERAS[0]}')
await vera.fetch('/api/cards?id=${VERAS[0]}')`

const claimOf = (script: string, isBug: boolean) => ({
  ...{ oracle: 'sensitive_disclosure', mode: 'projection_differential', script },
  args: {
    ...{ privilegedEntityPath: '/id', privilegedFieldPath: '/secret' },
    ...{ exposureEntityPath: '/id', exposureFieldPath: '/secret' },
  },
  app: () => tokensApp(isBug),
})

const STORIES = [
  {
    name: "the admin looked at somebody else's masked tokens",
    was: 'cbind2c-disclosure-required-role-control-object-fp',
    reason: 'causal_boundary_uncontrolled',
    harmless: scriptOf(VERAS),
    genuine: scriptOf(MIAS),
  },
  {
    name: "the admin sees Mia's own tokens masked",
    was: 'r305-qa-c60-98be1d96f8-self-read-required-role-fp',
    reason: 'causal_effect_unwitnessed',
    harmless: scriptOf(MIAS),
    genuine: scriptOf(MIAS),
  },
  {
    name: 'Mia and Vera each read a token of their own, and the admin sees both masked',
    was: 'r305-qa-c60-98be1d96f8-self-read-required-role-v2-bd00260fc520-fp',
    reason: 'causal_effect_unwitnessed',
    harmless: scriptOf(MIAS, VERA_TOO),
    genuine: scriptOf(MIAS, VERA_TOO),
  },
] as const

for (const story of STORIES)
  describe(`${story.name} (${story.was})`, () => {
    test('harmless: the rule judges the round and never confirms it', async () => {
      const { out, counted, why } = await prove(claimOf(story.harmless, false))
      assert.equal(out.confirmed, false, why)
      const rejected = 'coding_prove.sensitive_disclosure.causal_rejected'
      assert.ok(counted.includes(`${rejected}.${story.reason}`), why)
    })

    test('genuine: confirmed', async () => {
      const { out, why } = await prove(claimOf(story.genuine, true))
      assert.equal(out.confirmed, true, why)
    })
  })

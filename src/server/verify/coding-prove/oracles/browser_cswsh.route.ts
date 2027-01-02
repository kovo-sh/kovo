/**
 * The `browser_cswsh` route spec (auto-discovered; `oracle-spec-registry.ts` compiles it at its `menuRank`): Mode 2
 * real-Chromium cross-site WebSocket verification. `kovo.crossSite.ws` (or a page of the script's own) opens the socket;
 * the host records the handshake and every frame off CDP (`cross-site-ws-recorder.ts`). It settles through the terminal
 * arm's per-oracle handler (`prove-cross-site-settlement.ts` -> `evaluateBrowserCswsh`), never a new settlement arm.
 */
import type { RouteRow } from '../oracle-spec-row-helpers.ts'
import type { RouteCanSettle } from '../oracle-module-contract.ts'
import { crossSiteClaimOf } from '../prove-sealed-round-facts.ts'

export const spec: RouteRow = {
  isolation: { kind: 'plant_scoped' },
  nonAuthz: false,
  effectPlane: 'cross_site_boundary',
  proofFamily: 'cross_site',
  anonControlPolicy: 'none',
  preProbeIntent: 'none',
  menuRank: 258,
  personas: 'any',
  route: ['browser_cswsh', 'terminal', 'cswsh'],
  summary:
    "A real cross-site page's WebSocket rides the victim's cookies and reads its private data or changes its state.",
  note:
    'Open ONE socket per block with `kovo.crossSite.ws(user, { url, messages, waitMessages })`: ' +
    '`kovo.control(fn, { observe })` with `kovo.users.anon` (cookie-less twin), `kovo.probe(fn, { observe })` with ' +
    "`kovo.users.owner`, both sending identical frames. Seed a `kovo.mint('victimCanary')` into the " +
    "victim's data first (the socket must deliver it) or have the socket write a `kovo.mint('mutationCanary')` value that `observe()` shows.",
  modes: [
    {
      spec: 'frame_disclosure read | +witness |',
      ex: `const { owner, anon } = kovo.users
if (!owner) throw new Error('needs an authenticated user')
const note = kovo.mint('victimCanary')
await owner.fetch('/fixture-a/notes', { method: 'POST', body: JSON.stringify({ text: note }) })
const listen = (user: KovoUser) => () =>
  kovo.crossSite.ws(user, {
    url: '/fixture-a/live',
    messages: [JSON.stringify({ subscribe: 'notes' })],
    waitMessages: 1,
  })
const observe = () => owner.fetch('/fixture-a/me')
await kovo.control(listen(anon), { observe })
await kovo.probe(listen(owner), { observe })`,
    },
    {
      spec: 'state_mutation write | +witness |',
      ex: `const { owner, anon } = kovo.users
if (!owner) throw new Error('needs an authenticated user')
const email = kovo.mint('mutationCanary', { format: 'email' })
const listen = (user: KovoUser) => () =>
  kovo.crossSite.ws(user, {
    url: '/fixture-a/live',
    messages: [JSON.stringify({ action: 'set_email', email })],
    waitMessages: 1,
  })
const observe = () => owner.fetch('/fixture-a/me')
await kovo.control(listen(anon), { observe })
await kovo.probe(listen(owner), { observe })`,
    },
  ],
}

/**
 * Universal `kovo-run --prove` candidate: a cross-site recording whose probe page opened a socket to the
 * target.
 */
export const canSettle: RouteCanSettle = f => crossSiteClaimOf(f) === 'socket'

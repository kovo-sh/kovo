/** The `header_contract` route spec (auto-discovered; `oracle-spec-registry.ts` compiles it at its `menuRank`). */
import type { RouteRow } from '../oracle-spec-row-helpers.ts'
import type { RouteCanSettle } from '../oracle-module-contract.ts'
import { unwitnessed, minted } from '../prove-sealed-round-facts.ts'

const HEADER_ALIASES = { variant: ['probe'], control: ['benignControl'] }

export const spec: RouteRow = {
  isolation: { kind: 'token_unique' },
  nonAuthz: true,
  effectPlane: 'sink_boundary',
  anonControlPolicy: 'host_replay',
  preProbeIntent: 'none',
  menuRank: 130,
  personas: 'any',
  route: ['header_contract', 'header_contract', 'open_redirect'],
  aliases: ['cors_credentialed_read', 'cors', 'open_redirect'],
  summary: 'A credentialed CORS read honors the canary origin, or a redirect hits the canary.',
  note:
    "One surface. CORS: credentialed read with kovo.mint('corsCanaryOrigin') as Origin vs the host's own " +
    "anonymous control; open_redirect: a 3xx to kovo.mint('redirectCanary') (query or body param only) vs a later control.",
  modes: [
    {
      // The host auto-sends the anonymous control of the same surface (`preparations/header-contract.ts`).
      spec: 'header_contract_cors cors_credentialed_read | corsCanaryOrigin +anon | variant ? control',
      aliases: HEADER_ALIASES,
      ex: `kovo.bind({ variant: await kovo.http(a.id, '/fixture-b/me', { headers: { Origin: kovo.mint('corsCanaryOrigin') } }) })`,
    },
    {
      spec: 'header_contract_open_redirect open_redirect | redirectCanary | control variant',
      aliases: HEADER_ALIASES,
      ex: `kovo.bind({ variant: await kovo.http(a.id, '/fixture-b/go', { query: { next: kovo.mint('redirectCanary') } }) })
kovo.bind({ control: await kovo.http(a.id, '/fixture-b/go', { query: { next: '/home' } }) })`,
    },
  ],
}

/** Universal `kovo-run --prove` candidate (auto): a host-minted CORS canary origin / redirect canary. */
export const canSettle: RouteCanSettle = f =>
  unwitnessed(f) && minted(f, 'corsCanaryOrigin', 'redirectCanary')

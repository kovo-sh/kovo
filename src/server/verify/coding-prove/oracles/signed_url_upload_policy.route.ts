/** The `signed_url_upload_policy` route spec (auto-discovered; `oracle-spec-registry.ts` compiles it at its `menuRank`). */
import { p, type RouteRow } from '../oracle-spec-row-helpers.ts'
import type { RouteCanSettle } from '../oracle-module-contract.ts'
import {
  singleProbe,
  soleArm,
  unwitnessed,
  wasServed,
  type SealedRoundFacts,
} from '../prove-sealed-round-facts.ts'

export const spec: RouteRow = {
  isolation: { kind: 'plant_scoped' },
  nonAuthz: false,
  effectPlane: 'state',
  proofFamily: 'usage_limit',
  anonControlPolicy: 'none',
  preProbeIntent: 'none',
  menuRank: 160,
  personas: 'any',
  route: ['signed_url_upload_policy', 'signed_url_upload_policy', 'signed_url_mint'],
  summary: "A minted upload URL omits its source handler's size bounds.",
  note:
    '`probe` = the 2xx JSON upload-URL mint; kovo.args.handler = its host AST-attested mint handler, ' +
    'the kernel re-checks the one cloud-storage URL the mint returns for size bounds; if it returns several, ' +
    'kovo.args.mintedUrl names the upload one.',
  modes: [
    {
      spec: 'signed_url_upload_mint upload_url_mint | +witness | probe',
      params: [p('handler', 'json', 'Mint handler ref { handlerFile, handlerSymbol }.')],
      ex: `const { probe: r } = await kovo.probe(() =>
  a.fetch('/fixture-a/uploads/sign', { method: 'POST', json: { name: 'a.png' } }))
console.log('minted', r.status)`,
    },
  ],
}

/** Whether the round names the mint handler the host attests over the mounted source. */
const hasHandlerParam = (f: SealedRoundFacts): boolean => f.paramNames.has('handler')

/** Universal `kovo-run --prove` candidate: a served mint probe whose round names its `handler`. */
export const canSettle: RouteCanSettle = f => {
  const probe = soleArm(f, 'probe')
  return (
    unwitnessed(f) &&
    singleProbe(f) !== null &&
    probe !== null &&
    wasServed(probe) &&
    hasHandlerParam(f)
  )
}

/**
 * `/kovo-sdk/errors/signed_scope_replay_gap.md`: a `cryptographic_scope_replay` round whose bound source and replay
 * never crossed a scope boundary. The commonest cause in blind target-model runs: the token-minting `POST` bound as
 * `sourceValidIssuance`, so the source route differs from the replayed read and both sit in one scope.
 */
import type { KovoSdkRejectCodeCard } from './reject-code-card.ts'

export const SIGNED_SCOPE_REPLAY_GAP_CARD: KovoSdkRejectCodeCard<'signed_scope_replay_gap'> = {
  kind: 'signed_scope_replay_gap',
  codes: ['same_principal_not_replay', 'same_tenant_and_scope_not_replay'],
  oracle: 'cryptographic_scope_replay',
  mode: 'signed_scope_replay',
  why: 'the bound source and replay share one scope: no signed token was replayed outside the scope it was issued for.',
  steps: [
    'Mint the token with an UNBOUND request: the minting `POST` is never `sourceValidIssuance` (its route differs from the replayed read).',
    'Bind as `sourceValidIssuance` the in-scope read: the same route the replay hits, on the resource the token was issued for, carrying the token.',
    'Bind as `tamperedSignatureControl` the out-of-scope target with a tampered signature (refused), then as `replayedAcceptance` the untampered token on that same out-of-scope route (as the same user or `kovo.users.anon`).',
  ],
  example: `// kovo-run --prove cryptographic_scope_replay --mode signed_scope_replay <<'EOF' ... EOF
const { owner } = kovo.users
if (!owner) throw new Error('needs a signed-in user')
const minted = await owner.fetch('/fixture-c/links', { method: 'POST', json: { scope: 'fixture-a' } })
const { sig } = (await minted.json()) as { sig: string }
const read = (file: string, s: string) => owner.fetch('/fixture-c/files/' + file + '?sig=' + encodeURIComponent(s))
kovo.bind({ sourceValidIssuance: await read('fixture-a', sig) }) // in scope, same route as the replay
kovo.bind({ tamperedSignatureControl: await read('fixture-b', sig + 'x') }) // out of scope, tampered: refused
kovo.bind({ replayedAcceptance: await read('fixture-b', sig) }) // out of scope, untampered: the replay
`,
}

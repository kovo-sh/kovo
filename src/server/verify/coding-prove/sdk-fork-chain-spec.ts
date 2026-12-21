/**
 * `kovo.bindFromHop` (cross-plane) and `kovo.fork` SDK surface (`layer: verify`, documentation only): the member docs
 * and types rendered into `kovo.d.ts` for the proof-chain value reader (`prove-chain-ledger.ts`) and the fork-scoped
 * chain runner (`prove-fork-chain.ts`). Both are registered unconditionally: a round whose run attached no capture
 * plane / fork universe fails the call closed (`plane_capture_unavailable` / `fork_unavailable`), so the rendered
 * surface never drifts per run.
 */
import type { SdkMemberSpec } from './sdk-surface-spec.ts'

export const BIND_FROM_HOP_MEMBER: SdkMemberSpec = {
  type:
    "(hop: KovoExchangeRef, pointer: string, options?: { from?: 'body' | 'location' } | { from: 'smtp'; " +
    "envelope: string } | { from: 'db'; phase: 's0PreControl' | 's1PreProbe' | 's2PostProbe' | 's3Persist' } | " +
    "{ from: 'dom'; navigation: string; attribute?: string }) => KovoMintHandle",
  doc: [
    "Opaque handle of the scalar at `pointer` of a `kovo.hop` response's 2xx JSON body (or its created Location);",
    'send the handle in a later hop (the host substitutes the value). Pre-auth hops may produce values. Refused:',
    "low-entropy values, values carrying a host mint, and values the hop's own request already sent.",
    "Cross-plane: a value the hop caused on a sealed plane — `{ from: 'smtp', envelope }` (`/headers/<name>`,",
    "`/body/<pointer>`), `{ from: 'db', phase }` (`/<table>/<pk>/<column>`), `{ from: 'dom', navigation }` (CSS",
    'selector). A DB value is host-only: its chain never confirms.',
  ],
  optional: false,
}

export const FORK_MEMBER: SdkMemberSpec = {
  type: '<T>(fn: () => Promise<T> | T) => Promise<T>',
  doc: [
    'Run `fn` on a copy-on-write fork of the target universe (always disposed): destructive chain steps stay there,',
    "and each chain ablation decoy runs on its own sibling fork. Rejects `fork_unavailable` when the run can't fork.",
  ],
  optional: false,
}

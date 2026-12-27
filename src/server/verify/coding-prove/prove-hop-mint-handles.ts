/**
 * The mint handles one brokered `kovo.http` / `kovo.jar()` hop carries (`layer: verify`). An opaque `__KOVO_MINT_<hex>__`
 * handle resolves only against the mints of the round that dispatches it. A well-formed handle this round never minted
 * (kept from an earlier round or an explore run) has no plaintext to substitute, so it would reach the target as
 * literal text and fail far from its cause; the hop refuses it before any request is sent.
 *
 * A `kovo.mint('stepUpFactor')` handle lives in the round's secret custody instead of its mints (`factorHandles`): it is
 * live and attributed to the hop like any mint handle, and its code is substituted after the mints.
 */
import type { ProveRawWire } from './prove-chain-ablation.ts'
import { extractHandles, ProveSandboxApiMisuseError } from './prove-sandbox-api.ts'
import type { RoundState } from './prove-round-state.ts'
import { proveWireBodyHandleCarrier } from './prove-recorded-wire-body.ts'

const STALE_HANDLE_USAGE =
  "const h = kovo.mint('victimCanary') // mint inside this script: every round re-runs it and mints fresh handles"

/** A raw hop refused for carrying a mint handle this round never minted (zero hops sent). */
const STALE_MINT_HANDLE_COUNTER = 'coding_prove.http.stale_mint_handle_refused'

/** Every mint handle of the hop, and those its URL carries. */
interface HopMintHandles {
  readonly urlHandles: ReadonlySet<string>
  readonly usedHandles: Set<string>
}

/** The hop's mint handles, each one a live mint of the dispatching round; a stale handle raises `sandbox_api_misuse`. */
export function hopMintHandlesOf(
  mints: RoundState['mints'],
  factorHandles: ReadonlySet<string>,
  hop: ProveRawWire,
  onCounter: ((name: string) => void) | undefined,
): HopMintHandles {
  const carried = (field: string, text: string | undefined): string[] => {
    const handles = extractHandles(text, mints)
    const stale = handles.find(h => !mints.has(h) && !factorHandles.has(h))
    if (stale === undefined) return handles
    onCounter?.(STALE_MINT_HANDLE_COUNTER)
    throw new ProveSandboxApiMisuseError(
      `user.fetch: ${field} carries ${stale}, a mint handle this round never minted (a stale handle kept from an ` +
        'earlier round or run); nothing was sent',
      STALE_HANDLE_USAGE,
    )
  }
  const urlHandles = new Set(carried('the url', hop.url))
  const usedHandles = new Set([
    ...urlHandles,
    ...carried('the body', hop.body),
    ...(hop.wireBody ? carried('the body', proveWireBodyHandleCarrier(hop.wireBody)) : []),
    ...Object.entries(hop.headers).flatMap(([name, v]) => carried(`header "${name}"`, v)),
  ])
  return { urlHandles, usedHandles }
}

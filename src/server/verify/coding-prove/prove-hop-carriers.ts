/** The texts of one hop a placeholder or a minted value could ride in (`layer: verify`). */
import type { HeaderBag } from '../../core/http/header-read.ts'
import type { ProveWireBody } from './prove-http-body.ts'
import type { PreparedExchange } from './prove-prepared-exchange.ts'
import { proveWireBodyHandleCarrier, proveWireBodyScanText } from './prove-recorded-wire-body.ts'

/** Every text a hop's secret placeholders could ride in. */
export const hopCarriersOf = (
  url: string,
  headers: NonNullable<HeaderBag>,
  body: string | undefined,
  wireBody: ProveWireBody | undefined,
): readonly string[] => [
  url,
  ...Object.values(headers),
  ...(body === undefined ? [] : [body]),
  ...(wireBody ? [proveWireBodyHandleCarrier(wireBody)] : []),
]

/** Every text of the resolved request, byte bodies included. */
export const wirePlanesOf = (p: PreparedExchange): readonly string[] => [
  p.resolvedHref,
  ...Object.values(p.resolvedHeaders),
  ...(p.resolvedBody === undefined ? [] : [p.resolvedBody]),
  ...(p.resolvedWireBody ? [proveWireBodyScanText(p.resolvedWireBody)] : []),
]

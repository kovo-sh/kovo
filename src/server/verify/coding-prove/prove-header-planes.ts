/**
 * The three header planes of a recorded exchange (`layer: verify`, type-only leaf): the caller's raw script headers, the
 * resolved request headers and the response headers. All are string maps, so the phantom tag is what makes `tsc` refuse
 * one plane where another is declared.
 *
 * The tag is never present at runtime. It is optional so an untagged map (a literal or a fresh fold) enters any plane;
 * widening a plane to `Record<string, string>` drops its tag. It is a swap guard, not proof of origin: the minted
 * brands in `src/server/core/http/header-planes.ts` carry that.
 */
declare const headerPlaneTag: unique symbol

export type ExchangeHeaderPlane<
  P extends 'raw_caller' | 'resolved_request' | 'recorded_response',
> = Readonly<Record<string, string>> & { readonly [headerPlaneTag]?: P }

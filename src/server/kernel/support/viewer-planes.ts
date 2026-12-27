/**
 * VIEWER-PLANES (R3-05 kernel support, pure, name-free): wire primitives comparing an owner's record with baseline
 * records, and the browser-ambient request plane.
 *  - {@link baselineBooleanLeaves}: each boolean leaf of the owner's record, marked `baselineDefault` when a distinct,
 *    unshared baseline record of the same operation holds the identical boolean at the identical record path. The wire
 *    then shows the server emits that value on an object nobody shared ({@link baselineSend}).
 *  - Browser-ambient request headers (`Origin`, `Referer`, `X-Requested-With`, `Sec-Fetch-*`, anti-forgery tokens): the
 *    plane a browser session attaches to its requests, compared apart from the request-shaping plane.
 */
import { ANTI_FORGERY_HEADER_NAMES } from '../../core/http/credential-headers.ts'

/** CSRF / browser-origin / fetch-metadata framing header (lowercase wire name). */
export const isBrowserAmbientHeader = (lower: string): boolean =>
  lower === 'origin' ||
  lower === 'referer' ||
  lower === 'x-requested-with' ||
  lower.startsWith('sec-fetch-') ||
  ANTI_FORGERY_HEADER_NAMES.includes(lower)

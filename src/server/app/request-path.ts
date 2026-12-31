/**
 * The address of a request, as TanStack Start reads it. Start decodes the path before it picks a server function or a
 * page, so every check in front of it must look at that same path and not at the one the browser spelled.
 */
import { getNormalizedURL } from '@tanstack/react-router/ssr/server'

export interface RequestPath {
  /** The request's URL with the path Start routes by. When `decodable` is false, the path is as it was sent. */
  readonly path: URL
  /** False when the path holds a broken escape, or an escape that decodes to another escape. */
  readonly decodable: boolean
}

function decodesOnce(pathname: string): boolean {
  try {
    const decoded = decodeURI(pathname)
    return decodeURI(decoded) === decoded
  } catch (error) {
    if (error instanceof URIError) return false
    throw error
  }
}

export function readRequestPath(requested: URL): RequestPath {
  if (!decodesOnce(requested.pathname)) return { path: requested, decodable: false }
  const path = new URL(requested)
  path.pathname = getNormalizedURL(requested).url.pathname
  return { path, decodable: true }
}

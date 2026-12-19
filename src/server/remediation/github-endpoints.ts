/**
 * Single GitHub URL constructor (Council c76 M6). Every GitHub web/API/git base URL is normalized and
 * joined here so enterprise prefixes (`https://ghe.example/api/v3///`) keep their path and never
 * produce `//` joins. Callers never trim or concatenate base URLs themselves.
 */

function trimTrailingSlashes(raw: string): string {
  let end = raw.length
  while (end > 0 && raw.charCodeAt(end - 1) === 0x2f) end--
  return raw.slice(0, end)
}

function trimLeadingSlashes(raw: string): string {
  let start = 0
  while (start < raw.length && raw.charCodeAt(start) === 0x2f) start++
  return raw.slice(start)
}

/** Canonical base form: the configured base without trailing slashes (enterprise path prefixes preserved). */
export function githubBaseUrl(base: string): string {
  return trimTrailingSlashes(base)
}

/** Join a GitHub base URL and a relative endpoint path (`/user`, `repos/o/r`, `/user/repos?x=1`). */
export function githubEndpoint(base: string, rel: string): string {
  return `${trimTrailingSlashes(base)}/${trimLeadingSlashes(rel)}`
}

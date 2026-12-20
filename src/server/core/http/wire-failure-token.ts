/**
 * Generic (non-auth) failure token, whole or as the trailing `._:-` segment (`error`, `subscribe_failed`, `req:denied`,
 * `INTERNAL_SERVER_ERROR`): the one failure-word grammar the REST envelope `status`, WS frame `type`, and Flight error
 * rows share (re-exported by `protocol/codecs/rest.ts`). Auth denials read the code table, never this token.
 */
export const GENERIC_FAILURE_TOKEN_RE =
  /(?:^|[._:-])(?:error|err|fail(?:ed|ure)?|denied|reject(?:ed)?)$/i

/** True when `token` (a status value, frame `type`, or canonical wire code) is a {@link GENERIC_FAILURE_TOKEN_RE} token. */
export function isGenericFailureToken(token: string): boolean {
  return GENERIC_FAILURE_TOKEN_RE.test(token)
}

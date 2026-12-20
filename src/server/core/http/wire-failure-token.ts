/**
 * Generic (non-auth) failure token, whole or as the trailing `._:-` segment (`error`, `subscribe_failed`, `req:denied`,
 * `INTERNAL_SERVER_ERROR`): the one failure-word grammar the REST envelope `status`, WS frame `type`, and Flight error
 * rows share (re-exported by `protocol/codecs/rest.ts`). Auth denials read the code table, never this token.
 */
export const GENERIC_FAILURE_TOKEN_RE = /(?:^|[._:-])(?:error|err|fail(?:ed|ure)?|denied|reject(?:ed)?)$/i

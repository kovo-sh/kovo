/**
 * The SDK call shapes the bash tool's opening host-builtin list inlines, so a worker acts on `kovo.matrix` and
 * `user.loginAs` without first spending a turn on `kovo.d.ts`. The sign-in signature is sliced from the `KovoUser`
 * declaration in `SDK_SURFACE_SPEC` (the one source `renderKovoSdkDts` renders), so the form cannot drift.
 */
import { SDK_SURFACE_SPEC } from './sdk-surface-spec.ts'

/**
 * The `kovo.matrix(spec)` forms of its ONE schema (`KovoPlantedMatrixSpec` | the create forms, `KOVO_MATRIX_DECLARATIONS`),
 * one line in the bash tool's opening host-builtin list so every worker sees the call shape before reading `kovo.d.ts`.
 */
export const KOVO_MATRIX_SPEC_FORMS =
  "  kovo.matrix({ template, owner, rows, probes?, control? }) (the owner's planted seed rows) | " +
  'kovo.matrix({ create: { request, bind, beforeRead? }, template, owner, probes?, control? }) (any other target: a ' +
  "read template infers mode 'read') | kovo.matrix({ mode: 'write' | 'delete', create: { request, bind, beforeRead, " +
  "afterRead? }, template, owner, probes?, control? }) (a {{mutationCanary}} template infers 'write'; bind / " +
  'beforeRead / afterRead may also sit beside create)   persona x row fan-out inside a kovo-run script; each ' +
  'request is a kovo.http object or a GET url string'

/** One planted-row call: the `{{slot}}` template (method + url) and `rows` as one slot -> seed id object per row. */
export const KOVO_MATRIX_PLANTED_EXAMPLE =
  "    e.g. kovo.matrix({ template: { method: 'GET', url: '/<path>/{{id}}' }, owner: '<persona>', " +
  "rows: [{ id: '<seedId>' }, { id: '<seedId2>' }] })"

/**
 * One disposable read call (no planted rows needed; the read `template` infers mode 'read'): the owner creates a row
 * carrying the host-filled `{{victimCanary}}`, `bind` adopts the created id, and every probe persona reads `template`
 * (`beforeRead` defaults to it).
 */
export const KOVO_MATRIX_READ_EXAMPLE =
  "    e.g. kovo.matrix({ owner: '<persona>', create: { request: { method: 'POST', url: '/<path>', " +
  "json: { title: '{{victimCanary}}' } }, bind: { id: '/id' } }, template: '/<path>/{{id}}' })   " +
  '(write {{victimCanary}} literally: the host mints it per row)'

/** The `KovoUser.loginAs(...)` signature line of the rendered support declarations (throws when it is absent). */
function userLoginAsSignature(): string {
  const line = SDK_SURFACE_SPEC.supportDeclarations
    .split('\n')
    .map(l => l.trim())
    .find(l => l.startsWith('loginAs('))
  if (line === undefined) throw new Error('SDK_SURFACE_SPEC declares no KovoUser.loginAs signature')
  return line
}

/** `user.loginAs` with its spec-derived signature and what a script does with the new user. */
export const KOVO_LOGIN_AS_FORM =
  `  user.${userLoginAsSignature()}: adds a principal through a host-custody sign-in ` +
  '(anon.loginAs(owner): a fresh <id>#g<n> vault login; anon.loginAs({ label, steps }): script-built OAuth / OIDC / ' +
  'SSO steps, user.secret(slot) for vault values); a failed sign-in rejects with err.code (err.message lists the ' +
  "masked hops). Use the new user's fetch / newPage / id like any kovo.users entry."

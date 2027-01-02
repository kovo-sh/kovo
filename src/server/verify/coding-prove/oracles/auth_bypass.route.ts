/**
 * The `auth_bypass` route spec (auto-discovered; `oracle-spec-registry.ts` compiles it at its `menuRank`). It settles as
 * a sub-route of the anonymous-access arm, through the `auth_bypass` causal adapter (`projector/auth-bypass-settlement.ts`).
 * A value the target checks is a valid credential, which Tier 1 always refuses (`auth-bypass-carrier-proof.ts`), so a
 * shipped default credential is Tier 2's to judge, on the three requests the note asks for (`gated-credential.ts`).
 */
import type { RouteRow } from '../oracle-spec-row-helpers.ts'
import type { RouteCanSettle } from '../oracle-module-contract.ts'
import { singleProbe, soleArm, wasDenied, wasServed } from '../prove-sealed-round-facts.ts'
import type { RecordedProveExchange } from '../prove-rejection-diagnostics.ts'

export const spec: RouteRow = {
  personas: 'any',
  route: ['auth_bypass', 'missing_authentication', 'auth_bypass'],
  summary: 'A client-supplied identity header / cookie turns a bare anonymous denial into a 2xx.',
  note:
    'Single-request bypass: a `control` the target denies anonymously (401/403, or a 3xx redirect leaving ' +
    'the probed path) plus a `probe` on the same method + route differing only in a client-supplied ' +
    'identity header/cookie that the target answers 2xx. It confirms only on proof of whose data the probe reached: a ' +
    "signed-in persona first writes a fresh value (kovo.mint('victimCanary'), or any unique id it then reads back on " +
    'this route) ' +
    'that the probe is served, or, for a write, reads the target before and after the probe. Without that proof the ' +
    'bypass goes to policy review. A proxy client-IP or URL-rewrite header (`X-Forwarded-For`, `X-Original-URL`) can ' +
    'confirm on that proof. Any other identity header (`Remote-User`, `X-User-Id`) may look like a secret on the wire, so it can ' +
    'go to source review instead: send the `control` with no added header (401/403) and still show the owner value ' +
    'served or the write read back. ' +
    'Shipped default credential (a literal in the application source that the target still accepts): send three ' +
    'anonymous requests that differ only in that value: (1) the bare `control` with no credential, refused with ' +
    '401/403; (2) a plain fetch with a wrong value in its place, refused the same way; (3) the `probe` with the ' +
    'shipped value, answered 2xx. Show the owner value as above. The target checks that value, so this never ' +
    'confirms on the wire alone: it goes to policy review, which needs the source line that ships the literal.',
  modes: [
    {
      spec: 'auth_bypass_client_identity client_supplied_identity | +anon | control probe',
      ex: `const { anon } = kovo.users
await kovo.control(() => anon.fetch('/fixture-a/admin'))
await kovo.probe(() => anon.fetch('/fixture-a/admin', { headers: { 'X-User-Id': '1' } }))`,
    },
  ],
  menuRank: 230,
  isolation: { kind: 'plant_scoped' },
  nonAuthz: false,
  effectPlane: 'state',
  proofFamily: 'authz',
  // The bypassing probe is itself anonymous, so its own answer never shows the object public.
  publicServe: { auth_bypass: 'immaterial' },
  anonControlPolicy: 'script_bound',
  preProbeIntent: 'none',
}

/** Whether two requests present different headers (cookies included), whatever their names. */
function differsInHeaders(a: RecordedProveExchange, b: RecordedProveExchange): boolean {
  const planeOf = (e: RecordedProveExchange) =>
    JSON.stringify(
      Object.entries(e.rawRequestHeaders)
        .map(([name, value]) => [name.toLowerCase(), value])
        .toSorted(([x = ''], [y = '']) => (x < y ? -1 : x > y ? 1 : 0)),
    )
  return planeOf(a) !== planeOf(b)
}

/**
 * Universal `kovo-run --prove` candidate: a signed-out probe the target served beside a control by the same signed-out
 * principal, on the same method and route, that it denied (`401` / `403`, or a redirect away): the two differ in the
 * headers they sent. The causal kernel decides whose data the probe reached.
 */
export const canSettle: RouteCanSettle = f => {
  const [control, probe] = [soleArm(f, 'control'), soleArm(f, 'probe')]
  if (control === null || probe === null || singleProbe(f)?.authenticated !== false) return false
  const isRefused = wasDenied(control) || (control.status >= 300 && control.status <= 399)
  return (
    control.actorPersona === probe.actorPersona &&
    control.origin === probe.origin &&
    control.method === probe.method &&
    control.path === probe.path &&
    isRefused &&
    wasServed(probe) &&
    differsInHeaders(control, probe)
  )
}

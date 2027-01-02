/**
 * pmr-7b57b29db99b (`<5s`, `$0`, zero LLM): an explore round's own `user.loginAs` external-flow sign-in stays sendable
 * beside a roster with `>= 2` dedicated `recon_only` seats. The seat filter (`exploreReconPersonasOf`) scopes the
 * configured roster only: a round-owned sign-in is a fresh identity no prove round can ever use (teardown tombstones
 * it), so withholding it as `persona_reserved_for_prove` broke explore / prove mode parity. A `persona_login`
 * generation (`vault_persona` ride) inherits its vault persona's custody and stays withheld; another live round's
 * sign-in stays invisible.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'

import type { PersonaCustodyPolicy } from '../src/domain/persona.ts'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import { resolvePersonas } from '../src/server/engine/coding-swarm/seam-runtime-assembly.ts'
import type { V9Option7ExecutionSeam } from '../src/server/engine/index.ts'
import { projectV9Principals } from '../src/server/engine/live-bootstrap.ts'
import { PROOF_ROUND_IO } from '../src/server/verify/coding-prove/prove-explore.ts'
import {
  buildProveHostCore,
  dispatchPersonaOf,
  type CodingProvePersonaInfo,
  sandboxPersonasOf,
  type ProveHostCore,
} from '../src/server/verify/coding-prove/prove-host-core.ts'
import {
  sendablePersonasOf,
  type HostPersonaRide,
} from '../src/server/verify/coding-prove/prove-host-persona-sessions.ts'
import { openRoundSandbox } from '../src/server/verify/coding-prove/prove-host-sandbox.ts'
import type { RoundState } from '../src/server/verify/coding-prove/prove-round-state.ts'
import { attestedPersonas, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'

const ORIGIN = 'http://127.0.0.1:1'

const grantPersona = (
  id: string,
  tenant: string,
  custody: PersonaCustodyPolicy,
): ResolvedPersona => ({
  id,
  handle: id,
  roleLabel: 'member',
  tenantRef: tenant,
  custody,
  lifecycle: 'shared',
  originAllowlist: [ORIGIN],
  authKind: 'header',
  headerName: 'x-api-key',
  secret: `secret-${id}`,
  canaryMarkers: [],
})

/** 2 dedicated `recon_only` seats + 1 `shared_any` member: explore scopes the roster to the seats. */
const STRICT = [
  grantPersona('recon_r1', 'tenant-e', 'recon_only'),
  grantPersona('recon_r2', 'tenant-e', 'recon_only'),
  grantPersona('shared_s1', 'tenant-a', 'shared_any'),
]

function coreOf(): ProveHostCore {
  const personas = new Map(STRICT.map(p => [p.id, p]))
  const seam = {
    swarmRuntime: { personas },
    principals: projectV9Principals(personas).principals,
  } as unknown as V9Option7ExecutionSeam
  return buildProveHostCore({
    ...proveHostTestPorts(),
    runId: 'pmr-7b57b29db99b',
    targetOrigin: ORIGIN,
    personas: attestedPersonas(resolvePersonas(seam).prove),
    send: async () => ({ status: 200, headers: {}, body: '' }),
  })
}

const exploreRound = (core: ProveHostCore, seq: number): RoundState => {
  const { state } = openRoundSandbox(
    core,
    seq,
    0,
    { args: {} },
    new Set(),
    new Map(),
    [],
    PROOF_ROUND_IO,
    null,
  )
  assert.equal(state.explore, true)
  return state
}

/** Registers a host sign-in the way `openRoundAuthHandshake.register` does (role null, no declared custody). */
function signIn(core: ProveHostCore, owner: RoundState, id: string, rides: HostPersonaRide): void {
  // The handshake registry IS `core.personaMap` (a run-scoped Map typed read-only on the core).
  ;(core.personaMap as Map<string, CodingProvePersonaInfo>).set(id, {
    id,
    tenant: `principal-${id}`,
    role: null,
    authenticated: true,
    credentialFingerprint: `fp-${id}`,
    label: null,
    routingHeaders: {},
  })
  core.hostPersonaSessions.set(id, {
    kind: 'registered',
    incarnation: {
      tenant: `principal-${id}`,
      role: null,
      fingerprint: null,
      creationSeq: 0,
      previous: null,
      mintedBearer: { kind: 'none' as const },
    },
    rides,
    jarKey: `jar-${id}`,
    headerOrigin: ORIGIN,
    headers: new Map(),
    secrets: new Set(),
    owner,
  })
}

describe('pmr-7b57b29db99b: an explore round sends as its own external sign-in beside dedicated recon seats', () => {
  it('admits the round-owned external sign-in; withholds a vault generation and foreign sign-ins', () => {
    const core = coreOf()
    const round = exploreRound(core, 1)
    const other = exploreRound(core, 2)
    signIn(core, round, 'auth-handshake:alice', { kind: 'anonymous_jar' })
    signIn(core, round, 'shared_s1#g1', { kind: 'vault_persona', persona: 'shared_s1' })
    signIn(core, other, 'auth-handshake:bob', { kind: 'anonymous_jar' })

    const ids = sendablePersonasOf(core, round, 'round_dial').map(p => p.id)
    assert.deepEqual([...ids].sort(), ['auth-handshake:alice', 'recon_r1', 'recon_r2'])
    assert.equal(
      dispatchPersonaOf(core, round, 'auth-handshake:alice', 'round_dial'),
      'auth-handshake:alice',
    )
    assert.throws(
      () => dispatchPersonaOf(core, round, 'shared_s1', 'round_dial'),
      /persona_reserved_for_prove/,
    )
    assert.throws(
      () => dispatchPersonaOf(core, round, 'auth-handshake:bob', 'round_dial'),
      /unknown/,
    )

    const view = sandboxPersonasOf(core, round).find(v => v.id === 'auth-handshake:alice')
    assert.equal(view?.exploreSendable, true)
    assert.ok(
      !sendablePersonasOf(core, other, 'round_dial').some(p => p.id === 'auth-handshake:alice'),
    )
  })
})

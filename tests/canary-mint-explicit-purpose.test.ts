/**
 * `ctx.canary.mint` in `submit_verify_script` reproducers requires an explicit `purpose`.
 *
 * The plain-reproducer shim never guesses a mint purpose from the submission's `vulnClass` name: `victim_seed` /
 * `attacker_mutation` mint a `kovo_tc_` tenancy canary into the run ledger, any other explicit purpose (and
 * `ctx.oast`) stays on the OOB SSRF listener, and a purpose-less mint (object or string label form) fails closed with
 * an actionable error naming both routes. The end-to-end cases run the real shim + staged `kovo_verify.ts` SDK over
 * the real verify RPC socket into a run ledger.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import { RequestBroker, type Grant } from '../src/server/boundary/transport/broker.ts'
import type { CanaryBroker } from '../src/server/boundary/transport/canary-broker.ts'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import type { HostCanaryMintRecord } from '../src/server/kernel/index.ts'
import {
  readVerifySdkFiles,
  type VerifyScriptResult,
  type WorkerBackend,
  type WorkerSession,
  type WorkerSessionOptions,
} from '../src/server/runtime/sandbox/worker-backend.ts'
import {
  VERIFY_RPC_CONTEXT_NAME,
  VERIFY_RPC_SOCKET_NAME,
  VERIFY_RPC_TOKEN_NAME,
} from '../src/server/verify/rpc/verify-rpc.ts'
import { runAgentScriptProof } from '../src/server/verify/script/agent-script-proof.ts'
import {
  REPRODUCER_SHIM_MARKER,
  withReproducerPrimitives,
} from '../src/server/verify/script/plain-reproducer-shim.ts'
import { prepareVerifyScript } from '../src/server/verify/script/verify-runner.ts'
import { runVerifyScript } from '../worker/bridge.ts'
import { join } from 'node:path'

const ORIGIN = 'http://127.0.0.1:9'
const TC_RE = /^kovo_tc_[0-9a-f]{32}$/

test('withReproducerPrimitives bakes no class-derived default purpose and is idempotent', () => {
  const script = 'export default async function (ctx) { return ctx.summary({ title: "t" }) }'
  const shimmed = withReproducerPrimitives(script)
  assert.ok(shimmed.includes(REPRODUCER_SHIM_MARKER))
  assert.doesNotMatch(shimmed, /DEFAULT_PURPOSE/)
  assert.match(shimmed, /if \(!purpose\) throw new Error\(PURPOSE_REQUIRED\)/)
  assert.equal(
    withReproducerPrimitives(shimmed),
    shimmed,
    'idempotent: an already-bridged script is unchanged',
  )
})

function personas(): Map<string, ResolvedPersona> {
  const mk = (handle: string, tenant: string): ResolvedPersona =>
    ({
      id: `persona-${handle}`,
      handle,
      roleLabel: `owner (${tenant})`,
      privilege: 'owner',
      tenantRef: tenant,
      originAllowlist: [ORIGIN],
      authKind: 'bearer',
      headerName: null,
      secret: `tok-${handle}`,
      canaryMarkers: [],
    }) as unknown as ResolvedPersona
  return new Map([
    ['org_a_owner', mk('org_a_owner', 'org-a')],
    ['org_b_owner', mk('org_b_owner', 'org-b')],
  ])
}

/** Backend that runs the prepared script through the real worker bridge against the host's verify RPC socket. */
function realBridgeBackend(): WorkerBackend {
  const unused = async (): Promise<never> => {
    throw new Error('unused')
  }
  return {
    run: unused,
    verifyStaticAst: unused,
    async openSession(
      _id: string,
      _signal: AbortSignal,
      opts?: WorkerSessionOptions,
    ): Promise<WorkerSession> {
      const dir = opts?.rpcMountDir ?? ''
      return {
        stage: unused,
        exec: unused,
        analyze: unused,
        sast: unused,
        runScript: unused,
        verifyStaticAst: unused,
        async verifyScript(req): Promise<VerifyScriptResult> {
          return runVerifyScript({
            runtime: 'ts',
            nonce: req.nonce,
            code: prepareVerifyScript(req.code, 'ts', req.title),
            sdkFiles: readVerifySdkFiles(),
            rpcSocket: join(dir, VERIFY_RPC_SOCKET_NAME),
            rpcTokenFile: join(dir, VERIFY_RPC_TOKEN_NAME),
            rpcContextFile: join(dir, VERIFY_RPC_CONTEXT_NAME),
          } as Parameters<typeof runVerifyScript>[0])
        },
        async close() {
          /* noop */
        },
      }
    },
  }
}

/** Run `mints` (script source lines) as a submitted reproducer; return the run ledger + OOB mint count + proof. */
async function runMintScript(mints: readonly string[]) {
  const ledger: HostCanaryMintRecord[] = []
  let oobMints = 0
  const canaryBroker = {
    mintCanary: (_runId: string, label: string) => {
      oobMints += 1
      const token = `oobtok${oobMints}${label.length}`
      return {
        id: `oob-${oobMints}`,
        token,
        httpUrl: `http://oob.test/${token}`,
        dnsHost: `${token}.oob.test`,
      }
    },
  } as unknown as CanaryBroker
  const script = [
    'export default async function (ctx) {',
    '  const out = []',
    ...mints.map(m => `  out.push(await ${m})`),
    '  for (const c of out) if (!c || typeof c.token !== "string" || !c.token) throw new Error("mint returned no token")',
    "  return ctx.summary({ title: 'canary explicit purpose' })",
    '}',
  ].join('\n')
  const runId = `run-canary-default-${Math.random().toString(16).slice(2, 10)}`
  const grant: Grant = {
    canRead: () => true,
    audit: () => undefined,
    allowLocalLab: true,
    maxRpsPerOrigin: 300,
    tier: 3,
    isStateChangeApproved: () => true,
    personas: personas(),
  }
  const proof = await runAgentScriptProof({
    script: withReproducerPrimitives(script),
    runtime: 'ts',
    broker: new RequestBroker({ transportConfig: { http2: false } }),
    grant,
    backend: realBridgeBackend(),
    runId,
    assignmentId: `asg-${runId}`,
    targetOrigins: [ORIGIN],
    signal: AbortSignal.timeout(25_000),
    canaryBroker,
    hostMintLedger: ledger,
  })
  return { ledger, oobMints, proof }
}

for (const form of [
  "ctx.canary.mint({ label: 'seed', principalId: 'org_a_owner' })",
  "ctx.canary.mint('seed-label')",
  "ctx.canary('seed-label')",
]) {
  test(
    `purpose-less mint fails closed with an actionable error (${form})`,
    { timeout: 60_000 },
    async () => {
      const { ledger, oobMints, proof } = await runMintScript([form])
      assert.equal(oobMints, 0, 'no OOB canary is guessed for a purpose-less mint')
      assert.equal(ledger.length, 0, 'no tenancy canary is guessed for a purpose-less mint')
      assert.match(JSON.stringify(proof), /requires an explicit purpose/)
    },
  )
}

test('an explicit purpose is always honored verbatim', { timeout: 60_000 }, async () => {
  const seed = await runMintScript([
    "ctx.canary.mint({ purpose: 'victim_seed', principalId: 'org_a_owner' })",
    "ctx.canary.mint({ purpose: 'victim_seed' })",
  ])
  assert.equal(seed.oobMints, 0)
  for (const m of seed.ledger) assert.match(m.canary, TC_RE)
  assert.deepEqual(
    seed.ledger.map(m => [m.purpose, m.ownerPersona]),
    [
      ['victim_seed', 'org_a_owner'],
      ['victim_seed', ''],
    ],
  )
  const mut = await runMintScript([
    "ctx.canary.mint({ purpose: 'attacker_mutation', principalId: 'org_b_owner' })",
  ])
  assert.equal(mut.oobMints, 0)
  assert.deepEqual(
    mut.ledger.map(m => [m.purpose, m.ownerPersona]),
    [['attacker_mutation', 'org_b_owner']],
  )
  const oob = await runMintScript([
    "ctx.canary.mint({ purpose: 'oob', label: 'explicit-oob' })",
    "ctx.oast.mint({ label: 'oast' })",
  ])
  assert.equal(
    oob.oobMints,
    2,
    'explicit non-tenancy purpose and ctx.oast stay on the OOB SSRF listener',
  )
  assert.equal(oob.ledger.length, 0)
})

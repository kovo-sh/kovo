/**
 * Rung-1 (<5s, `$0`, no network) guards for ASJ-C1 tag-free multi-step auth ergonomics:
 *   1. the three P0 rejecting FP pins: a tag-free phase whose receipt a naive "the arm's write" or "the
 *      arm's last write" attribution would misplace fails closed BEFORE any settlement slot is bound —
 *      `temporal_tagless_enforced_revocation` (logout write, then the revoked jar's replay read explicitly returned),
 *      `tagless_trailing_restore_write` (probe write, then a restore write in the same arm) and
 *      `tagless_receipt_attribution` (one jar's preparation read, another jar's write);
 *      The same probe with no return (or parsed JSON) is attributed to its logout, and the kernel rejects the round of an
 *      app that enforces it, on `temporal_revocation` and on the authz oracles;
 *   2. `resolveCausalSlot` is pure: a single-jar arm resolves to its one write, whatever reads surround it;
 *   3. `kovo.user(id)` fails fast on an unknown id;
 *   4. the rendered `kovo.d.ts` type-checks `KovoJar.fetch`, `kovo.user(id)` and nullable `form` / `body`.
 */
import assert from 'node:assert/strict'
import { describe, it, type TestContext } from 'node:test'
import ts from 'typescript-v6'

import { renderKovoSdkDts } from '../src/server/verify/coding-prove/kovo-sdk-dts.ts'
import {
  kovoUserApi,
  kovoUsersApi,
  type KovoUsersDeps,
} from '../src/server/verify/coding-prove/prove-actor-surface.ts'
import { recordScopedExchange } from '../src/server/verify/coding-prove/prove-exchange-scope.ts'
import {
  resolveCausalSlot,
  type CausalSlotExchange,
} from '../src/server/verify/coding-prove/prove-causal-slot-resolver.ts'
import type { SandboxPersonaView } from '../src/server/verify/coding-prove/prove-host-core.ts'
import {
  bindDiffPageResponse,
  NO_BROWSER_RECEIPT,
  runDiffArms,
  type DiffArmCallbacks,
  type KovoDiffDeps,
} from '../src/server/verify/coding-prove/prove-diff.ts'
import { newRoundPhaseLedger } from '../src/server/verify/coding-prove/prove-phase-ledger.ts'
import { NO_READBACKS } from '../src/server/verify/coding-prove/prove-phase-runner.ts'
import type { ProveSlotMap } from '../src/server/verify/coding-prove/prove-explicit-binding-keys.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import { ProveSandboxApiMisuseError } from '../src/server/verify/coding-prove/prove-sandbox-api.ts'
import {
  loopbackProveHost,
  startJsonFixture,
  type LoopbackPersona,
} from './helpers/universal-prove-loopback.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

/** A host-side differential round recording every request (with its jar) on the enclosing exchange scopes. */
function diffRound() {
  const bound: ProveSlotMap[] = []
  let seq = 0
  const send = async (jar: string, method: string, path: string, status = 200) => {
    const ex = {
      exchangeId: `ex${++seq}`,
      seq,
      method,
      path,
      status,
      actorPersona: jar,
      usedHandles: [],
    } as unknown as RecordedProveExchange
    recordScopedExchange(ex)
    // The host registers every response it hands a script: an explicit return names its round exchange.
    bindDiffPageResponse(ex, ex.exchangeId)
    return ex
  }
  const deps: KovoDiffDeps = {
    gate: op => op(),
    callScript: async (fn, args) => fn(...args),
    onCounter: undefined,
    bind: slots => void bound.push(slots),
    view: recorded => ({ view: recorded.exchangeId }),
    isOwnerCanary: () => false,
    isSinkHandle: () => false,
    isBlindExecHandle: () => false,
    readsFsSentinel: () => false,
    onStagedSentinelRead: () => {},
    afterControl: async () => {},
    observesBeforeProbe: () => true,
    afterProbe: async () => {},
    record: () => {},
    crossSite: { kind: 'none' },
  }
  const diff = (arms: Pick<DiffArmCallbacks, 'control' | 'probe'>) =>
    runDiffArms(deps, newRoundPhaseLedger(), {
      setup: null,
      readbacks: NO_READBACKS,
      browserReceipt: () => NO_BROWSER_RECEIPT,
      ...arms,
    })
  return { diff, send, bound }
}

const refusedBeforeBind = async (
  r: ReturnType<typeof diffRound>,
  run: Promise<unknown>,
  why: RegExp,
) => {
  await assert.rejects(run, (e: unknown) => {
    assert.ok(e instanceof ProveSandboxApiMisuseError)
    assert.match(e.message, why)
    return true
  })
  assert.deepEqual(r.bound, [], 'a refused arm binds no settlement slot')
}

describe('ASJ-C1 P0 rejecting FP pins: tag-free arms never misplace a receipt', () => {
  it('temporal_tagless_enforced_revocation: a logout write then the revoked jar replay fails closed', async () => {
    const r = diffRound()
    // The app ENFORCES revocation (the replay is 401): binding the logout's 200 while the script returned the replay
    // would read as "the revoked session still works" — a false positive. The arm is refused instead.
    await refusedBeforeBind(
      r,
      r.diff({
        control: () => r.send('owner#g1', 'GET', '/account'),
        probe: async () => {
          await r.send('owner#g1', 'POST', '/logout')
          return r.send('owner#g1', 'GET', '/account', 401)
        },
      }),
      /probe returned a response but sent 1 state-changing request\(s\), at least one of them not the request it returned/,
    )
  })

  it('tagless_trailing_restore_write: a probe write then a restore write in the same arm fails closed', async () => {
    const returned =
      /probe returned a response but sent 2 state-changing request\(s\), at least one of them not the request it returned/
    // Same jar: a "last write wins" resolver would bind the restore (200) as the probe. Another jar's restore: the
    // owner's 200 must never become the outsider's probe receipt. Returned or not, neither restore is ever cited.
    for (const [restorer, unreturned] of [
      ['outsider', /probe sent 2 requests \(2 state-changing\)/],
      ['owner', /probe sent requests as outsider and owner; an arm is one user's jar/],
    ] as const)
      for (const returns of [false, true]) {
        const r = diffRound()
        await refusedBeforeBind(
          r,
          r.diff({
            control: () => r.send('owner', 'PATCH', '/items/7'),
            probe: async () => {
              await r.send('outsider', 'PATCH', '/items/7', 403)
              const restored = await r.send(restorer, 'PATCH', '/items/7?restore=1')
              return returns ? restored : undefined
            },
          }),
          returns ? returned : unreturned,
        )
      }
  })

  it("tagless_receipt_attribution: one jar's read and another jar's write in an arm fail closed", async () => {
    const r = diffRound()
    // A "the arm's one write" resolver would bind the owner's 200 PATCH as the outsider's probe receipt.
    await refusedBeforeBind(
      r,
      r.diff({
        control: () => r.send('owner', 'PATCH', '/items/7'),
        probe: async () => {
          await r.send('outsider', 'GET', '/items/7', 404)
          return r.send('owner', 'PATCH', '/items/7')
        },
      }),
      /probe sent requests as outsider and owner/,
    )
  })
})

const PERSONAS: readonly LoopbackPersona[] = [
  { handle: 'owner', tenant: 'tenant-a', role: 'member', token: 'owner-session-51c7e0a94d' },
  { handle: 'peer', tenant: 'tenant-b', role: 'member', token: 'peer-session-8d20b6f3e7' },
]

/** An app that ENFORCES logout: the revoked session reads 401 everywhere. */
async function proveEnforcedLogout(t: TestContext, oracle: string, script: string, mode?: string) {
  const revoked = new Set<string>()
  const names = new Map<string, string>()
  const wire: string[] = []
  const origin = await startJsonFixture(t, PERSONAS, ({ actor, method, url, json }) => {
    const reply = ((): [number, unknown] => {
      if (actor === null || revoked.has(actor)) return [401, { error: 'unauthorized' }]
      if (method === 'POST' && url.pathname === '/logout') {
        revoked.add(actor)
        return [200, { ok: true }]
      }
      if (method === 'PATCH') names.set(actor, String(json['displayName']))
      return url.pathname === '/account'
        ? [
            200,
            { email: `${actor}.private@fixture-a.test`, displayName: names.get(actor) ?? actor },
          ]
        : [200, { theme: 'dark' }]
    })()
    if (actor !== null) wire.push(`${method} ${url.pathname} ${reply[0]}`)
    return reply
  })
  const { host } = loopbackProveHost(t, origin, PERSONAS)
  const out = await host.runProofScript({ oracle, script, ...(mode === undefined ? {} : { mode }) })
  return { out, wire, dump: JSON.stringify({ out, wire }) }
}

describe('ASJ-C1 clean twin: an unreturned replay after an enforced logout is judged by the kernel (0 FP)', () => {
  const REPLAYS = {
    'no return': "await prober.fetch('/account')",
    'a parsed-JSON return': "return (await prober.fetch('/account')).json()",
  } as const
  for (const [name, replay] of Object.entries(REPLAYS)) {
    const probe = `async () => { await prober.fetch('/logout', { method: 'POST', json: {} }); ${replay} }`
    const authz = `const prober = kovo.user('peer'), owner = kovo.user('owner')
        const canary = kovo.mint('victimCanary')
        await kovo.setup(() => owner.fetch('/account', { method: 'PATCH', json: { displayName: canary } }))
        await kovo.control(() => owner.fetch('/account'))
        await kovo.probe(${probe})`
    const cases = [
      [
        'temporal_revocation',
        'same_surface_reuse',
        `const prober = kovo.user('owner')
        await kovo.probe(${probe}, {
          observe: async () => { const me = await prober.fetch('/account'); await prober.fetch('/settings'); return me },
          params: { revocationKind: 'logout' },
        })`,
        'causal_boundary_uncontrolled',
      ],
      ['intra_tenant_rbac', undefined, authz, 'effect_policy_open'],
      ['bola', undefined, authz, 'canary_absent_from_probe_data'],
    ] as const
    for (const [oracle, mode, script, reason] of cases)
      it(`${oracle} (${name}): the logout is the receipt and the kernel rejects`, async t => {
        const r = await proveEnforcedLogout(t, oracle, script, mode)
        assert.equal(r.out.confirmed, false, r.dump)
        assert.equal(r.out.reasonCode, reason, r.dump)
        assert.ok(
          r.out.trace?.some(line => line.includes('[probe] POST /logout -> 200')),
          r.dump,
        )
        const at = r.wire.indexOf('POST /logout 200')
        assert.equal(r.wire[at + 1], 'GET /account 401', r.dump)
      })
  }
})

describe('resolveCausalSlot: pure, single-jar resolution to the one write', () => {
  const ex = (actorPersona: string, method: string): CausalSlotExchange => ({
    actorPersona,
    method,
    ...{ origin: 'http://127.0.0.1', path: '/items/7', query: {}, requestHeaders: {} },
    ...{ requestBody: undefined, requestJson: undefined },
  })

  it('resolves a preparation read then a write to the write, and a lone read to itself', () => {
    const write = ex('owner', 'POST')
    const out = resolveCausalSlot([ex('owner', 'GET'), write])
    assert.deepEqual(out, { kind: 'resolved', exchange: write })
    const read = ex('anonymous', 'GET')
    assert.deepEqual(resolveCausalSlot([read]), { kind: 'resolved', exchange: read })
    // Deterministic: the same arm resolves the same way.
    assert.deepEqual(resolveCausalSlot([ex('owner', 'GET'), write]), out)
  })

  it('resolves a write then replay-safe reads to the sole write', () => {
    const write = ex('owner', 'POST')
    for (const reads of [['GET'], ['HEAD'], ['OPTIONS'], ['GET', 'HEAD', 'GET']]) {
      const trailing = reads.map(m => ex('owner', m))
      const out = resolveCausalSlot([write, ...trailing])
      assert.ok(out.kind === 'resolved' && out.exchange === write, reads.join())
      const prepared = resolveCausalSlot([ex('owner', 'GET'), write, ...trailing])
      assert.ok(prepared.kind === 'resolved' && prepared.exchange === write, reads.join())
    }
  })

  it('a trailing request that is no replay-safe read, or another jar, still refuses', () => {
    const kindOf = (...arm: CausalSlotExchange[]) => {
      const out = resolveCausalSlot(arm)
      return out.kind === 'refused' ? out.refusal.kind : out.kind
    }
    for (const method of ['POST', 'PUT', 'PATCH', 'DELETE', 'QUERY', 'TRACE', 'CUSTOM'])
      assert.equal(kindOf(ex('owner', 'POST'), ex('owner', method)), 'ambiguous_writes', method)
    assert.equal(kindOf(ex('outsider', 'POST'), ex('owner', 'GET')), 'mixed_jar_lineage')
  })

  it('refuses every ambiguity with a typed reason', () => {
    const kinds = [
      [],
      [ex('owner', 'GET'), ex('outsider', 'GET')],
      [ex('owner', 'POST'), ex('owner', 'DELETE')],
      [ex('owner', 'GET'), ex('owner', 'HEAD')],
    ].map(arm => {
      const out = resolveCausalSlot(arm)
      return out.kind === 'refused' ? out.refusal.kind : out.kind
    })
    assert.deepEqual(kinds, [
      'no_exchange',
      'mixed_jar_lineage',
      'ambiguous_writes',
      'ambiguous_reads',
    ])
  })
})

describe('kovo.user(id)', () => {
  const view = (id: string, authenticated: boolean, tenant: string | null): SandboxPersonaView => ({
    id,
    tenant,
    role: null,
    authenticated,
    rank: null,
    label: null,
    custody: 'shared_any',
    exploreSendable: true,
    plantedRowCount: 0,
  })
  const deps: KovoUsersDeps = {
    personas: [view('alice', true, 't1'), view('bob', true, 't2'), view('anonymous', false, null)],
    http: async (...args: unknown[]) => args,
    origin: 'http://127.0.0.1:1',
    secret: () => 'secret',
    pages: {} as KovoUsersDeps['pages'],
    loginAs: async () => view('alice#g1', true, 't1'),
    freshSession: async () => view('alice#g1', true, 't1'),
    disposable: () => assert.fail('unused'),
    disposableUser: () => undefined,
  }

  it('looks a user up by its kovo.personas id and fails fast on an unknown id', () => {
    const users = kovoUsersApi(deps)
    const user = kovoUserApi(users, new Set(), () => {})
    assert.equal(user('bob'), users.outsider)
    assert.equal(user('anonymous'), users.anon)
    assert.throws(
      () => user('victim'),
      (e: unknown) =>
        e instanceof ProveSandboxApiMisuseError &&
        /unknown persona id "victim"; known ids: alice, bob, anonymous/.test(e.message),
    )
    assert.throws(() => user(7), /unknown persona id number/)
  })
})

function compile(files: Record<string, string>): string[] {
  const options: ts.CompilerOptions = {
    strict: true,
    noEmit: true,
    module: ts.ModuleKind.ESNext,
    target: ts.ScriptTarget.ES2022,
    lib: ['lib.es2022.d.ts', 'lib.dom.d.ts'],
    skipLibCheck: true,
    types: [],
  }
  const host = ts.createCompilerHost(options)
  const [getSourceFile, fileExists, readFile] = [host.getSourceFile, host.fileExists, host.readFile]
  host.getSourceFile = (name, lang, ...rest) =>
    name in files
      ? ts.createSourceFile(name, files[name]!, lang)
      : getSourceFile(name, lang, ...rest)
  host.fileExists = name => name in files || fileExists(name)
  host.readFile = name => files[name] ?? readFile(name)
  return ts
    .getPreEmitDiagnostics(ts.createProgram(Object.keys(files), options, host))
    .map(d => ts.flattenDiagnosticMessageText(d.messageText, '\n'))
}

describe('kovo.d.ts: KovoJar.fetch, kovo.user(id), nullable form / form fields / body', () => {
  it('type-checks the tag-free multi-step surface under --strict', () => {
    const script = `
      export async function proof(): Promise<void> {
        const owner: KovoUser = kovo.user(kovo.personas[0]!.id)
        const jar: KovoJar = await owner.loginAs(owner)
        const sent = await jar.fetch('/x', { method: 'POST', form: null, body: null })
        const token: string | null = kovo.args['token'] === undefined ? null : 'tok'
        await jar.fetch('/x', { method: 'POST', form: { 'user[_token]': token, skipped: undefined } })
        const control = await kovo.control(() => owner.fetch('/items/1', { method: 'PATCH', json: {} }))
        const { probe } = await kovo.probe(() => jar.fetch('/items/1', { method: 'PATCH', json: {} }))
        // @ts-expect-error: kovo.user takes a persona id string
        kovo.user(owner)
        void [sent.status, control?.status, probe.status]
      }
    `
    assert.deepEqual(
      compile({ '/kovo-sdk/kovo.d.ts': renderKovoSdkDts(), '/work/proof.ts': script }),
      [],
    )
  })
})

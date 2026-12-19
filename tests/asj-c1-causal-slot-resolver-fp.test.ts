/**
 * Rung-1 (<5s, `$0`, no network) guards for ASJ-C1 tag-free multi-step auth ergonomics:
 *   1. the three P0 rejecting FP pins: a tag-free `kovo.diff` arm whose receipt a naive "the arm's write" or "the
 *      arm's last write" attribution would misplace fails closed BEFORE any settlement slot is bound —
 *      `temporal_tagless_enforced_revocation` (logout write, then the revoked jar's replay read),
 *      `tagless_trailing_restore_write` (probe write, then a restore write in the same arm) and
 *      `tagless_receipt_attribution` (one jar's preparation read, another jar's write);
 *   2. `resolveCausalSlot` is pure: single-jar preparation-then-write arms still resolve to the write;
 *   3. `kovo.user(id)` fails fast on an unknown id; `teardown` receives `(setup, result | null)`;
 *   4. the rendered `kovo.d.ts` type-checks `KovoJar.fetch`, `kovo.user(id)`, nullable `form` / `body` and the
 *      `teardown` 2nd argument.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import ts from 'typescript-v6'

import { renderKovoSdkDts } from '../src/server/verify/coding-prove/kovo-sdk-dts.ts'
import {
  kovoUserApi,
  kovoUsersApi,
  type KovoUsersDeps,
} from '../src/server/verify/coding-prove/prove-actor-surface.ts'
import { recordScopedExchange } from '../src/server/verify/coding-prove/prove-bracket.ts'
import {
  resolveCausalSlot,
  type CausalSlotExchange,
} from '../src/server/verify/coding-prove/prove-causal-slot-resolver.ts'
import type { SandboxPersonaView } from '../src/server/verify/coding-prove/prove-host-core.ts'
import { kovoDiffApi } from '../src/server/verify/coding-prove/prove-diff.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import { ProveSandboxApiMisuseError } from '../src/server/verify/coding-prove/prove-sandbox-api.ts'

type Fn = (...a: unknown[]) => unknown

/** A host-side `kovo.diff` round recording every request (with its jar) on the enclosing exchange scopes. */
function diffRound() {
  const cleanups: { fn: Fn; args: () => readonly unknown[] }[] = []
  const bound: Record<string, string>[] = []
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
    return ex
  }
  const diff = kovoDiffApi({
    gate: op => op(),
    callScript: async (fn, args) => fn(...args),
    onCounter: undefined,
    afterEach: (fn, args) => void cleanups.push({ fn, args }),
    bind: slots => void bound.push({ ...slots }),
    view: recorded => ({ view: recorded.exchangeId }),
    isOwnerCanary: () => false,
    record: () => {},
  })
  return { diff, send, cleanups, bound }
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
    // The app ENFORCES revocation (the replay is 401): binding the logout's 200 as the probe would read as
    // "the revoked session still works" — a false positive. The arm is refused instead.
    await refusedBeforeBind(
      r,
      r.diff({
        control: () => r.send('owner#g1', 'GET', '/account'),
        probe: async () => {
          await r.send('owner#g1', 'POST', '/logout')
          return r.send('owner#g1', 'GET', '/account', 401)
        },
      }),
      /probe sent 1 request\(s\) after its state-changing request/,
    )
  })

  it('tagless_trailing_restore_write: a probe write then a restore write in the same arm fails closed', async () => {
    const r = diffRound()
    // Same jar: a "last write wins" resolver would bind the restore (200) as the probe.
    await refusedBeforeBind(
      r,
      r.diff({
        control: () => r.send('owner', 'PATCH', '/items/7'),
        probe: async () => {
          await r.send('outsider', 'PATCH', '/items/7', 403)
          return r.send('outsider', 'PATCH', '/items/7?restore=1')
        },
      }),
      /probe sent 2 requests \(2 state-changing\)/,
    )
    // Another jar's restore: the owner's 200 must never become the outsider's probe receipt.
    await refusedBeforeBind(
      r,
      r.diff({
        control: () => r.send('owner', 'PATCH', '/items/7'),
        probe: async () => {
          await r.send('outsider', 'PATCH', '/items/7', 403)
          return r.send('owner', 'PATCH', '/items/7?restore=1')
        },
      }),
      /probe sent requests as outsider and owner; an arm is one user's jar/,
    )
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

describe('resolveCausalSlot: pure, single-jar, write-last resolution', () => {
  const ex = (actorPersona: string, method: string): CausalSlotExchange => ({
    actorPersona,
    method,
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

  it('refuses every ambiguity with a typed reason', () => {
    const kinds = [
      [],
      [ex('owner', 'GET'), ex('outsider', 'GET')],
      [ex('owner', 'POST'), ex('owner', 'DELETE')],
      [ex('owner', 'POST'), ex('owner', 'GET')],
      [ex('owner', 'GET'), ex('owner', 'HEAD')],
    ].map(arm => {
      const out = resolveCausalSlot(arm)
      return out.kind === 'refused' ? out.refusal.kind : out.kind
    })
    assert.deepEqual(kinds, [
      'no_exchange',
      'mixed_jar_lineage',
      'ambiguous_writes',
      'trailing_after_write',
      'ambiguous_reads',
    ])
  })
})

describe('kovo.user(id) and teardown(setup, result)', () => {
  const view = (id: string, authenticated: boolean, tenant: string | null): SandboxPersonaView => ({
    id,
    tenant,
    role: null,
    authenticated,
    rank: null,
    label: null,
  })
  const deps: KovoUsersDeps = {
    personas: [view('alice', true, 't1'), view('bob', true, 't2'), view('anonymous', false, null)],
    http: async (...args: unknown[]) => args,
    secret: () => 'secret',
    pages: {} as KovoUsersDeps['pages'],
    loginAs: async () => view('alice#g1', true, 't1'),
  }

  it('looks a user up by its kovo.personas id and fails fast on an unknown id', () => {
    const users = kovoUsersApi(deps)
    const user = kovoUserApi(users)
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

  it('passes the arms result to teardown, and null when an arm threw', async () => {
    const r = diffRound()
    await r.diff({
      setup: () => 's',
      control: () => r.send('owner', 'PATCH', '/a'),
      probe: () => r.send('outsider', 'PATCH', '/a'),
      teardown: () => {},
    })
    assert.deepEqual(r.cleanups[0]!.args(), [
      's',
      { control: { view: 'ex1' }, probe: { view: 'ex2' } },
    ])
    await assert.rejects(
      r.diff({
        control: () => r.send('owner', 'PATCH', '/a'),
        probe: () => {
          throw new Error('probe broke')
        },
        teardown: () => {},
      }),
      /probe broke/,
    )
    assert.deepEqual(r.cleanups[1]!.args(), [undefined, null])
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

describe('kovo.d.ts: KovoJar.fetch, kovo.user(id), nullable form / body, teardown(setup, result)', () => {
  it('type-checks the tag-free multi-step surface under --strict', () => {
    const script = `
      export async function proof(): Promise<void> {
        const owner: KovoUser = kovo.user(kovo.personas[0]!.id)
        const jar: KovoJar = await owner.loginAs(owner)
        const sent = await jar.fetch('/x', { method: 'POST', form: null, body: null })
        const { control, probe } = await kovo.diff({
          control: () => owner.fetch('/items/1', { method: 'PATCH', json: {} }),
          probe: () => jar.fetch('/items/1', { method: 'PATCH', json: {} }),
          teardown: (_s, result) => result && owner.fetch('/items/1', { method: 'PUT', json: { from: result.probe.status } }),
        })
        // @ts-expect-error: kovo.user takes a persona id string
        kovo.user(owner)
        void [sent.status, control.status, probe.status]
      }
    `
    assert.deepEqual(
      compile({ '/kovo-sdk/kovo.d.ts': renderKovoSdkDts(), '/work/proof.ts': script }),
      [],
    )
  })
})

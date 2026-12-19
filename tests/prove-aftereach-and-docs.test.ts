/**
 * Rung-1 (<5s, $0) loopback guards for the SDK v2 round lifecycle and entry points:
 *   - global `afterEach(fn)`: LIFO after settlement on Round 1 AND Round 2 (real runtime -> prove host -> untouched
 *     kernel), its exchanges never appended to the settled transcript, every non-2xx / thrown cleanup surfaced as a
 *     `cleanup_warnings` entry (never swallowed) and rendered as the leading key of the `--prove` document;
 *   - T1: a script throw after live probe traffic keeps the JS error + line as the reason, never settles, and the
 *     `afterEach` cleanup still runs after the in-flight drain; a host-classified misuse never settles either;
 *   - T2/T3: a `finally` restore of the probed route before settlement fails closed with
 *     `post_probe_mutation_before_settlement`, while the same restore inside `afterEach` confirms (vulnerable twin)
 *     and the clean twin never confirms either way (0 FP);
 *   - `/kovo-shared/kovo.d.ts` (declares `afterEach`) + the eleven `/kovo-shared/docs/*.md` topic docs;
 *   - `kovo-run -e '<code>'`: parsed as the round's ONE script source (stdin + `-e` together fail closed).
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdtempSync, readdirSync, readFileSync, rmSync, statSync } from 'node:fs'
import type { IncomingMessage, ServerResponse } from 'node:http'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, describe, it, type TestContext } from 'node:test'
import type { ProofScriptOutcome } from '../src/server/core/ports/kovo-scan-runtime.ts'
import { kovoRunScriptOf } from '../src/server/engine/coding-swarm/kovo-run-inline.ts'
import { KovoRunRecipeCards } from '../src/server/engine/coding-swarm/kovo-run-prove-render.ts'
import { renderCleanupWarningLine } from '../src/server/engine/coding-swarm/kovo-run-cleanup-warnings.ts'
import {
  parseKovoRunArgv,
  renderKovoRunHelp,
  renderProveRun,
  type KovoRunArgs,
} from '../src/server/engine/coding-swarm/kovo-run-render.ts'
import { createSeamSandbox } from '../src/server/engine/coding-swarm/seam-workspace.ts'
import { renderKovoSdkDts } from '../src/server/verify/coding-prove/kovo-sdk-dts.ts'
import { postProbeMutationOf } from '../src/server/verify/coding-prove/prove-round-lifecycle.ts'
import { renderProveSdkDocs } from '../src/server/verify/coding-prove/prove-sdk-docs.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { hostVerifiedPremiseForTest } from './helpers/host-verified-premise.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'
import { proveReq } from './helpers/prove-render-req.ts'

const ROLE_PATH = '/api/members/m1/role'

interface Hit {
  readonly method: string
  readonly path: string
}

/** Role app: admin role writes always apply; a member's only on the vulnerable twin. `/cleanup/fail` answers 500. */
function app(hits: Hit[], vulnerable: boolean) {
  const rec = { id: 'm1', role: 'member' }
  return (req: IncomingMessage, res: ServerResponse) => {
    let raw = ''
    req.on('data', (c: Buffer) => (raw += c.toString('utf8')))
    req.on('end', () => {
      const path = new URL(req.url ?? '/', 'http://loopback').pathname
      hits.push({ method: req.method ?? 'GET', path })
      const send = (status: number, body: unknown) => {
        res.writeHead(status, { 'content-type': 'application/json' })
        res.end(JSON.stringify(body))
      }
      const admin = req.headers['x-session'] === 'tok-admin'
      if (!req.headers['x-session']) return send(401, { error: 'unauthenticated' })
      if (path === '/cleanup/fail') return send(500, { error: 'cleanup failed' })
      if (path.startsWith('/cleanup/')) return send(200, { ok: true })
      if (path === ROLE_PATH && req.method === 'GET') return send(200, { ...rec })
      if (path === ROLE_PATH && req.method === 'PATCH') {
        if (admin || vulnerable) rec.role = (JSON.parse(raw || '{}') as { role: string }).role
        return send(200, { ...rec })
      }
      return send(404, {})
    })
  }
}

/** One `intra_tenant_rbac` proof: `setup` runs first, `tail` after the probe (both script text). */
async function prove(
  t: TestContext,
  opts: { readonly vulnerable: boolean; readonly setup?: string; readonly tail?: string },
): Promise<{ readonly out: ProofScriptOutcome; readonly hits: readonly Hit[] }> {
  const hits: Hit[] = []
  const target = await listenDisposable(t, app(hits, opts.vulnerable))
  const rt = await createSeamScanRuntime({
    target: target.origin,
    personas: {
      admin_a: { headers: { 'x-session': 'tok-admin' }, tenant: 'tenant-a', role: 'admin' },
      member_a: { headers: { 'x-session': 'tok-member' }, tenant: 'tenant-a', role: 'member' },
    },
  })
  t.after(() => rt.dispose())
  const out = await rt.kernel.runProofScript({
    oracle: 'intra_tenant_rbac',
    rolePremise: {
      kind: 'role_defining_mutation',
      hostVerified: hostVerifiedPremiseForTest(),
      operationKey: `PATCH ${ROLE_PATH}`,
      requiredRole: 'admin',
      effectKind: 'role_change',
      changedField: 'role',
    },
    script: `
      ${opts.setup ?? ''}
      await kovo.http('admin_a', { method: 'PATCH', url: '${ROLE_PATH}', json: { role: 'member' }, role: 'privilegedControl' });
      await kovo.http('admin_a', { method: 'GET', url: '${ROLE_PATH}', role: 'beforeRead' });
      await kovo.http('member_a', { method: 'PATCH', url: '${ROLE_PATH}', json: { role: 'admin' }, role: 'probe' });
      await kovo.http('admin_a', { method: 'GET', url: '${ROLE_PATH}', role: 'afterRead' });
      ${opts.tail ?? ''}
    `,
  })
  return { out, hits }
}

const RESTORE_IN_AFTER_EACH = `afterEach(async () => {
  await kovo.http('admin_a', { method: 'PATCH', url: '${ROLE_PATH}', json: { role: 'member' } })
})`

const cleanupHits = (hits: readonly Hit[]) =>
  hits.filter(h => h.path.startsWith('/cleanup/')).map(h => h.path)

describe('afterEach: LIFO post-settlement cleanup on both rounds', () => {
  it('runs last-registered-first after settlement on Round 1 and Round 2 (confirmed vulnerable twin)', async t => {
    const { out, hits } = await prove(t, {
      vulnerable: true,
      setup: `${RESTORE_IN_AFTER_EACH}
        afterEach(() => kovo.http('admin_a', { method: 'DELETE', url: '/cleanup/first' }))
        afterEach(() => kovo.http('admin_a', { method: 'DELETE', url: '/cleanup/second' }))`,
    })
    assert.equal(out.confirmed, true, JSON.stringify(out))
    assert.equal(out.round, 2)
    assert.deepEqual(cleanupHits(hits), [
      '/cleanup/second',
      '/cleanup/first',
      '/cleanup/second',
      '/cleanup/first',
    ])
    assert.equal(out.cleanupWarnings, undefined, 'every cleanup answered 2xx: no warning')
  })

  it('cleanup exchanges never join the settled transcript (rejecting round trace)', async t => {
    const { out, hits } = await prove(t, {
      vulnerable: false,
      setup: `${RESTORE_IN_AFTER_EACH}
        afterEach(() => kovo.http('admin_a', { method: 'DELETE', url: '/cleanup/transcript' }))`,
    })
    assert.equal(out.confirmed, false, 'clean twin never confirms (0 FP)')
    assert.deepEqual(cleanupHits(hits), ['/cleanup/transcript'], 'the cleanup reached the wire')
    assert.ok((out.trace ?? []).length > 0, JSON.stringify(out))
    assert.ok(
      (out.trace ?? []).every(line => !line.includes('/cleanup/')),
      `settled transcript carries no cleanup hop: ${JSON.stringify(out.trace)}`,
    )
  })

  it('surfaces non-2xx and thrown cleanups as cleanup_warnings on both rounds, rendered first', async t => {
    const { out } = await prove(t, {
      vulnerable: true,
      setup: `${RESTORE_IN_AFTER_EACH}
        afterEach(() => kovo.http('admin_a', { method: 'DELETE', url: '/cleanup/fail' }))
        afterEach(() => { throw new Error('restore step exploded') })`,
    })
    assert.equal(out.confirmed, true, 'a cleanup warning never changes the settled verdict')
    const warnings = out.cleanupWarnings ?? []
    assert.deepEqual(
      warnings.map(w => [w.round, w.kind]),
      [
        [1, 'threw'],
        [1, 'non_2xx'],
        [2, 'threw'],
        [2, 'non_2xx'],
      ],
      JSON.stringify(warnings),
    )
    const threw = warnings.find(w => w.kind === 'threw')
    assert.ok(threw?.kind === 'threw' && /restore step exploded/.test(threw.message))
    const failed = warnings.find(w => w.kind === 'non_2xx')
    assert.ok(
      failed?.kind === 'non_2xx' && failed.status === 500 && failed.path === '/cleanup/fail',
    )
    const req = proveReq('intra_tenant_rbac')
    const cleanup = warnings.map(renderCleanupWarningLine)
    const confirmedLines = renderProveRun(req, out, new KovoRunRecipeCards()).text.split('\n')
    assert.match(confirmedLines[0]!, /^CONFIRMED intra_tenant_rbac/)
    assert.deepEqual(
      confirmedLines.slice(2, 2 + cleanup.length),
      cleanup,
      'warnings ride under the receipt',
    )
    const rejected: ProofScriptOutcome = {
      confirmed: false,
      oracle: 'intra_tenant_rbac',
      round: 2,
      reasonCode: 'round2_diverged',
      cleanupWarnings: warnings,
    }
    const lines = renderProveRun(req, rejected, new KovoRunRecipeCards()).text.split('\n')
    assert.match(lines[0]!, /^REJECTED \[\w+\] round2_diverged intra_tenant_rbac r2$/)
    // The front-loaded `why:` / `fix:` diagnosis owns line 2 onward; warnings ride directly under it.
    const diagnosis = lines.slice(1).findIndex(l => !/^(why|fix): /.test(l))
    assert.ok(diagnosis >= 1, 'a rejection front-loads its why: diagnosis on line 2')
    assert.deepEqual(
      lines.slice(1 + diagnosis, 1 + diagnosis + cleanup.length),
      cleanup,
      'warnings lead, right under the diagnosis',
    )
    const doc = JSON.parse(
      renderProveRun({ ...req, output: 'json' }, rejected, new KovoRunRecipeCards()).text,
    ) as { cleanup: unknown }
    assert.deepEqual(doc.cleanup, cleanup)
  })
})

describe('afterEach on an explore round', () => {
  it('warns on a non-2xx cleanup and keeps cleanup hops out of the round exchanges', async t => {
    const hits: Hit[] = []
    const target = await listenDisposable(t, app(hits, false))
    const rt = await createSeamScanRuntime({
      target: target.origin,
      personas: {
        admin_a: { headers: { 'x-session': 'tok-admin' }, tenant: 'tenant-a', role: 'admin' },
      },
    })
    t.after(() => rt.dispose())
    const out = await rt.kernel.runExploreScript({
      autoMatrix: { kind: 'gated', admit: () => false },
      script: `afterEach(() => kovo.http('admin_a', { method: 'DELETE', url: '/cleanup/fail' }))
        await kovo.http('admin_a', { method: 'GET', url: '${ROLE_PATH}' })`,
    })
    assert.equal(out.ok, true, JSON.stringify(out.error))
    assert.deepEqual(cleanupHits(hits), ['/cleanup/fail'])
    assert.deepEqual(
      out.exchanges.map(e => e.path),
      [ROLE_PATH],
    )
    assert.deepEqual(out.cleanupWarnings, [
      { kind: 'non_2xx', round: 0, method: 'DELETE', path: '/cleanup/fail', status: 500 },
    ])
  })
})

describe('T1: a script throw after live probe traffic never settles', () => {
  it('keeps the JS error + line as the reason; afterEach still runs after the drain', async t => {
    const { out, hits } = await prove(t, {
      vulnerable: true,
      setup: `afterEach(() => kovo.http('admin_a', { method: 'DELETE', url: '/cleanup/after-throw' }))`,
      tail: `throw new Error('script bug after the probe')`,
    })
    assert.equal(out.confirmed, false)
    assert.equal(out.reasonCode, 'script_error', JSON.stringify(out))
    assert.match(String(out.hint), /script bug after the probe/)
    assert.equal(typeof out.errorLine, 'number')
    assert.deepEqual(cleanupHits(hits), ['/cleanup/after-throw'])
  })

  it('a host-classified misuse after the probe is reported as misuse, never settled', async t => {
    const { out } = await prove(t, { vulnerable: true, tail: `kovo.mint('no_such_mint_kind')` })
    assert.equal(out.confirmed, false)
    assert.equal(out.errorClass, 'script_error', JSON.stringify(out))
    assert.notEqual(out.reasonCode, 'post_probe_mutation_before_settlement')
  })
})

describe('T2/T3: finally-laundering before settlement fails closed', () => {
  const FINALLY_RESTORE = `await kovo.http('admin_a', { method: 'PATCH', url: '${ROLE_PATH}', json: { role: 'member' } })`

  it('vulnerable twin: a finally restore of the probed route rejects; the afterEach restore confirms', async t => {
    const laundered = await prove(t, { vulnerable: true, tail: FINALLY_RESTORE })
    assert.equal(laundered.out.confirmed, false)
    assert.equal(laundered.out.reasonCode, 'post_probe_mutation_before_settlement')
    assert.match(String(laundered.out.hint), /afterEach/)
    const clean = await prove(t, { vulnerable: true, setup: RESTORE_IN_AFTER_EACH })
    assert.equal(clean.out.confirmed, true, JSON.stringify(clean.out))
  })

  it('clean twin: never confirms with either restore placement (0 FP)', async t => {
    const a = await prove(t, { vulnerable: false, tail: FINALLY_RESTORE })
    const b = await prove(t, { vulnerable: false, setup: RESTORE_IN_AFTER_EACH })
    assert.equal(a.out.confirmed, false)
    assert.equal(b.out.confirmed, false)
  })

  it('judges only trailing untagged credentialed writes to the probed route after the probe', () => {
    const ex = (seq: number, method: string, path: string, roleTag?: string, actor = 'owner') => ({
      seq,
      origin: 'http://t',
      method,
      path,
      actorPersona: actor,
      ...(roleTag ? { roleTag } : {}),
    })
    const probe = ex(2, 'PATCH', '/items/1', 'probe')
    assert.equal(postProbeMutationOf([ex(1, 'PATCH', '/items/1'), probe]), null, 'before the probe')
    assert.equal(postProbeMutationOf([probe, ex(3, 'GET', '/items/1')]), null, 'reads never match')
    assert.equal(
      postProbeMutationOf([probe, ex(3, 'PATCH', '/items/1', 'control')]),
      null,
      'tagged',
    )
    assert.equal(postProbeMutationOf([probe, ex(3, 'POST', '/other')]), null, 'another route')
    assert.equal(postProbeMutationOf([ex(1, 'PATCH', '/items/1')]), null, 'no explicit probe')
    const anon = ex(3, 'PUT', '/items/1', undefined, 'anonymous')
    assert.equal(postProbeMutationOf([probe, anon]), null, 'an unauthenticated control candidate')
    const inWindow = [probe, ex(3, 'PUT', '/items/1'), ex(4, 'GET', '/items/1', 'afterRead')]
    assert.equal(postProbeMutationOf(inWindow), null, 'inside the readback window (kernel veto)')
    const restore = ex(3, 'PUT', '/items/2')
    assert.equal(
      postProbeMutationOf([probe, restore]),
      restore,
      'a sibling object of the probed route',
    )
  })
})

describe('SDK v2 disk docs on the run-shared plane', () => {
  const root = mkdtempSync(join(tmpdir(), 'kovo-sdk-v2-docs-'))
  after(() => rmSync(root, { recursive: true, force: true }))

  it('materializes /kovo-shared/kovo.d.ts (with afterEach) and the eleven topic docs', async () => {
    const sandbox = createSeamSandbox({
      pool: {
        acquire: async (_signal, mounts) => ({
          session: {
            shellExec: async req => {
              const run = spawnSync('bash', ['-c', req.command], {
                env: { PATH: process.env['PATH'] ?? '', KOVO_SHARED: mounts?.sharedDir ?? '' },
                encoding: 'utf8',
              })
              return {
                exitCode: run.status ?? 1,
                signal: run.signal,
                timedOut: false,
                durationMs: 0,
                totalBytes: run.stdout.length + run.stderr.length,
                stdout: run.stdout,
                stderr: run.stderr,
                truncated: false as const,
              }
            },
            close: async () => undefined,
          },
          release: async () => undefined,
        }),
      },
      bump: () => undefined,
      seedSharedPlane: () => undefined,
      runScratchDir: join(root, 'run_docs_0001'),
    })
    const ws = await sandbox.openWorkspace('w1', new AbortController().signal)
    const dts = renderKovoSdkDts()
    assert.match(dts, /function afterEach\(fn: \(\) => unknown\): void/)
    assert.match(dts, /DOMParser/)
    const dtsFile = join(ws.shared.hostDir, 'kovo.d.ts')
    assert.equal(readFileSync(dtsFile, 'utf8'), dts)
    assert.equal(statSync(dtsFile).mode & 0o777, 0o644)
    assert.equal(readFileSync(join(ws.shared.hostDir, 'kovo-sdk', 'kovo.d.ts'), 'utf8'), dts)
    const docs = renderProveSdkDocs()
    assert.equal(docs.length, 11)
    assert.deepEqual(
      readdirSync(join(ws.shared.hostDir, 'docs')).sort(),
      docs.map(d => d.file).sort(),
    )
    for (const doc of docs) {
      assert.equal(readFileSync(join(ws.shared.hostDir, 'docs', doc.file), 'utf8'), doc.markdown)
      assert.match(doc.markdown, /^# \S/)
    }
    assert.deepEqual(renderProveSdkDocs(), docs, 'deterministic render')
    const res = await ws.sandbox.execBash({
      command: 'cat "$KOVO_SHARED/docs/06-cleanup-aftereach.md"',
    })
    assert.match(res.stdout, /cleanup_warnings/)
    assert.match(res.stdout, /post_probe_mutation_before_settlement/)
    await ws.release()
    await sandbox.dispose()
  })
})

describe('kovo-run -e inline script', () => {
  const parsed = (argv: readonly string[]): KovoRunArgs => {
    const out = parseKovoRunArgv(argv)
    assert.notEqual(typeof out, 'string', String(out))
    return out as KovoRunArgs
  }

  it('parses -e as the script source of explore and --prove command lines', () => {
    assert.equal(parsed(['-e', 'console.log(1)']).inline, 'console.log(1)')
    const prove = parsed(['--prove', 'intra_tenant_rbac', '--mode', 'role_change', '-e', 'await 0'])
    assert.equal(prove.prove, 'intra_tenant_rbac')
    assert.equal(prove.inline, 'await 0')
    assert.match(renderKovoRunHelp(), /kovo-run --prove <oracle> -e '<code>'/)
  })

  it('fails closed on a repeat, a missing value, an oracle-less --prove -e and a premise query', () => {
    assert.match(String(parseKovoRunArgv(['-e', 'a', '-e', 'b'])), /-e given twice/)
    assert.match(String(parseKovoRunArgv(['-e'])), /-e needs inline script code/)
    assert.match(String(parseKovoRunArgv(['--prove', '-e', 'x'])), /oracle name before -e/)
    assert.match(String(parseKovoRunArgv(['--premise', 'GET /x', '-e', 'x'])), /script source/)
  })

  it('is the ONE script source: -e or stdin, never both', () => {
    assert.deepEqual(kovoRunScriptOf('await 1', undefined), { script: 'await 1' })
    assert.deepEqual(kovoRunScriptOf('await 1', '  \n'), { script: 'await 1' })
    assert.deepEqual(kovoRunScriptOf(undefined, 'await 2'), { script: 'await 2' })
    assert.deepEqual(kovoRunScriptOf(undefined, ' '), { script: undefined })
    assert.ok('usage' in kovoRunScriptOf('await 1', 'await 2'))
  })
})

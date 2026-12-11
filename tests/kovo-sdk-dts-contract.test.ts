/**
 * Rung-1 contract for the generated proof-script SDK (`renderKovoSdkDts`, mounted at `/kovo-shared/kovo-sdk/kovo.d.ts`):
 * the declarations type-check together with a sample proof script, and their unions match the host's runtime truth
 * exactly (oracle manifest, the `kovo.mint` kinds the host admits, the `kovo.*` members a real proof round exposes).
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdtempSync, readFileSync, rmSync, statSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, describe, it } from 'node:test'
import ts from 'typescript'
import { createSeamSandbox } from '../src/server/engine/coding-swarm/seam-workspace.ts'
import { createCodingProveHost } from '../src/server/verify/coding-prove/index.ts'
import { renderKovoSdkDts } from '../src/server/verify/coding-prove/kovo-sdk-dts.ts'
import { ALLOWED_MINT_KINDS } from '../src/server/verify/coding-prove/prove-dialects-catalog.ts'
import { canaryMintFormatOf } from '../src/server/verify/coding-prove/prove-mint-formats.ts'
import {
  CANONICAL_PROVE_ORACLES,
  describeOracles,
} from '../src/server/verify/coding-prove/prove-oracle-routing.ts'
import { SDK_SURFACE_SPEC } from '../src/server/verify/coding-prove/sdk-surface-spec.ts'
import { attestedPersonas, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'

const lit = (xs: Iterable<string>) => [...new Set(xs)].map(x => JSON.stringify(x))
const union = (xs: Iterable<string>) => lit(xs).join(' | ') || 'never'
/** Compile-time exact-equality of a declared union with a runtime list (missing or extra member => tsc error). */
const exact = (name: string, type: string, values: Iterable<string>) =>
  `const ${name}: [Exclude<${type}, ${union(values)}>] extends [never] ? ([Exclude<${union(values)}, ${type}>] ` +
  `extends [never] ? true : false) : false = true`

/** The runtime truth a real proof round reports: `kovo.*` members, `kovo.browser` members, admitted mint kinds. */
function loopbackHost(sent: string[] = []) {
  return createCodingProveHost({
    ...proveHostTestPorts(),
    runId: 'kovo-sdk-dts-contract',
    targetOrigin: 'http://127.0.0.1:9',
    personas: attestedPersonas([
      { id: 'alice', tenant: 't-a', role: 'member', authenticated: true },
    ]),
    send: async (_persona, req) => {
      sent.push(req.body ?? '')
      return { status: 200, headers: {}, body: '{}' }
    },
  })
}

async function runtimeSurface() {
  const out = await loopbackHost().runProofScript({
    oracle: 'tenancy_canary',
    script: `
      kovo.note('members', Object.keys(kovo).sort().join(','))
      kovo.note('browser', Object.keys(kovo.browser).sort().join(','))
      // Computed kind: the static pre-flight linter rejects literal unknown kinds before any round runs.
      const probeKind = ['__unknown', 'kind__'].join('_')
      try { kovo.mint(probeKind) } catch (e) {
        kovo.note('mintKinds', /one of: \\[([^\\]]*)\\]/.exec(e.message)[1].split(', ').join(','))
      }
      await kovo.http('alice', { url: '/api/x' })
    `,
  })
  const note = (label: string) => {
    const list = new RegExp(`${label}=([\\w,]+)`).exec(out.hint ?? '')?.[1]?.split(',') ?? []
    assert.ok(list.length > 0, `runtime note ${label} missing from hint: ${out.hint}`)
    return list
  }
  return { members: note('members'), browser: note('browser'), mintKinds: note('mintKinds') }
}

function compile(files: Readonly<Record<string, string>>): string[] {
  const options: ts.CompilerOptions = {
    strict: true,
    noEmit: true,
    target: ts.ScriptTarget.ES2022,
    lib: ['lib.es2022.d.ts', 'lib.dom.d.ts'],
    skipLibCheck: true,
    types: [],
  }
  const host = ts.createCompilerHost(options)
  const base = {
    getSourceFile: host.getSourceFile,
    fileExists: host.fileExists,
    readFile: host.readFile,
  }
  host.getSourceFile = (name, lang, ...rest) =>
    name in files
      ? ts.createSourceFile(name, files[name]!, lang)
      : base.getSourceFile(name, lang, ...rest)
  host.fileExists = name => name in files || base.fileExists(name)
  host.readFile = name => files[name] ?? base.readFile(name)
  const program = ts.createProgram(Object.keys(files), options, host)
  return ts.getPreEmitDiagnostics(program).map(d => {
    const where = d.file
      ? `${d.file.fileName}:${d.file.getLineAndCharacterOfPosition(d.start ?? 0).line + 1}`
      : ''
    return `${where} ${ts.flattenDiagnosticMessageText(d.messageText, '\n')}`
  })
}

describe('kovo.d.ts proof-script SDK contract', () => {
  const dts = renderKovoSdkDts()

  it('is deterministic and transpiles without syntax errors', () => {
    assert.equal(renderKovoSdkDts(), dts)
    const out = ts.transpileModule(dts, { fileName: 'kovo.ts', reportDiagnostics: true })
    assert.deepEqual(out.diagnostics ?? [], [])
  })

  it('type-checks a sample proof script and matches the runtime oracle / mint / member sets exactly', async () => {
    const surface = await runtimeSurface()
    const oracles = describeOracles()
    const routable = oracles.flatMap(r => [r.canonical, ...r.aliases])
    for (const kind of ALLOWED_MINT_KINDS) assert.ok(surface.mintKinds.includes(kind), kind)
    const noteRoles = oracles.flatMap(r =>
      [...(r.note ?? '').matchAll(/role:'(\w+)'/g)].map(m => m[1]!),
    )
    assert.ok(noteRoles.length > 0, 'routing notes name role tags')
    const sample = `
      ${exact('oracleNames', 'KovoOracleName', routable)}
      ${exact('canonicalOracles', 'KovoCanonicalOracle', CANONICAL_PROVE_ORACLES)}
      ${exact('mintKinds', 'KovoMintKind', surface.mintKinds)}
      ${exact('members', 'keyof typeof kovo', surface.members)}
      ${exact('browserMembers', 'keyof typeof kovo.browser', surface.browser)}
      ${exact(
        'dialectIds',
        'KovoProveDialectId',
        oracles.flatMap(r => r.dialects.map(d => d.id)),
      )}
      const dialectOracles: KovoOracleName[] = [${lit(oracles.flatMap(r => r.dialects.map(d => d.oracle)))}]
      const noteRoles: KovoExchangeRole[] = [${lit(noteRoles)}]
      async function proof(): Promise<void> {
        const victim = kovo.personas.find(p => p.authenticated)?.id ?? 'anonymous'
        const canary: string = kovo.mint('victimCanary', { format: 'uuid' })
        const email: string = kovo.mint('mutationCanary', { format: 'email' })
        const cb: string = kovo.mint('mutationCanary', { format: 'httpsUrl' })
        const setup = await kovo.post(victim, '/api/items', { json: { name: canary }, role: 'victimSetup' })
        const id = kovo.adopt(setup, '/id')
        const probe = await kovo.http('attacker', 'GET /api/items/' + id, { role: 'probe' })
        if (!probe.ok) kovo.note('status', probe.status)
        const pair = kovo.mint('booleanPair', { baseValue: '42', style: 'numeric' })
        await kovo.get(victim, '/search', { query: { q: pair.trueArm }, role: 'trueArm' })
        const math = kovo.mint('mathChallenge', { mode: 'ssti' })
        const fs = kovo.mint('fsSentinel', { webRoot: '/srv/www' })
        const ops = kovo.mint('booleanOperands', { format: 'alphanumeric' })
        const snap = kovo.mint('fsSnapshot')
        const fsTriple: [string, string, string] = [fs.path, fs.dir, fs.nonce]
        kovo.note('handles', [math.id, math.expr, fsTriple, snap.seq, ops.bEqual, email, cb])
        kovo.note('dose', kovo.mint('timingDose', { unitSeconds: 1 }))
        const res = await kovo.get(victim, '/x')
        const text: string = res.text
        kovo.note('decoded', [text.length, res.json()])
        // @ts-expect-error: text is a property, not a method
        res.text()
        // @ts-expect-error: fsSentinel needs { webRoot }
        kovo.mint('fsSentinel')
        // @ts-expect-error: format is not a kind-agnostic option (only victimCanary / mutationCanary take it)
        kovo.mint('redirectCanary', { format: 'email' })
        // @ts-expect-error: unknown canary format
        kovo.mint('mutationCanary', { format: 'phone' })
        kovo.bind({ probe, victimSetup: setup.exchangeId, guardScope: 'target' })
        const cells = await kovo.matrix(['a', 'b'], [1, 2], async (p, v) => (await kovo.get(p, '/x/' + v)).status)
        for (const c of cells) if (c.ok) { const n: number = c.result; kovo.note('cell', n) }
        const stored = await kovo.storedCompute({
          store: async v => (await kovo.post(victim, '/notes', { json: { v } })).json() as { id: string },
          read: created => kovo.get(victim, '/notes/' + (created?.id ?? 'seed')),
          mode: 'stored',
        })
        kovo.note('stored', stored.challengeB)
        // @ts-expect-error: store is required
        await kovo.storedCompute({ read: () => kovo.get(victim, '/notes/seed') })
        const page = await kovo.fetchPageBundles(victim, '/', { match: /api\\//, maxBundles: 4 })
        const visit = await kovo.browser.visit(victim, '/', { attest: true })
        const ws = await kovo.ws(victim, { url: '/ws', role: 'control' })
        kovo.note('seen', [page.bundleUrls.length, visit.c8Attested, ws.connected, kovo.state?.keys()])
        kovo.defer(async () => { await kovo.delete(victim, '/api/items/' + id, { role: 'cleanup' }) })
        // @ts-expect-error: not a mint kind the host admits
        kovo.mint('notAMintKind')
        // @ts-expect-error: options belong in the 3rd argument (a 4th is never read)
        await kovo.get(victim, '/x', {}, { role: 'probe' })
      }
      void [oracleNames, canonicalOracles, mintKinds, members, browserMembers, dialectIds, dialectOracles]
      void [noteRoles, proof]
    `
    assert.deepEqual(compile({ '/kovo-sdk/kovo.d.ts': dts, '/work/proof.ts': sample }), [])
    assert.deepEqual(Object.keys(SDK_SURFACE_SPEC.members).sort(), [...surface.members].sort())
    assert.deepEqual(Object.keys(SDK_SURFACE_SPEC.mints).sort(), [...surface.mintKinds].sort())
  })

  it('declares kovo as an ambient global visible to ES-module proof scripts under --strict', () => {
    const moduleScript = `
      export async function proof(): Promise<number> {
        const c: string = kovo.mint('mutationCanary', { format: 'slug' })
        const res = await kovo.post('alice', '/api/x', { json: { c }, role: 'probe' })
        return res.status
      }
    `
    assert.deepEqual(compile({ '/kovo-sdk/kovo.d.ts': dts, '/work/proof.mts': moduleScript }), [])
  })

  it('mutationCanary takes every strict-field format and the wire carries the shaped value verbatim', async () => {
    const shapes = {
      slug: /^[0-9a-f]{32}$/,
      email: /^[0-9a-f]{32}@kovo-mint\.invalid$/,
      uuid: /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/,
      httpsUrl: /^https:\/\/[0-9a-f]{32}\.kovo-mint\.invalid\/cb$/,
      url: /^https:\/\/[0-9a-f]{32}\.kovo-mint\.invalid\/cb$/,
    }
    const formats = Object.keys(shapes)
    const sent: string[] = []
    await loopbackHost(sent).runProofScript({
      oracle: 'tenancy_canary',
      script: `
        for (const format of ${JSON.stringify(formats)}) {
          await kovo.post('alice', '/api/x', { json: { format, v: kovo.mint('mutationCanary', { format }) } })
        }
      `,
    })
    const wire = new Map(
      sent
        .filter(b => b.startsWith('{'))
        .map(b => JSON.parse(b) as { format: string; v: string })
        .map(b => [b.format, b.v]),
    )
    for (const [format, re] of Object.entries(shapes))
      assert.match(wire.get(format) ?? '', re, format)
    assert.equal(canaryMintFormatOf('mutationCanary', 'default', ['mutationCanary']), undefined)
    assert.throws(
      () => canaryMintFormatOf('oobCanary', 'email', ['oobCanary']),
      /only victimCanary \/ mutationCanary accept/,
    )
    assert.throws(
      () => canaryMintFormatOf('mutationCanary', 'phone', ['mutationCanary']),
      /got kind/,
    )
  })

  describe('seeded into the run-shared plane', () => {
    const root = mkdtempSync(join(tmpdir(), 'kovo-sdk-dts-'))
    after(() => rmSync(root, { recursive: true, force: true }))

    it('every workspace shell reads $KOVO_SHARED/kovo-sdk/kovo.d.ts (read-only plane, host-written)', async () => {
      const sandbox = createSeamSandbox({
        // Loopback "container": a real bash with the shared plane where the worker backend mounts it (`KOVO_SHARED`).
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
        runScratchDir: join(root, 'run_sdk_0001'),
      })
      const ws = await sandbox.openWorkspace('w1', new AbortController().signal)
      const file = join(ws.shared.hostDir, 'kovo-sdk', 'kovo.d.ts')
      assert.equal(readFileSync(file, 'utf8'), dts)
      assert.equal(statSync(file).mode & 0o777, 0o644)
      const res = await ws.sandbox.execBash({ command: 'cat "$KOVO_SHARED/kovo-sdk/kovo.d.ts"' })
      assert.equal(res.stdout, dts)
      await ws.release()
      await sandbox.dispose()
    })
  })
})

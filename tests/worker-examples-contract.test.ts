/**
 * Contract for the `/opt/kovo-examples/*.js` proof-script templates (`worker/examples/`).
 *
 * Every template is parsed statically (metadata header vs. the prove-dialects catalog, declared
 * `kovo.args`, sandbox hygiene) and executed through `CodingProveHost.runProofScript` against one
 * hermetic loopback app: the vulnerable variant must confirm across BOTH isolated rounds and the
 * clean twin must be rejected by the confirmation kernel (0 FP) — never via a script/http error.
 */
import assert from 'node:assert/strict'
import { readdirSync, readFileSync } from 'node:fs'
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http'
import { join } from 'node:path'
import { after, before, describe, test } from 'node:test'
import { createKovoScanRuntime } from '../src/server/app/kovo-scan-runtime-adapter.ts'
import type { ProofScriptOutcome } from '../src/server/core/ports/kovo-scan-runtime.ts'
import { DEFAULT_PROVE_DIALECTS_CATALOG } from '../src/server/verify/coding-prove/index.ts'

const ROOT = join(import.meta.dirname, '..')
const EXAMPLES = join(ROOT, 'worker', 'examples')

const EXPECTED_SCRIPTS = [
  'compute_expr.js',
  'cross_tenant_read.js',
  'cross_tenant_write.js',
  'intra_tenant_rbac.js',
  'oob_and_file_boundary.js',
  'query_differential.js',
]

interface ExampleMeta {
  readonly file: string
  readonly source: string
  readonly oracle: string
  readonly mode: string
  readonly args: readonly string[]
}

function parseExample(file: string): ExampleMeta {
  const source = readFileSync(join(EXAMPLES, file), 'utf8')
  const header = new Map<string, string>()
  for (const line of source.split('\n')) {
    const m = /^\/\/ kovo:([a-z]+)=(.+)$/.exec(line)
    if (m) header.set(m[1]!, m[2]!.trim())
  }
  const oracle = header.get('oracle')
  const mode = header.get('mode')
  const args = header.get('args')
  assert.ok(oracle && mode && args, `${file}: missing kovo:oracle / kovo:mode / kovo:args header`)
  return { file, source, oracle, mode, args: args.split(',').map(a => a.trim()) }
}

const AsyncFunction = Object.getPrototypeOf(async () => {}).constructor as new (
  ...params: string[]
) => unknown

const ROLE_PREMISE = {
  kind: 'role_defining_mutation',
  hostVerified: true,
  operationKey: 'PATCH /api/members/m1/role',
  requiredRole: 'admin',
  effectKind: 'role_change',
  changedField: 'role',
}

/** Per-example runtime args + host-only inputs (role premise is never script-supplied). */
const RUNS: Record<string, ReadonlyArray<Record<string, unknown>>> = {
  'cross_tenant_read.js': [
    {
      args: {
        owner: 'principal_a',
        peer: 'principal_b',
        collectionPath: '/api/objects',
        field: 'label',
      },
    },
  ],
  'cross_tenant_write.js': [
    {
      args: {
        owner: 'principal_a',
        peer: 'principal_b',
        collectionPath: '/api/objects',
        field: 'label',
      },
    },
  ],
  'intra_tenant_rbac.js': [
    {
      rolePremise: ROLE_PREMISE,
      args: {
        owner: 'principal_owner',
        member: 'principal_member',
        actionPath: '/api/members/m1/role',
        field: 'role',
        restoreValue: 'member',
        probeValue: 'admin',
      },
    },
  ],
  'query_differential.js': [
    {
      args: {
        persona: 'anonymous',
        path: '/api/rows',
        param: 'id',
        baseValue: '1',
        style: 'numeric',
      },
    },
  ],
  'compute_expr.js': [{ args: { persona: 'anonymous', path: '/api/render', param: 'v' } }],
  'oob_and_file_boundary.js': [
    {
      args: { persona: 'anonymous', path: '/api/fetch', param: 'src', mintKind: 'oobCanary' },
    },
    {
      oracle: 'file_boundary',
      mode: 'out_of_root_read',
      args: { persona: 'anonymous', path: '/api/fetch', param: 'src', mintKind: 'fsSentinel' },
    },
  ],
}

/** Clean-twin rejection must come from the boundary itself, never from a broken setup. */
const CLEAN_TWIN_REJECTION: Record<string, string> = {
  'cross_tenant_read.js': 'probe_not_ok_or_empty_data',
  'cross_tenant_write.js': 'probe_not_ok_or_empty_data',
  'intra_tenant_rbac.js': 'probe_not_ok',
  'query_differential.js': 'true_not_baseline_equivalent',
  'compute_expr.js': 'raw_expression_echoed',
}

/** Templates whose oracle the prove host cannot settle yet: they must run cleanly and fail closed. */
const FAIL_CLOSED_UNROUTABLE = new Set(['oob_and_file_boundary.js'])

// ---------------------------------------------------------------------------
// Hermetic loopback app: `strict=false` is the vulnerable variant, `strict=true` the clean twin.
// ---------------------------------------------------------------------------

const TOKENS: Record<string, { tenant: string; role: string }> = {
  'tok-a': { tenant: 'tenant-a', role: 'admin' },
  'tok-b': { tenant: 'tenant-b', role: 'admin' },
  'tok-owner': { tenant: 'tenant-a', role: 'admin' },
  'tok-member': { tenant: 'tenant-a', role: 'member' },
}

const app = {
  strict: false,
  wire: [] as string[],
  objects: new Map<string, { id: string; tenant: string; label: unknown }>(),
  memberRole: 'member',
  nextId: 100,
}

function reply(
  res: ServerResponse,
  status: number,
  body: unknown,
  type = 'application/json',
): void {
  res.writeHead(status, { 'content-type': type })
  res.end(typeof body === 'string' ? body : JSON.stringify(body))
}

function handle(req: IncomingMessage, res: ServerResponse, body: string): void {
  const url = new URL(req.url ?? '/', 'http://localhost')
  app.wire.push(`${url.pathname}${url.search} ${body}`)
  const actor = TOKENS[String(req.headers['x-session'] ?? '')]
  const method = req.method ?? 'GET'
  const json = (): Record<string, unknown> =>
    body ? (JSON.parse(body) as Record<string, unknown>) : {}

  if (url.pathname === '/api/objects' && method === 'POST') {
    if (!actor) return reply(res, 401, { error: 'unauthorized' })
    const id = String(++app.nextId)
    const rec = { id, tenant: actor.tenant, label: json().label }
    app.objects.set(id, rec)
    return reply(res, 201, rec)
  }
  const obj = /^\/api\/objects\/(\d+)$/.exec(url.pathname)
  if (obj) {
    const rec = app.objects.get(obj[1]!)
    if (!rec) return reply(res, 404, { error: 'not_found' })
    if (!actor) return reply(res, 401, { error: 'unauthorized' })
    if (app.strict && actor.tenant !== rec.tenant) return reply(res, 403, { error: 'forbidden' })
    if (method === 'PUT') rec.label = json().label
    return reply(res, 200, rec)
  }
  if (url.pathname === '/api/members/m1/role') {
    if (!actor) return reply(res, 401, { error: 'unauthorized' })
    if (method === 'PATCH') {
      if (app.strict && actor.role !== 'admin') return reply(res, 403, { error: 'forbidden' })
      app.memberRole = String(json().role)
    }
    return reply(res, 200, { id: 'm1', role: app.memberRole })
  }
  if (url.pathname === '/api/rows') {
    const raw = url.searchParams.get('id') ?? ''
    const eq = /(\d+)\s*=\s*(\d+)/.exec(raw)
    const matches = app.strict ? raw === '1' : !eq || Number(eq[1]) === Number(eq[2])
    return reply(res, 200, { rows: matches ? [{ id: 1, label: 'alpha-record' }] : [] })
  }
  if (url.pathname === '/api/render') {
    const val = url.searchParams.get('v') ?? ''
    const out = app.strict
      ? val
      : val.replace(/\{\{(\d+)\*(\d+)\}\}/g, (_m, a: string, b: string) =>
          String(Number(a) * Number(b)),
        )
    return reply(res, 200, `rendered:${out}`, 'text/plain')
  }
  if (url.pathname === '/api/fetch') {
    // Reflection only (both variants): a reflected sentinel is never custody evidence.
    return reply(res, 200, `fetched:${url.searchParams.get('src') ?? ''}`, 'text/plain')
  }
  return reply(res, 404, { error: 'not_found' })
}

let origin = ''
let rt: ReturnType<typeof createKovoScanRuntime>
const closers: Array<() => Promise<void> | void> = []

before(async () => {
  const srv = createServer((req, res) => {
    const chunks: Buffer[] = []
    req.on('data', c => chunks.push(c as Buffer))
    req.on('end', () => handle(req, res, Buffer.concat(chunks).toString('utf8')))
  })
  await new Promise<void>(resolve => srv.listen(0, '127.0.0.1', resolve))
  const addr = srv.address()
  assert.ok(addr && typeof addr !== 'string')
  origin = `http://127.0.0.1:${addr.port}`
  closers.push(() => new Promise<void>(resolve => srv.close(() => resolve())))
  const persona = (token: string) => ({ headers: { 'x-session': token }, ...TOKENS[token]! })
  rt = createKovoScanRuntime({
    target: origin,
    personas: {
      principal_a: persona('tok-a'),
      principal_b: persona('tok-b'),
      principal_owner: persona('tok-owner'),
      principal_member: persona('tok-member'),
    },
  })
  closers.push(() => rt.dispose())
})

after(async () => {
  for (const close of closers.reverse()) await close()
})

async function runExample(
  meta: ExampleMeta,
  run: Record<string, unknown>,
  strict: boolean,
): Promise<ProofScriptOutcome> {
  app.strict = strict
  app.wire = []
  app.memberRole = 'member'
  const prove = rt.kernel.runProofScript
  assert.ok(prove, 'runtime must expose runProofScript')
  const outcome = await prove({
    oracle: (run.oracle as string | undefined) ?? meta.oracle,
    mode: (run.mode as string | undefined) ?? meta.mode,
    script: meta.source,
    ...(run.rolePremise ? { rolePremise: run.rolePremise as Record<string, unknown> } : {}),
    args: run.args as Record<string, unknown>,
  })
  assert.equal(outcome.errorClass, undefined, `${meta.file}: ${JSON.stringify(outcome)}`)
  assert.ok(app.wire.length > 0, `${meta.file}: no exchange reached the app`)
  assert.ok(
    app.wire.every(line => !line.includes('__KOVO_MINT_')),
    `${meta.file}: an opaque mint handle leaked onto the wire unsubstituted`,
  )
  return outcome
}

// ---------------------------------------------------------------------------
// Static contract
// ---------------------------------------------------------------------------

describe('/opt/kovo-examples proof-script templates: static contract', () => {
  const metas = EXPECTED_SCRIPTS.map(parseExample)

  test('exactly the six oracle-family templates ship', () => {
    const scripts = readdirSync(EXAMPLES)
      .filter(f => f.endsWith('.js'))
      .sort()
    assert.deepEqual(scripts, EXPECTED_SCRIPTS)
    assert.deepEqual(Object.keys(RUNS).sort(), EXPECTED_SCRIPTS)
  })

  for (const meta of metas) {
    test(`${meta.file}: header matches the prove-dialects catalog and host oracles`, () => {
      const runs = RUNS[meta.file]!
      for (const run of runs) {
        const oracle = (run.oracle as string | undefined) ?? meta.oracle
        const mode = (run.mode as string | undefined) ?? meta.mode
        const dialects = DEFAULT_PROVE_DIALECTS_CATALOG.dialects.filter(
          d => d.oracle === oracle && d.mode === mode,
        )
        assert.ok(dialects.length > 0, `${meta.file}: no catalog dialect for ${oracle}/${mode}`)
        const mintKinds = new Set(dialects.flatMap(d => d.mintKinds))
        const code = meta.source.replace(/^\s*\/\/.*$/gm, '')
        const literalKinds = [...code.matchAll(/kovo\.mint\('([A-Za-z]+)'/g)].map(m => m[1]!)
        const argKind = (run.args as Record<string, unknown>).mintKind
        for (const kind of [...literalKinds, ...(typeof argKind === 'string' ? [argKind] : [])]) {
          assert.ok(
            mintKinds.has(kind as never),
            `${meta.file}: mint kind ${kind} not in ${oracle}/${mode}`,
          )
        }
      }
    })

    test(`${meta.file}: compiles as a sandbox body and reads only declared kovo.args`, () => {
      assert.doesNotThrow(() => new AsyncFunction('kovo', meta.source), meta.file)
      const destructured = /const \{([^}]+)\} = kovo\.args/.exec(meta.source)
      assert.ok(destructured, `${meta.file}: must destructure its parameters from kovo.args`)
      assert.deepEqual(
        destructured[1]!.split(',').map(s => s.trim()),
        meta.args,
        `${meta.file}: kovo.args destructuring must match the kovo:args header`,
      )
      for (const run of RUNS[meta.file]!) {
        assert.deepEqual(Object.keys(run.args as object).sort(), [...meta.args].sort())
      }
      const code = meta.source.replace(/^\s*\/\/.*$/gm, '')
      for (const banned of [
        /\brequire\(/,
        /\bimport\b/,
        /\bprocess\./,
        /\bglobalThis\b/,
        /\beval\(/,
        /\bfetch\(/,
      ]) {
        assert.ok(!banned.test(code), `${meta.file}: ${banned} is not available in the sandbox`)
      }
      assert.ok(!/__KOVO_MINT_/.test(meta.source), `${meta.file}: never hand-write mint handles`)
    })
  }

  test('Dockerfile ships the templates read-only on the rootfs', () => {
    const df = readFileSync(join(ROOT, 'worker', 'Dockerfile'), 'utf8')
    assert.match(df, /COPY examples\/ \/opt\/kovo-examples\//)
    assert.match(df, /chmod 0444 \/opt\/kovo-examples\/\*\.json \/opt\/kovo-examples\/\*\.js/)
    assert.match(df, /KOVO_EXAMPLES="\/opt\/kovo-examples"/)
  })
})

// ---------------------------------------------------------------------------
// Dynamic contract: 2-round CodingProveHost execution (vulnerable confirms, clean twin rejects)
// ---------------------------------------------------------------------------

describe('/opt/kovo-examples proof-script templates: 2-round CodingProveHost execution', () => {
  for (const file of EXPECTED_SCRIPTS) {
    const meta = parseExample(file)
    for (const [i, run] of RUNS[file]!.entries()) {
      const label = `${file}#${i} (${(run.oracle as string | undefined) ?? meta.oracle})`
      if (FAIL_CLOSED_UNROUTABLE.has(file)) {
        test(`${label}: runs cleanly, substitutes the sentinel, and fails closed on reflection`, async () => {
          const out = await runExample(meta, run, false)
          const kind = (run.args as { mintKind: string }).mintKind
          const prefix = kind === 'oobCanary' ? 'kovo_oob' : 'kovo_fs'
          assert.ok(
            app.wire.some(line => line.includes(prefix)),
            `${label}: sentinel never reached the wire`,
          )
          assert.equal(out.confirmed, false)
          assert.equal(out.round, 1)
          assert.equal(out.reasonCode, 'oracle_not_routable')
        })
        continue
      }
      test(`${label}: vulnerable variant confirms in both isolated rounds`, async () => {
        const out = await runExample(meta, run, false)
        assert.equal(out.confirmed, true, `${label}: ${JSON.stringify(out)}`)
        assert.equal(out.round, 2)
        assert.ok(out.receipt, `${label}: confirmed outcome must carry a 2-round receipt`)
      })
      test(`${label}: clean twin is rejected by the kernel (0 FP)`, async () => {
        const out = await runExample(meta, run, true)
        assert.equal(out.confirmed, false, `${label}: ${JSON.stringify(out)}`)
        assert.equal(out.round, 1)
        assert.equal(out.reasonCode, CLEAN_TWIN_REJECTION[file])
      })
    }
  }
})

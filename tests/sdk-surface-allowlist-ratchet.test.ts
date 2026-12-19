/**
 * check-sdk-surface-allowlist (CUTOVER-CLOSEOUT-GATES a): the closed-world `kovo.*` allowlist + shrink-only pending
 * ratchets. The real script is spawned over this checkout (passes) and over a fixture checkout whose `kovoApi` leaks an
 * unlisted key (fails, naming it); `evaluateSdkSurface` / `kovoApiKeysOf` / `pendingGrowth` pin each failure class.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { test } from 'node:test'
import { fileURLToPath } from 'node:url'
import ts from 'typescript-v6'
import {
  PENDING_V1_KOVO_MEMBERS,
  SDK_SURFACE_RATCHET,
  SDK_V2_ALLOWED_KOVO_MEMBERS,
  SDK_V2_REQUIRED_USERS_COLLECTION_MEMBERS,
  SDK_V2_REQUIRED_USER_MEMBERS,
  collectSdkSurfaces,
  evaluateSdkSurface,
  kovoApiKeysOf,
  pendingGrowth,
  pendingSetsOf,
  type SdkSurfaces,
} from '../scripts/check-sdk-surface-allowlist.ts'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const CLI = join(ROOT, 'scripts', 'check-sdk-surface-allowlist.ts')

const kovoKeys = new Set([...SDK_V2_ALLOWED_KOVO_MEMBERS, ...PENDING_V1_KOVO_MEMBERS])
const userKeys = new Set(
  SDK_V2_REQUIRED_USER_MEMBERS.filter(m => !SDK_SURFACE_RATCHET.pendingUser.includes(m)),
)
const usersKeys = new Set(
  SDK_V2_REQUIRED_USERS_COLLECTION_MEMBERS.filter(
    m => !SDK_SURFACE_RATCHET.pendingUsers.includes(m),
  ),
)
const clean = (): SdkSurfaces => ({
  kovoApi: new Set(kovoKeys),
  specMembers: new Set(kovoKeys),
  dtsKovoSandbox: new Set(kovoKeys),
  actorUser: new Set(userKeys),
  actorUsers: new Set(usersKeys),
  dtsUser: new Set(userKeys),
  dtsUsers: new Set(usersKeys),
  unresolved: [],
})
const kinds = (s: SdkSurfaces, r = SDK_SURFACE_RATCHET) => evaluateSdkSurface(s, r).map(v => v.kind)

test('this checkout passes: three kovo surfaces agree and every key is allowed or pending', async () => {
  const surfaces = await collectSdkSurfaces(ROOT)
  assert.deepEqual(evaluateSdkSurface(surfaces), [])
  assert.deepEqual([...surfaces.kovoApi].sort(), [...surfaces.specMembers].sort())
})

test('the real CLI passes over this checkout (with the --base shrink-only baseline)', () => {
  const r = spawnSync(process.execPath, [CLI, '--base', 'HEAD'], {
    cwd: ROOT,
    encoding: 'utf8',
    timeout: 30_000,
  })
  assert.equal(r.status, 0, r.stderr)
  assert.match(r.stdout, /PASS/)
})

test('(a) an unauthorized extra key on kovoApi fails as outside the allowlist and as a surface disagreement', () => {
  const s = clean()
  ;(s.kovoApi as Set<string>).add('adopt')
  assert.deepEqual(kinds(s), ['kovo_member_outside_allowlist', 'kovo_surface_disagreement'])
})

test('(b) a pending v1 key no surface exposes any more fails until it is deleted (shrink-only)', () => {
  const s = clean()
  for (const k of ['kovoApi', 'specMembers', 'dtsKovoSandbox'] as const)
    (s[k] as Set<string>).delete('chain')
  const v = evaluateSdkSurface(s)
  assert.deepEqual(
    v.map(x => x.kind),
    ['stale_pending_v1'],
  )
  assert.match(v[0]!.detail, /kovo\.chain/)
  const shrunk = {
    ...SDK_SURFACE_RATCHET,
    pendingV1: PENDING_V1_KOVO_MEMBERS.filter(k => k !== 'chain'),
  }
  assert.deepEqual(kinds(s, shrunk), [])
})

test('(c) a required SandboxUser member that is missing and not pending fails; an implemented pending one fails', () => {
  const s = clean()
  ;(s.actorUser as Set<string>).delete('fetch')
  const v = evaluateSdkSurface(s)
  assert.deepEqual(
    v.map(x => x.kind),
    ['missing_required_member'],
  )
  assert.match(v[0]!.detail, /'fetch' is missing from SandboxUser/)
  const done = clean()
  for (const k of ['actorUsers', 'dtsUsers'] as const) (done[k] as Set<string>).add('create')
  assert.deepEqual(kinds(done), ['stale_pending_v2'])
})

test('(d) a kovoApi key missing from the rendered kovo.d.ts KovoSandbox is a surface disagreement', () => {
  const s = clean()
  ;(s.dtsKovoSandbox as Set<string>).delete('diff')
  const v = evaluateSdkSurface(s)
  assert.deepEqual(
    v.map(x => x.kind),
    ['kovo_surface_disagreement'],
  )
  assert.match(v[0]!.detail, /kovo\.diff .* but not by kovo\.d\.ts interface KovoSandbox/)
})

test('pendingGrowth: a PENDING_* entry absent at --base is a pending_grew violation; shrinking is fine', () => {
  const base = { pendingV1: ['http', 'ws'], pendingUser: ['clone'], pendingUsers: ['create'] }
  assert.deepEqual(pendingGrowth(base, { ...base, pendingV1: ['http'] }), [])
  const grew = pendingGrowth(base, { ...base, pendingV1: ['http', 'ws', 'adopt'] })
  assert.deepEqual(
    grew.map(v => v.kind),
    ['pending_grew'],
  )
  assert.match(grew[0]!.detail, /PENDING_V1_KOVO_MEMBERS gained 'adopt'/)
})

test('pendingSetsOf reads the PENDING_* literals back from a copy of the check source', () => {
  const src = `export const PENDING_V1_KOVO_MEMBERS: readonly string[] = ['http']\n`
  assert.deepEqual(pendingSetsOf(src), { pendingV1: ['http'], pendingUser: [], pendingUsers: [] })
})

test('kovoApiKeysOf resolves Object.freeze, identifier spreads and imported callee returns; fails closed otherwise', () => {
  const dir = mkdtempSync(join(tmpdir(), 'sdk-allowlist-'))
  try {
    const files: Record<string, string> = {
      [join(dir, 'meta.ts')]:
        'export function metaOf(o: string) { return { origin: o, origins: [o] } }\n' +
        'export function stateOf(): { readonly state?: number } { return {} }\n',
    }
    const read = (p: string) => {
      const f = p.endsWith('.ts') ? p : `${p}.ts`
      return f in files ? ts.createSourceFile(f, files[f]!, ts.ScriptTarget.Latest, true) : null
    }
    const host = ts.createSourceFile(
      join(dir, 'host.ts'),
      "import { metaOf, stateOf } from './meta.ts'\nconst m = metaOf('x')\n" +
        'const kovoApi = Object.freeze({ round: 1, ...m, mint, ...stateOf() })\n',
      ts.ScriptTarget.Latest,
      true,
    )
    const unresolved: string[] = []
    assert.deepEqual([...kovoApiKeysOf(host, read, unresolved)].sort(), [
      'mint',
      'origin',
      'origins',
      'round',
      'state',
    ])
    assert.deepEqual(unresolved, [])
    const opaque = ts.createSourceFile(
      join(dir, 'h2.ts'),
      'const kovoApi = Object.freeze({ round: 1, ...makeAnything() })\n',
      ts.ScriptTarget.Latest,
      true,
    )
    const miss: string[] = []
    kovoApiKeysOf(opaque, read, miss)
    assert.equal(miss.length, 1)
    assert.match(miss[0]!, /cannot resolve spread callee 'makeAnything'/)
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
})

test('the real CLI fails over a fixture checkout whose kovoApi leaks an unlisted key', () => {
  const dir = mkdtempSync(join(tmpdir(), 'sdk-allowlist-cli-'))
  try {
    const prove = join(dir, 'src/server/verify/coding-prove')
    mkdirSync(prove, { recursive: true })
    const keys = [...kovoKeys]
    writeFileSync(
      join(prove, 'prove-host-sandbox.ts'),
      `const kovoApi = Object.freeze({ ${[...keys, 'adopt'].map(k => `${k}: 0`).join(', ')} })\n`,
    )
    const userMembers = [...userKeys].map(k => `  readonly ${k}: unknown`).join('\n')
    const usersMembers = [...usersKeys].map(k => `  readonly ${k}: unknown`).join('\n')
    const ifaces = `interface SandboxUser {\n${userMembers}\n}\ninterface KovoUsers {\n${usersMembers}\n}\n`
    writeFileSync(
      join(prove, 'prove-actor-surface.ts'),
      `export ${ifaces.replace('interface KovoUsers', 'export interface KovoUsers')}`,
    )
    writeFileSync(
      join(prove, 'sdk-surface-spec.ts'),
      `export const SDK_SURFACE_SPEC = { members: ${JSON.stringify(Object.fromEntries(keys.map(k => [k, {}])))} }\n`,
    )
    const dts =
      `interface KovoSandbox {\n${keys.map(k => `  readonly ${k}: unknown`).join('\n')}\n}\n` +
      ifaces.replace('interface SandboxUser', 'interface KovoUser')
    writeFileSync(
      join(prove, 'kovo-sdk-dts.ts'),
      `export const renderKovoSdkDts = () => ${JSON.stringify(dts)}\n`,
    )
    const r = spawnSync(process.execPath, [CLI, '--root', dir, '--json'], {
      encoding: 'utf8',
      timeout: 30_000,
    })
    assert.equal(r.status, 1, r.stderr)
    const { violations } = JSON.parse(r.stdout) as {
      violations: { kind: string; detail: string }[]
    }
    assert.deepEqual(
      violations.map(v => v.kind),
      ['kovo_member_outside_allowlist', 'kovo_surface_disagreement'],
    )
    assert.match(violations[0]!.detail, /kovo\.adopt/)
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
})

/**
 * The `--prove` TypeScript preflight check reuses its compiler host, declarations and previous program across
 * calls. Reuse is an optimization only: every script gets the verdict a preflight that never saw another script gives.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { checkProofTypeScript } from '../src/server/verify/coding-prove/prove-ts-check.ts'
import { proveTypeSurface } from '../src/server/verify/coding-prove/prove-type-surface.ts'
import { UNBOUND_PERSONAS } from '../src/server/verify/coding-prove/sdk-persona-ids.ts'

type Preflight = typeof import('../src/server/verify/coding-prove/prove-ts-check.ts')

const CLEAN = "const alice = kovo.user('alice');\nawait kovo.probe(() => alice.fetch('/a'));"
const SCRIPTS = {
  clean: CLEAN,
  /** The clean script changed by one member name: an SDK misuse. */
  misuse: CLEAN.replace('kovo.user(', 'kovo.userr('),
  missingArgument: 'await kovo.mint();',
  undefinedGlobal: 'setInterval(() => 1, 5);',
  warningOnly: 'const f = x => x;\nconst n: number = "s";\nconsole.log(f(n));',
  /** Declares names the other scripts read off the SDK and the realm: must not leak into a later program. */
  shadowing:
    'const kovo: any = {};\nfunction setInterval(f: unknown, n: number) {}\nsetInterval(kovo.userr, 1);',
  syntaxError: 'const = 1;',
} as const
type Name = keyof typeof SCRIPTS

/** The verdict of a module instance that has compiled nothing else (the URL query makes Node evaluate it anew). */
async function freshVerdict(name: Name): Promise<ReturnType<Preflight['checkProofTypeScript']>> {
  const url = new URL('../src/server/verify/coding-prove/prove-ts-check.ts', import.meta.url)
  url.searchParams.set('fresh', name)
  const mod = (await import(url.href)) as Preflight
  assert.notEqual(mod.checkProofTypeScript, checkProofTypeScript)
  return mod.checkProofTypeScript(SCRIPTS[name], 'body', UNBOUND_PERSONAS, proveTypeSurface())
}

test('a reused preflight gives every script its fresh verdict, also after it changes and changes back', async () => {
  const names = Object.keys(SCRIPTS) as Name[]
  const fresh = new Map<Name, unknown>()
  for (const n of names) fresh.set(n, await freshVerdict(n))
  // Non-vacuity: the set holds admitted, warned and refused scripts.
  const ok = (n: Name) => (fresh.get(n) as { ok: boolean }).ok
  assert.deepEqual(names.filter(ok), ['clean', 'warningOnly', 'shadowing', 'syntaxError'])

  const changedAndBack: readonly Name[] = ['clean', 'misuse', 'clean', 'clean']
  // Then every ordered pair, so each script is checked right after each other one.
  const pairs = names.flatMap(a => names.flatMap(b => [a, b]))
  for (const [i, n] of [...changedAndBack, ...pairs].entries())
    assert.deepEqual(
      checkProofTypeScript(SCRIPTS[n], 'body', UNBOUND_PERSONAS, proveTypeSurface()),
      fresh.get(n),
      `call ${i}: ${n}`,
    )
})

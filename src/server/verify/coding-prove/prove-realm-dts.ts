/**
 * The realm-exact TypeScript declaration of the proof sandbox's globals (`layer: verify`), read by the static preflight
 * (`prove-ts-preflight.ts`) in place of `lib.dom.d.ts`. Nothing here is a hand-kept list: the global names are read off a
 * realm `buildProveSandboxGlobals` really opens, and the declaration is `lib.dom.d.ts` with
 *   - every type (`interface` / `type`) kept, so DOM-typed values (`Document`, `HTMLFormElement`, ...) still check;
 *   - every VALUE (`declare var` / `function` / `namespace`) the realm does not expose dropped (`setTimeout`,
 *     `AbortController`, `document`, `window`: a V8 `ReferenceError` at run time);
 *   - a realm global no declaration file names (`Buffer`, a newer V8 intrinsic) declared `any`.
 */
import { Script } from 'node:vm'
import type ts from 'typescript-v6'
import { compiler } from './ts-compiler.ts'
import { liveHostRuntime } from '../../core/fx/host-runtime.ts'
import { buildProveSandboxGlobals } from './prove-sandbox-api.ts'
import { ProveRoundClock } from './prove-realm-microtasks.ts'

const REALM_NAMES = new Script('Object.getOwnPropertyNames(globalThis)', {
  filename: 'kovo-realm-global-names.js',
})

/** Every global name of a freshly opened proof realm (its V8 intrinsics included). */
function realmGlobalNames(): ReadonlySet<string> {
  const realm = buildProveSandboxGlobals({}, {}, new ProveRoundClock(liveHostRuntime), {
    afterEach: () => undefined,
  })
  return new Set(Array.from(REALM_NAMES.runInContext(realm) as ArrayLike<string>))
}

/** The global value names one top-level statement declares (`[]`: a type-only statement). */
function valueNamesOf(st: ts.Statement): readonly string[] {
  const ts = compiler()
  if (ts.isVariableStatement(st))
    return st.declarationList.declarations.flatMap(d =>
      ts.isIdentifier(d.name) ? [d.name.text] : [],
    )
  if (ts.isFunctionDeclaration(st) || ts.isClassDeclaration(st))
    return st.name ? [st.name.text] : []
  if (!ts.isModuleDeclaration(st)) return []
  if ((st.flags & ts.NodeFlags.GlobalAugmentation) === 0)
    return ts.isIdentifier(st.name) ? [st.name.text] : []
  return st.body !== undefined && ts.isModuleBlock(st.body)
    ? st.body.statements.flatMap(valueNamesOf)
    : []
}

/** Every value name `root` and the lib files it references (`/// <reference lib="..." />`) declare. */
function libValueNames(root: string, libFile: (name: string) => ts.SourceFile): Set<string> {
  const names = new Set<string>()
  const seen = new Set<string>()
  const pending = [root]
  for (let name = pending.pop(); name !== undefined; name = pending.pop()) {
    if (seen.has(name)) continue
    seen.add(name)
    const sf = libFile(name)
    for (const st of sf.statements) for (const n of valueNamesOf(st)) names.add(n)
    for (const ref of sf.libReferenceDirectives) pending.push(`lib.${ref.fileName}.d.ts`)
  }
  return names
}

/**
 * Render the realm declaration beside the ECMAScript lib `esLib` and the SDK declaration `sdk` (both loaded on their
 * own): exactly the realm's global names resolve as values. `libFile` reads one bundled TypeScript lib file.
 */
export function renderProveRealmDts(
  esLib: string,
  sdk: ts.SourceFile,
  libFile: (name: string) => ts.SourceFile,
): string {
  const realm = realmGlobalNames()
  const dom = libFile('lib.dom.d.ts')
  const declared = libValueNames(esLib, libFile)
  for (const n of sdk.statements.flatMap(valueNamesOf)) declared.add(n)
  const kept: string[] = []
  for (const st of dom.statements) {
    const names = valueNamesOf(st)
    if (!names.every(n => realm.has(n))) continue
    for (const n of names) declared.add(n)
    kept.push(st.getFullText(dom))
  }
  // The checker defines these two itself: no declaration may name them.
  declared.add('undefined').add('globalThis')
  const undeclared = [...realm].filter(n => !declared.has(n))
  return [...kept, ...undeclared.map(n => `declare var ${n}: any;`)].join('\n')
}

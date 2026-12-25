/** Parse one `kovo-run` argv that must be a well-formed command of `kind` (narrowed), else fail with the usage error. */
import assert from 'node:assert/strict'
import {
  parseKovoRunCommand,
  type KovoRunCommand,
} from '../../src/server/engine/coding-swarm/kovo-run-render.ts'

export function kovoRunCommandOf<K extends KovoRunCommand['kind']>(
  kind: K,
  argv: readonly string[],
): Extract<KovoRunCommand, { readonly kind: K }> {
  const parsed = parseKovoRunCommand(argv)
  assert.ok(typeof parsed === 'object', `${argv.join(' ')}: ${String(parsed)}`)
  assert.equal(parsed.kind, kind, argv.join(' '))
  return parsed as Extract<KovoRunCommand, { readonly kind: K }>
}

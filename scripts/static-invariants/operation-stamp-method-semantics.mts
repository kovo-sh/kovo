/**
 * C42-W1-09 one canonical method table, static half of `tests/operation-stamp-method-semantics.test.ts` (the table
 * semantics and the `OperationStamp` pins stay runtime tests there): kernel oracles and protocol codecs carry no
 * private `READ_METHODS` / `SAFE_READ_METHODS` copy of the read-method table; `core/http/method-semantics.ts` is the
 * one table.
 */
import type { RepoInvariant } from '../check-repo-invariants.mts'

const FILES = [
  'src/server/oracle-invariants.ts',
  'src/server/kernel/wire-leaves.ts',
  'src/server/kernel/oracles/flow-canary.ts',
  'src/server/kernel/support/share-grant-visibility.ts',
  'src/server/kernel/oracles/effect-typing.ts',
  'src/server/kernel/oracles/header-contract.ts',
  'src/server/proof-kernel/publicness.ts',
  'src/server/protocol/codecs/rest.ts',
] as const
const TABLE_COPY =
  /new Set\(\[\s*'GET',\s*'HEAD'(?:,\s*'OPTIONS')?\s*\]\)|\(\?:GET\|HEAD\|OPTIONS\)\$/

const CLEAN_FILES = Object.fromEntries(
  FILES.map(f => [f, "import { isSafeMethod } from '../core/http/method-semantics.ts'\n"]),
)

export const invariant: RepoInvariant = {
  id: 'operation-stamp-method-semantics',
  description: 'kernel oracles and codecs carry no private read-method table copy',
  check(ctx) {
    return FILES.filter(f => TABLE_COPY.test(ctx.read(f))).map(
      f => `${f} re-types the read-method table (use core/http/method-semantics.ts)`,
    )
  },
  fixtures: {
    clean: CLEAN_FILES,
    violating: {
      ...CLEAN_FILES,
      [FILES[2]]: "const READ_METHODS = new Set(['GET', 'HEAD', 'OPTIONS'])\n",
      [FILES[7]]: 'const SAFE = /^(?:GET|HEAD|OPTIONS)$/\n',
    },
  },
}

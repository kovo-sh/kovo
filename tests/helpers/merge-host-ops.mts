/**
 * Every operation that needs an npm package, asked for the way the merge host's scripts ask. Run as a child:
 *   node merge-host-ops.mts <host checkout> <node checkout | none> <base sha> <head sha> <k>/<n>
 * (`<k>/<n>`: every n-th operation, so a caller can run them side by side).
 * It loads the scripts of `<host checkout>` and prints one JSON object: operation -> its answer. The pool scheduler is
 * replaced at its process edge: `remote-exec` runs the command in `<node checkout>`; `none` = every node is busy.
 */
import { spawnSync } from 'node:child_process'
import { join } from 'node:path'
import { pathToFileURL } from 'node:url'

const [host = '', node = '', base = '', head = '', shard = '0/1'] = process.argv.slice(2)
const [k, n] = shard.split('/').map(Number) as [number, number]
const load = async <T,>(file: string): Promise<T> =>
  (await import(pathToFileURL(join(host, 'scripts', file)).href)) as T
const flag = (args: readonly string[], name: string) => args[args.indexOf(name) + 1] ?? ''

let clock = 0
const { poolOpPorts } =
  await load<typeof import('../../scripts/lib/pool-op.mts')>('lib/pool-op.mts')
const ports = {
  ...poolOpPorts(process.env),
  say: () => {},
  clock: { ...poolOpPorts().clock, now: () => clock, sleep: (ms: number) => void (clock += ms) },
  scheduler: (args: readonly string[]) => {
    const answer = (stdout: object, status = 0, stderr = '') => ({
      status,
      stdout: JSON.stringify(stdout),
      stderr,
    })
    if (args[0] === 'pick')
      return answer(
        node === 'none'
          ? { action: 'wait', reason: 'pool_saturated' }
          : { action: 'place', node: 'n1', host: 'n1' },
      )
    if (args[0] !== 'remote-exec') return answer({})
    const git = (...a: string[]) => spawnSync('git', ['-C', node, ...a], { encoding: 'utf8' })
    // The clones read the host's objects; a commit of any other repository has to be shipped.
    for (const [i, ref] of args.entries())
      if (args[i - 1] === '--extra-ref' && git('cat-file', '-e', ref).status !== 0) {
        const shipped = git('fetch', '-q', flag(args, '--repo'), ref)
        if (shipped.status !== 0) return answer({}, 1, shipped.stderr)
      }
    const at = git('rev-parse', 'HEAD')
    if (at.stdout.trim() !== flag(args, '--base-ref')) return answer({}, 1, 'the node is elsewhere')
    const r = spawnSync('sh', ['-c', flag(args, '--cmd')], {
      cwd: node,
      env: { ...process.env, KOVO_POOL_REMOTE: '1' },
      encoding: 'utf8',
      maxBuffer: 64 << 20,
    })
    return answer({}, r.status ?? 1, `${r.stderr}${r.stdout}`) // --json routes the command's stdout to stderr
  },
}

const answers: Record<string, unknown> = {}
let asked = 0
const op = async (name: string, ask: () => unknown): Promise<void> => {
  if (asked++ % n !== k) return
  try {
    answers[name] = await ask()
  } catch (err) {
    answers[name] = { threw: (err as Error).name, message: (err as Error).message }
  }
}
const KERNEL = 'src/server/kernel/oracle.ts'
const lease = ['src/server/engine/a.ts', 'src/server/engine/new.ts']

await op('test-reach', async () => {
  const m = await load<typeof import('../../scripts/lib/merge-batch-flake-attribution.mts')>(
    'lib/merge-batch-flake-attribution.mts',
  )
  const r = m.testReachIn(host, ports)([['src/server/engine/a.ts'], [KERNEL]])
  return r.kind === 'reached' ? r.reaches.map(x => (x.kind === 'closure' ? [...x.tests] : x)) : r
})
await op('kernel-tests', async () => {
  const m = await load<typeof import('../../scripts/lib/kernel-branch-flake-retry.mts')>(
    'lib/kernel-branch-flake-retry.mts',
  )
  const r = m.kernelFlakeRetryIo(host, ports).kernelTests(['tests/a.test.ts', 'tests/k.test.ts'])
  return r.kind === 'answered' ? [...r.value] : r
})
const stale = await load<typeof import('../../scripts/lib/kernel-review-staleness.mts')>(
  'lib/kernel-review-staleness.mts',
)
await op('kernel-behaviour', () =>
  stale.behaviouralKernelFiles({ repoRoot: host, base, head }, [KERNEL], ports),
)
await op('kernel-stale', () =>
  stale.staleKernelImports(
    { repoRoot: host, base: head, reviewedMain: base, head: 'side', kernel: new Set([KERNEL]) },
    ports,
  ),
)
await op('kernel-packet', async () => {
  const m = await load<typeof import('../../scripts/lib/kernel-review-packet-ask.mts')>(
    'lib/kernel-review-packet-ask.mts',
  )
  const p = m.kernelReviewPacket({ repoRoot: host, base, head: 'side' }, [KERNEL], ports)
  return { ...p, elapsedMs: 0 }
})
await op('repro-gate', async () => {
  const m = await load<typeof import('../../scripts/lib/kernel-review-repro-gate-cli.mts')>(
    'lib/kernel-review-repro-gate-cli.mts',
  )
  const reproScript =
    `const { confirms } = await import(process.argv[2] + '/src/server/kernel/added.ts')\n` +
    'console.log(JSON.stringify({ confirmed: confirms(200) }))\n'
  const file = 'src/server/kernel/added.ts'
  const claim = { file, line: 2, summary: 'confirms', classification: 'new_oracle_fp', reproScript }
  const req = { approved: false, findings: [claim], worktree: host, base }
  const logDir = join(process.env.TMPDIR ?? '/tmp', 'repros')
  return m.gateSessionFindings({ ...req, logDir }, { env: process.env, spawnSync }, ports)
})
await op('turn0', async () => {
  const facts =
    await load<typeof import('../../scripts/lib/symbol-facts.mts')>('lib/symbol-facts.mts')
  const m = await load<typeof import('../../scripts/lib/repo-symbol-neighborhood.mts')>(
    'lib/repo-symbol-neighborhood.mts',
  )
  const at = { repoDir: host, cacheDir: join(process.env.KOVO_CACHE_DIR ?? '', 'maps') }
  const r = m.formatTurn0SymbolNeighborhood({
    lease,
    symbols: facts.turn0Symbols(at, () => [], ports),
  })
  return r.kind === 'rendered' ? r.markdown : r
})
await op('lease-caller-gap', async () => {
  const m = await load<typeof import('../../scripts/lib/brief-lease-caller-gap-ask.mts')>(
    'lib/brief-lease-caller-gap-ask.mts',
  )
  const manifest = { must_not_exist: [{ kind: 'file', path: 'src/server/engine/a.ts' }] }
  const briefText = `## Deliverable Check\n\n\`\`\`json\n${JSON.stringify(manifest)}\n\`\`\`\n`
  return m.askLeaseCallerGaps(host, { briefText, lease }, ports)
})
await op('requires', async () => {
  const m = await load<typeof import('../../scripts/lib/dispatch-requires-preflight.mts')>(
    'lib/dispatch-requires-preflight.mts',
  )
  const rules = ['a', 'ghost'].map(name => ({ kind: 'export' as const, file: lease[0]!, name }))
  return m.checkRequiresAtBase(rules, { repoRoot: host, baseSha: base }, ports)
})
await op('bl-debt', async () => {
  const m = await load<typeof import('../../scripts/lib/bl-debt-ask.mts')>('lib/bl-debt-ask.mts')
  return m.askBlDebt(host, join(host, 'src/server'), ports)
})
await op('adt-debt', async () => {
  const m = await load<typeof import('../../scripts/lib/adt-debt-ask.mts')>('lib/adt-debt-ask.mts')
  return m.askAdtDebtHotspots(host, 2, ports)
})
await op('signoff-digest', async () => {
  const m = await load<typeof import('../../scripts/lib/signoff-audit-digest-ask.mts')>(
    'lib/signoff-audit-digest-ask.mts',
  )
  return m.askSignoffFacts(host, { base, head }, ports)
})
await op('file-kinds', async () => {
  const m =
    await load<typeof import('../../scripts/lib/file-kinds-ask.mts')>('lib/file-kinds-ask.mts')
  const r = m.askFileKinds(host, ['src/table.ts', lease[0]!], ports)
  return r.kind === 'answered' ? r.value : r
})
await op('stale-sweep', async () => {
  const { readRepo } = await load<typeof import('../../scripts/lib/stale-sweep-sources.mts')>(
    'lib/stale-sweep-sources.mts',
  )
  const { findCallers } = await load<typeof import('../../scripts/lib/stale-sweep-callers.mts')>(
    'lib/stale-sweep-callers.mts',
  )
  const { readSyntax } = await load<typeof import('../../scripts/lib/stale-sweep-syntax.mts')>(
    'lib/stale-sweep-syntax.mts',
  )
  const repo = readRepo(join(host, '../swept'))
  const syntax = readSyntax([repo], ports)
  const facts = findCallers([repo], [], syntax).get(repo.name)!
  return [...facts].map(([path, f]) => ({ path, ...f, at: syntax(repo, path).beaconLine }))
})
process.stdout.write(JSON.stringify(answers))

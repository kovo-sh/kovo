/**
 * Brief oracle routing (rung 1, hermetic, `$0`): the `[finder]` brief points at the live `kovo-run --help` catalog for
 * its `--oracle` ids, and the `[prover]` brief asks for the two-persona differential on AuthZ leads only; any other lead
 * that names an oracle starts from that oracle's own contract. No oracle id is copied into either brief.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { test } from 'node:test'

import {
  isZeroEgressKovoRun,
  parseKovoRunCommand,
  renderKovoRunHelp,
} from '../src/server/engine/coding-swarm/kovo-run-render.ts'
import { renderWorkerModeLine } from '../src/server/engine/coding-swarm/worker-mode.ts'
import { ORACLE_SPEC_REGISTRY } from '../src/server/verify/coding-prove/oracle-spec-registry.ts'

const FINDER = renderWorkerModeLine('finder')
const PROVER = renderWorkerModeLine('prover')
const HELP = '`kovo-run --help`'
const DRY_RUN = '`kovo-run --oracle <id> --dry-run`'
const ORACLE_IDS = ORACLE_SPEC_REGISTRY.map(s => s.canonicalName)

/** The argv of the one `` `kovo-run ...` `` command `quoted`, with `<id>` filled in. */
const argvOf = (quoted: string, oracle: string): string[] =>
  quoted.replaceAll('`', '').replace('<id>', oracle).split(' ').slice(1)

test('the finder brief names the oracle catalog command and gains no proving duty', () => {
  assert.ok(FINDER.includes(`${HELP} lists the valid --oracle ids.`))
  assert.deepEqual(FINDER.match(/`?kovo-run[^`]*`?/g), [HELP])
  assert.doesNotMatch(FINDER, /kovo\.prove|differential|acquit|dry-run|variant_input|two-persona/)
  assert.match(FINDER, /you owe no proof/)
})

test('the prover brief scopes the two-persona differential to AuthZ leads', () => {
  const stepB = PROVER.slice(PROVER.indexOf('Step B,'))
  assert.match(
    stepB,
    /^Step B, live proof: first write one minimal two-persona control-vs-variant differential when the lead is AuthZ,/,
  )
  const oracleRoute = stepB.indexOf(
    `When the lead is not AuthZ and names an oracle, run ${DRY_RUN} first`,
  )
  const noOracle = stepB.indexOf('When it is not AuthZ and names no oracle, keep the shape:')
  assert.ok(oracleRoute > 0, 'a non-AuthZ lead with an oracle starts from its contract')
  assert.ok(noOracle > oracleRoute, 'a non-AuthZ lead with no oracle keeps the shape')
  assert.match(stepB.slice(noOracle), /control sends the benign input, probe the variant_input/)
})

test('both routed commands parse and send zero requests, for every routable oracle', () => {
  const help = argvOf(HELP, '')
  assert.deepEqual(parseKovoRunCommand(help), { kind: 'help' })
  assert.equal(isZeroEgressKovoRun(help), true)
  const routes = ORACLE_SPEC_REGISTRY.filter(s => s.kind === 'route')
  assert.ok(routes.length > 0)
  for (const { canonicalName } of routes) {
    const argv = argvOf(DRY_RUN, canonicalName)
    const parsed = parseKovoRunCommand(argv)
    assert.ok(typeof parsed !== 'string' && parsed.kind === 'prove', String(parsed))
    assert.equal(parsed.oracle, canonicalName)
    assert.equal(parsed.dryRun, true)
    assert.equal(isZeroEgressKovoRun(argv), true)
  }
})

test('the help lists every registered oracle, and the briefs copy none of them', () => {
  const words = (text: string): Set<string> => new Set(text.split(/[^\w.-]+/))
  const help = words(renderKovoRunHelp())
  for (const id of ORACLE_IDS) assert.ok(help.has(id), `${id} is missing from kovo-run --help`)
  const source = readFileSync(
    new URL('../src/server/engine/coding-swarm/worker-mode.ts', import.meta.url),
    'utf8',
  )
  const sourceWords = words(source)
  for (const id of ORACLE_IDS) assert.equal(sourceWords.has(id), false, `hardcoded oracle ${id}`)
  assert.doesNotMatch(
    source,
    /\b(express|fastify|nestjs|next\.?js|django|flask|rails|laravel|spring|graphql|trpc)\b/i,
  )
})

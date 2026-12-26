#!/usr/bin/env node
/**
 * Replay recall contract cells (`tests/sim/recall-contracts.ts`) at $0 LLM:
 *
 *   node scripts/sim-recall-contracts.mts --scenario swarm --seed 41
 *   node scripts/sim-recall-contracts.mts --lane loopback --twin hardened --seed 1
 *
 * Each `--scenario` (default: all of the lane's) runs on each `--twin` (default: both) under each `--seed` (repeatable,
 * default 1). `--json` prints one outcome per line. Exits 1 when a cell broke its rule.
 */
import { parseArgs } from 'node:util'
import { LANES, runCell } from '../tests/sim/recall-contracts.ts'
import type { TwinMode } from '../tests/sim/sim-loopback-edge.ts'

const { values } = parseArgs({
  options: {
    lane: { type: 'string', default: 'virtual' },
    scenario: { type: 'string', multiple: true },
    twin: { type: 'string', multiple: true, default: ['vulnerable', 'hardened'] },
    seed: { type: 'string', multiple: true, default: ['1'] },
    json: { type: 'boolean', default: false },
  },
})

function choose<T extends string>(flag: string, given: string, known: readonly T[]): T {
  const found = known.find(k => k === given)
  if (found === undefined) throw new Error(`--${flag} ${given}: expected ${known.join(' | ')}`)
  return found
}

const lane = choose('lane', values.lane, ['virtual', 'loopback'])
const scenarios = (values.scenario ?? LANES[lane]).map(s => choose('scenario', s, LANES[lane]))
const twins = values.twin.map(t => choose<TwinMode>('twin', t, ['vulnerable', 'hardened']))
const seeds = values.seed.map(text => {
  const seed = Number(text)
  if (!Number.isSafeInteger(seed) || seed < 0)
    throw new Error(`--seed ${text}: expected an integer`)
  return seed
})

let [cells, broken, falsePositives] = [0, 0, 0]
// One at a time: a virtual cell owns the process's `Date.now` and `Math.random`.
for (const seed of seeds)
  for (const scenario of scenarios)
    for (const twin of twins) {
      const cell = await runCell(lane, { scenario, twin, seed })
      cells += 1
      if (cell.failure !== null) broken += 1
      if (twin === 'hardened') falsePositives += cell.confirmed.length
      if (values.json) console.log(JSON.stringify(cell))
      else if (cell.failure !== null)
        console.log(
          `FAIL ${lane} ${scenario} ${twin} --seed ${seed} trips=[${cell.trips}]: ${cell.failure}`,
        )
    }
if (!values.json)
  console.log(
    `${broken === 0 ? 'PASS' : 'FAIL'} ${lane}(${seeds.length} seeds, ${cells} cells): ` +
      `${broken} broken, ${falsePositives} clean-twin FPs ($0.00 LLM)`,
  )
process.exitCode = broken === 0 ? 0 : 1

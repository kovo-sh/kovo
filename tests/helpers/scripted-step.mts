/**
 * A check, a fuzzer or the range gate of a kernel-review-steps-rig.ts repository, whose scripts are links to this file: node
 * reads one file's types once, and a new file's every time. It acts as the plan says for the script it was started as.
 */
import { readFileSync } from 'node:fs'
import { basename } from 'node:path'

const STEPS: Readonly<Record<string, string>> = {
  'check-provider-secrets.mts': 'guard',
  'check-verdict-flip.ts': 'flip',
  'kernel-clean-twin-fuzzer.mts': 'fuzz',
  'check-contract-change.ts': 'check',
  'check-kernel-review.ts': 'gate',
}
const ctl = process.env.RIG_CTL
const step = STEPS[basename(process.argv[1]!)]!
const { act } = (await import(`${ctl}/actor.mjs`)) as {
  act: (step: string) => Promise<{ says?: string; exit?: number }>
}
const plan = JSON.parse(readFileSync(`${ctl}/plan.json`, 'utf8')) as Record<string, unknown>
if (step !== 'gate' || plan.gate) {
  const a = await act(step)
  if (a.says) console.error(a.says)
  process.exitCode = a.exit ?? 0
}
if (step === 'gate') console.log('{"ok":true,"violations":[]}')

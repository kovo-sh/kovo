/**
 * The Proof-GT bundle line of `scripts/parallel-pulse.sh`: `node scripts/lib/pulse-proof-gt-bundle.mts` prints one
 * `proof_gt_bundle:` line (digest, whether it is an immutable synced bundle, age of the oldest `recordedAt`) for this
 * host's `latest.jsonl.gz`. Exit 0 ready / absent, 1 broken.
 */
import { homedir } from 'node:os'
import { join } from 'node:path'
import { PROOF_GT_CASSETTES_ENV, PROOF_GT_CASSETTES_REL } from './kovo-paths.mts'
import { pinProofGtBundle } from './proof-gt-bundle-pin.mts'
import { bundleProvenance, staleness } from './proof-gt-bundle-provenance.mts'
import { ProofGtCassetteError, streamProofGtCassetteRecords } from './proof-gt-cassette-stream.mts'

/** Hours since the oldest `recordedAt` stamp, or null when any record carries none (undatable). */
async function bundleAgeHours(path: string): Promise<number | null> {
  const rows: Parameters<typeof bundleProvenance>[0][number][] = []
  for await (const record of streamProofGtCassetteRecords(path)) {
    const row = JSON.parse(Buffer.from(record.bytes).toString('utf8')) as { recordedAt?: unknown }
    const atMs = typeof row.recordedAt === 'string' ? Date.parse(row.recordedAt) : NaN
    rows.push({
      guardianSha: null,
      foundrySha: null,
      cohort: null,
      recorded: Number.isNaN(atMs) ? { kind: 'unknown' } : { kind: 'stamped', atMs },
    })
  }
  return staleness(bundleProvenance(rows), Date.now(), Infinity).ageHours
}

async function main(): Promise<number> {
  const dir = process.env[PROOF_GT_CASSETTES_ENV]?.trim() || join(homedir(), PROOF_GT_CASSETTES_REL)
  const pin = pinProofGtBundle(join(dir, 'latest.jsonl.gz'))
  const say = (text: string) => void process.stdout.write(`proof_gt_bundle: ${text}\n`)
  switch (pin.kind) {
    case 'absent':
      say('absent')
      return 0
    case 'broken':
      say(`BROKEN ${pin.detail} (re-run scripts/sync-proof-gt-cassettes.sh)`)
      return 1
    case 'ready': {
      let age: number | null
      try {
        age = await bundleAgeHours(pin.path)
      } catch (err) {
        if (!(err instanceof ProofGtCassetteError || err instanceof SyntaxError)) throw err
        say(`BROKEN ${pin.path}: undecodable (${err.name})`)
        return 1
      }
      say(
        `bundle_sha=${pin.sha256.slice(0, 16)} immutable=${pin.immutable ? 1 : 0} age_hours=${age ?? 'unknown'}`,
      )
      return 0
    }
    default: {
      const never: never = pin
      throw new Error(`unknown proof-gt bundle pin ${JSON.stringify(never)}`)
    }
  }
}

process.exitCode = await main()

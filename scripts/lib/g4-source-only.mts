/**
 * SYNTHETIC capsules of a G4 item whose wire shows a success status and nothing more: the only sealed lead a source-only
 * review starts from (`unified-intake.ts`). The recorded probe keeps its request, actor and status; its body, every other
 * exchange and every claim over them are dropped.
 */
import type { KernelInputSnapshotV1 } from '../../src/server/verify/replay/kernel-input-snapshot.ts'

export function servedOnlyCapsule(s: KernelInputSnapshotV1): KernelInputSnapshotV1 {
  const probe = s.facts.find(f => f.exchangeId === s.claims.probe)
  if (probe === undefined) throw new Error('capsule names no probe fact')
  const { responseBody: _body, responseJson: _json, ...bare } = probe
  return {
    ...s,
    facts: [{ ...bare, status: 200 }],
    claims: {
      probe: s.claims.probe,
      anchor: null,
      anonControls: [],
      controls: [],
      transcript: null,
    },
  }
}

/**
 * Where a round's file marker is, checked by `tsc` only (type-only; never executed). If a dial that does not say where its
 * copy keeps the markers, or a path of the lab, fits again, its `@ts-expect-error` goes unused (TS2578).
 */
import type {
  CopyDial,
  ForkHopDial,
} from '../../src/server/verify/coding-prove/prove-fork-round-ledger.ts'
import type {
  markerOnHost,
  MarkerPlace,
  RoundMarkerSite,
} from '../../src/server/verify/coding-prove/prove-fork-sentinel.ts'
import type { ProveForkUniverse } from '../../src/server/verify/coding-prove/prove-host-ports.ts'
import type { On } from '../../src/server/verify/coding-prove/prove-round-universe-machine.ts'

declare const hop: ForkHopDial
declare const fsSentinel: ProveForkUniverse['fsSentinel']
declare const peers: ProveForkUniverse['oobPeers']
declare const events: typeof On
declare const place: MarkerPlace
declare const find: typeof markerOnHost
declare const labDir: string

const dial: CopyDial = { ...hop, fsSentinel }
// @ts-expect-error the dial of a copy says where that copy keeps its markers
const bare: CopyDial = { ...hop }
void bare

void events.ScopeDialed({ dial, peers })
// @ts-expect-error a plain dial does not say it
void events.ScopeDialed({ dial: hop, peers })
void events.ExploreForkInstalled({ dial, peers })
// @ts-expect-error nor for an explore round
void events.ExploreForkInstalled({ dial: hop, peers })

const copy: RoundMarkerSite = { kind: 'copy', forkId: 'fork-1', site: fsSentinel }
// @ts-expect-error a copy is always named
const unnamed: RoundMarkerSite = { kind: 'copy', site: fsSentinel }
void unnamed

void find(place, copy)
// @ts-expect-error a path of the lab says nothing of the world the round is on
void find(place, labDir)

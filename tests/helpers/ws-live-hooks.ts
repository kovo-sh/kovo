/**
 * The one canonical test factory for the broker WS live hooks (`broker-ws-session.ts` `WsLiveHooks`) a test hands
 * `defaultWsTransport` directly (no broker): the gate admits every hop at once and counts releases; the timeline
 * keeps the frames it saw in record order.
 */
import type { WsLiveHooks } from '../../src/server/boundary/transport/broker-ws-session.ts'
import type { WsWireFrame } from '../../src/server/boundary/transport/transport-websocket.ts'

export interface RecordingWsLiveHooks {
  readonly live: WsLiveHooks
  readonly frames: WsWireFrame[]
  readonly counts: {
    upgradeReleases: number
    frameEntries: number
    frameReleases: number
    upgrades: number
  }
}

export function recordingWsLiveHooks(): RecordingWsLiveHooks {
  const frames: WsWireFrame[] = []
  const counts = { upgradeReleases: 0, frameEntries: 0, frameReleases: 0, upgrades: 0 }
  return {
    frames,
    counts,
    live: {
      gate: {
        releaseUpgrade: () => void (counts.upgradeReleases += 1),
        enterFrame: async () => {
          counts.frameEntries += 1
          let released = false
          return {
            release: () => {
              if (released) return
              released = true
              counts.frameReleases += 1
            },
          }
        },
      },
      timeline: {
        upgraded: () => void (counts.upgrades += 1),
        frame: frame => void frames.push(frame),
      },
      reply: null,
    },
  }
}

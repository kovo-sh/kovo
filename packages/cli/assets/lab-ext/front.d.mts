export interface FrontConfig {
  readonly dir: string
  readonly bind: string
  readonly pipes: ReadonlyArray<{ readonly socket: string; readonly port: number }>
  readonly tls: {
    readonly port: number
    readonly cert: string
    readonly key: string
    readonly socket: string
  } | null
  readonly missing: 'wait' | 'refuse'
}
export interface Front {
  readonly ports: readonly number[]
  readonly tlsPort: number | null
  close(): Promise<void>
}
export const FRONT_CONFIG_ENV: string
export function startLabExtFront(config: FrontConfig): Promise<Front>

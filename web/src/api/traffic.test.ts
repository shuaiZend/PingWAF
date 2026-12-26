import { readFileSync } from 'node:fs'
import { resolve } from 'node:path'
import { describe, expect, it } from 'vitest'

const read = (path: string) => readFileSync(resolve(process.cwd(), path), 'utf8')

/**
 * Issue #169: the traffic page's initial window is 1h. A first load over the
 * old 24h default asks the control plane for a full day of aggregates, which
 * is unfriendly to small deployments. The selector still offers every range.
 */
describe('traffic page default range', () => {
  const trafficApi = read('src/api/traffic.ts')
  const trafficPage = read('src/pages/sites/TrafficPage.tsx')

  it('declares 1h as the default range', () => {
    expect(trafficApi).toContain(
      "export const DEFAULT_TRAFFIC_RANGE: TrafficRange = '1h'",
    )
    expect(trafficApi).toContain(
      'overview: (siteId?: string, range: TrafficRange = DEFAULT_TRAFFIC_RANGE) =>',
    )
    expect(trafficApi).toContain('range: TrafficRange = DEFAULT_TRAFFIC_RANGE,')
  })

  it('initialises TrafficPanels from that constant', () => {
    expect(trafficPage).toContain(
      'useState<TrafficRange>(DEFAULT_TRAFFIC_RANGE)',
    )
    expect(trafficPage).not.toContain("useState<TrafficRange>('24h')")
  })
})

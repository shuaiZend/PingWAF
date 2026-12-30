import { readFileSync } from 'node:fs'
import { resolve } from 'node:path'
import { describe, expect, it } from 'vitest'
import {
  isUnboundedTrustedRange,
  isTrustedHeaderPreset,
  normalizeTrustedHeader,
  parseTrustedRanges,
  TRUSTED_HEADER_CUSTOM,
  TRUSTED_HEADER_DENYLIST,
  TRUSTED_HEADER_MAX_LENGTH,
  TRUSTED_HEADER_OPTIONS,
  trustedHeaderIssue,
  trustedRangesIssue,
} from '../types'

const read = (path: string) => readFileSync(resolve(process.cwd(), path), 'utf8')

/**
 * Issue #138: Site → Basic → Proxy trust accepts a custom trusted header
 * (e.g. `cdn-src-ip`) instead of only the four presets. The client-side
 * validator must agree with `pingwaf_server::models::trusted_header`, and the
 * card must offer a Custom… entry that round-trips a stored custom name.
 */
describe('trusted header presets and custom names', () => {
  it('keeps the four presets and treats everything else as custom', () => {
    expect(TRUSTED_HEADER_OPTIONS.map((o) => o.value)).toEqual([
      'x-forwarded-for',
      'x-real-ip',
      'cf-connecting-ip',
      'true-client-ip',
    ])
    for (const option of TRUSTED_HEADER_OPTIONS) {
      expect(isTrustedHeaderPreset(option.value)).toBe(true)
      expect(trustedHeaderIssue(option.value)).toBeNull()
    }
    expect(isTrustedHeaderPreset('cdn-src-ip')).toBe(false)
  })

  it('accepts a custom CDN header name', () => {
    expect(trustedHeaderIssue('cdn-src-ip')).toBeNull()
    expect(trustedHeaderIssue('x-cdn-client-ip')).toBeNull()
  })

  it('trims and ASCII-lower-cases like the server', () => {
    expect(normalizeTrustedHeader('  CDN-Src-IP  ')).toBe('cdn-src-ip')
    expect(normalizeTrustedHeader('\tX-Real-IP\r\n')).toBe('x-real-ip')
    expect(trustedHeaderIssue('  CDN-Src-IP  ')).toBeNull()
    // Only ASCII is folded, so a non-ASCII name is still rejected.
    expect(normalizeTrustedHeader('X-É')).toBe('x-É')
    expect(trustedHeaderIssue('X-É')).toBe('invalidChars')
  })

  it('rejects an empty name (the card asks for one instead of resetting)', () => {
    expect(trustedHeaderIssue('')).toBe('empty')
    expect(trustedHeaderIssue('   ')).toBe('empty')
  })

  it('rejects names longer than 64 characters', () => {
    expect(trustedHeaderIssue('x'.repeat(TRUSTED_HEADER_MAX_LENGTH))).toBeNull()
    expect(trustedHeaderIssue('x'.repeat(TRUSTED_HEADER_MAX_LENGTH + 1))).toBe(
      'tooLong',
    )
  })

  it('rejects characters outside the HTTP token grammar', () => {
    for (const value of ['x real ip', 'x-real-ip:', 'x-real-ip,', '(x)']) {
      expect(trustedHeaderIssue(value), value).toBe('invalidChars')
    }
  })

  it('rejects the standardized Forwarded header', () => {
    expect(trustedHeaderIssue('Forwarded')).toBe('forwarded')
    // ... while its de-facto sibling stays the supported spelling.
    expect(trustedHeaderIssue('x-forwarded-for')).toBeNull()
  })

  it('rejects hop-by-hop, framing and credential headers', () => {
    for (const denied of TRUSTED_HEADER_DENYLIST) {
      expect(trustedHeaderIssue(denied), denied).toBe('denied')
    }
  })

  it('mirrors the server denylist', () => {
    // The Rust model is the source of truth; a name added there must be
    // rejected here too, or the UI would let a save fail with a 400.
    const rust = read('../pingwaf-server/src/models/sites.rs')
    const block = rust.slice(
      rust.indexOf('pub const DENIED: [&str;'),
      rust.indexOf('];', rust.indexOf('pub const DENIED: [&str;')),
    )
    const names = [...block.matchAll(/"([a-z0-9-]+)"/g)].map((m) => m[1])
    expect(names.length).toBe(TRUSTED_HEADER_DENYLIST.length)
    expect([...names].sort()).toEqual([...TRUSTED_HEADER_DENYLIST].sort())
  })
})

describe('ProxyTrustCard custom entry', () => {
  const source = read('src/pages/sites/basic/ProxyTrustCard.tsx')

  it('offers a Custom… entry and a text input for the stored name', () => {
    expect(source).toContain('TRUSTED_HEADER_CUSTOM_OPTION')
    expect(source).toContain("import { Input } from '@/components/ui/Input'")
    expect(source).toContain('pages.basic.proxyTrust.headerCustomLabel')
    expect(source).toContain('placeholder="cdn-src-ip"')
  })

  it('opens in custom mode when the stored header is not a preset', () => {
    expect(source).toMatch(/useState\(!storedIsPreset\)/)
    expect(source).toMatch(/storedIsPreset \? '' : storedHeader/)
  })

  it('clears the custom draft when switching back to a preset', () => {
    expect(source).toMatch(/setCustom\(false\)[\s\S]{0,80}setCustomHeader\(''\)/)
  })

  it('saves the normalized custom name and blocks invalid input', () => {
    expect(source).toContain('trusted_header: enabled ? normalizeTrustedHeader(header) :')
    expect(source).toContain('trustedHeaderIssue(header)')
    expect(source).toContain('pages.basic.proxyTrust.headerErrors.')
  })

  it('disables last-hop trust for non-XFF headers with an explanation', () => {
    expect(source).toContain('lastHopApplies')
    expect(source).toContain('pages.basic.proxyTrust.lastHopXffOnly')
    expect(source).toMatch(/disabled=\{!canWrite \|\| !lastHopApplies\}/)
  })

  it('uses the Custom… sentinel value only in the select', () => {
    expect(TRUSTED_HEADER_CUSTOM).toBe('__custom__')
    // A sentinel must never reach the API: the saved value is `header`.
    expect(source).not.toContain('trusted_header: TRUSTED_HEADER_CUSTOM')
  })

  it('locales keep the custom-entry keys in every language', () => {
    for (const lang of ['en', 'zh', 'ja']) {
      const json = JSON.parse(read(`src/i18n/locales/${lang}/common.json`))
      const trust = json.pages.basic.proxyTrust
      for (const key of [
        'headerCustom',
        'headerCustomLabel',
        'headerCustomHint',
        'lastHopXffOnly',
      ]) {
        expect(trust[key], `${lang}.${key}`).toBeTruthy()
      }
      for (const key of ['empty', 'tooLong', 'invalidChars', 'denied', 'forwarded']) {
        expect(trust.headerErrors[key], `${lang}.headerErrors.${key}`).toBeTruthy()
      }
    }
  })
})

describe('trusted proxy range guardrails', () => {
  it('rejects catch-all ranges while keeping normal proxy scopes', () => {
    for (const range of ['0.0.0.0/0', '::/0', '2001:db8::/0', '::ffff:0.0.0.0/96']) {
      expect(trustedRangesIssue(range), range).toBe('unbounded')
      expect(parseTrustedRanges(range), range).toBeNull()
      expect(isUnboundedTrustedRange(range), range).toBe(true)
    }
    for (const range of ['127.0.0.1/32', '10.0.0.0/8', '0.0.0.0/1', '203.0.113.7', '2001:db8::/32', '::ffff:10.0.0.0/104']) {
      expect(trustedRangesIssue(range), range).toBeNull()
      expect(parseTrustedRanges(range), range).toEqual([range])
    }
  })

  it('distinguishes malformed ranges from catch-all ranges', () => {
    expect(trustedRangesIssue('not-an-ip')).toBe('invalid')
    expect(trustedRangesIssue('10.0.0.0/33')).toBe('invalid')
    expect(trustedRangesIssue('::ffff:0.0.0.0/129')).toBe('invalid')
    expect(trustedRangesIssue('10.0.0.0/8\n0.0.0.0/0')).toBe('unbounded')
  })

  it('blocks save on an empty scope or a catch-all range and warns in every locale', () => {
    const source = read('src/pages/sites/basic/ProxyTrustCard.tsx')
    expect(source).toContain('trustedRangesIssue')
    expect(source).toContain('isUnboundedTrustedRange')
    expect(source).toContain('pages.basic.proxyTrust.rangesRequired')
    expect(source).toContain('pages.basic.proxyTrust.rangesUnbounded')
    expect(source).toContain('error={rangesError}')
    for (const lang of ['en', 'zh', 'ja']) {
      const json = JSON.parse(read(`src/i18n/locales/${lang}/common.json`))
      const trust = json.pages.basic.proxyTrust
      expect(trust.rangesUnbounded, lang).toBeTruthy()
      expect(trust.rangesRequired, lang).toBeTruthy()
    }
  })
})

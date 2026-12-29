import { apiClient } from './client'
import { webStorage } from '@/lib/storage'
import type {
  CreateOidcProviderRequest,
  CreateVisitorRequest,
  OidcProvider,
  SiteOidc,
  UnifiedAuthSettings,
  UpdateOidcProviderRequest,
  UpdateOidcRequest,
  UpdateVisitorRequest,
  Visitor,
} from './types'
import {
  OIDC_DEFAULT_COOKIE_NAME,
  OIDC_DEFAULT_REDIRECT_PATH,
  OIDC_DEFAULT_SESSION_TTL_SECONDS,
  OIDC_MAX_COOKIE_SECRET_LENGTH,
  OIDC_MIN_COOKIE_SECRET_LENGTH,
} from './types'

/**
 * Identity providers — `/api/v1/oidc/providers`.
 *
 * Provider credentials belong to the deployment rather than to a site, so they
 * are managed once here (the Account page) and referenced from each site's
 * gate. `client_secret` is masked with `***` in responses: send the mask back
 * to keep the stored secret, an empty string to clear it.
 */
export const oidcProviderApi = {
  list: () => apiClient.get<OidcProvider[]>('/oidc/providers'),

  get: (providerId: string) =>
    apiClient.get<OidcProvider>(`/oidc/providers/${providerId}`),

  create: (data: CreateOidcProviderRequest) =>
    apiClient.post<OidcProvider>('/oidc/providers', data),

  update: (providerId: string, data: UpdateOidcProviderRequest) =>
    apiClient.put<OidcProvider>(`/oidc/providers/${providerId}`, data),

  /**
   * Refused with a `409` while sites still point at the provider, so the
   * caller can say which ones rather than leaving them silently unconfigured.
   */
  remove: (providerId: string) =>
    apiClient.delete<{ deleted: boolean }>(`/oidc/providers/${providerId}`),
}

export const oidcProviderKeys = {
  all: ['oidc-providers'] as const,
  detail: (providerId: string) =>
    [...oidcProviderKeys.all, providerId] as const,
}

/**
 * Per-site OpenID Connect sign-in — `/api/v1/sites/{siteId}/oidc`.
 *
 * The site holds a provider reference plus its own callback paths, session
 * settings and access rules; the provider's credentials are not here.
 */
export const siteOidcApi = {
  get: (siteId: string) => apiClient.get<SiteOidc>(`/sites/${siteId}/oidc`),

  update: (siteId: string, data: UpdateOidcRequest) =>
    apiClient.put<SiteOidc>(`/sites/${siteId}/oidc`, data),
}

export const siteOidcKeys = {
  all: ['site-oidc'] as const,
  detail: (siteId: string) => [...siteOidcKeys.all, siteId] as const,
}

const COOKIE_SECRET_GENERATION_BYTES = 32

/**
 * Generates a 256-bit secret: 32 random bytes rendered as 64 lowercase hex
 * characters (256 bits of entropy), matching the `openssl rand -hex 32` style
 * used elsewhere.
 */
export function generateCookieSecret(): string {
  const bytes = new Uint8Array(COOKIE_SECRET_GENERATION_BYTES)
  crypto.getRandomValues(bytes)
  return Array.from(bytes, (byte) => byte.toString(16).padStart(2, '0')).join(
    '',
  )
}

export type CookieSecretError = 'tooShort' | 'tooLong'

/**
 * Mirrors the control plane's cookie secret contract: at least 16 Unicode
 * characters, at most 256 UTF-8 bytes, with no character-set restriction.
 */
export function validateCookieSecret(value: string): CookieSecretError | null {
  if (value === '') {
    return null
  }
  if (Array.from(value).length < OIDC_MIN_COOKIE_SECRET_LENGTH) {
    return 'tooShort'
  }
  if (new TextEncoder().encode(value).length > OIDC_MAX_COOKIE_SECRET_LENGTH) {
    return 'tooLong'
  }
  return null
}

export type OidcBlockedReason =
  | 'providerRequired'
  | 'secretRequired'
  | 'cookieSecretTooShort'
  | 'cookieSecretTooLong'
  | 'accessRulesRequired'

export function resolveOidcBlockedReason(input: {
  enabled: boolean
  authMode: string
  providerId: string | null
  accessMode: string
  usableRuleCount: number
  cookieSecret: { value: string; stored: boolean; cleared: boolean }
}): OidcBlockedReason | null {
  // A disabled gate keeps empty and untouched stored secrets saveable, but a
  // value the operator actively entered still has to be valid: otherwise the
  // panel would save a malformed secret that only fails when the gate is later
  // enabled.
  if (!input.enabled) {
    if (input.cookieSecret.value === '') {
      return null
    }
    const disabledSecretError = validateCookieSecret(input.cookieSecret.value)
    if (disabledSecretError === 'tooShort') {
      return 'cookieSecretTooShort'
    }
    if (disabledSecretError === 'tooLong') {
      return 'cookieSecretTooLong'
    }
    return null
  }
  if (input.authMode !== 'local' && input.providerId === null) {
    return 'providerRequired'
  }
  if (
    input.cookieSecret.cleared ||
    (input.cookieSecret.value === '' && !input.cookieSecret.stored)
  ) {
    return 'secretRequired'
  }
  const secretError = validateCookieSecret(input.cookieSecret.value)
  if (secretError === 'tooShort') {
    return 'cookieSecretTooShort'
  }
  if (secretError === 'tooLong') {
    return 'cookieSecretTooLong'
  }
  if (input.accessMode !== 'allow_all' && input.usableRuleCount === 0) {
    return 'accessRulesRequired'
  }
  return null
}

export interface UnifiedAuthProviderSwitchState {
  providerId: string | null
  previousProviderId: string | null
}

export function toggleUnifiedAuthProvider(
  state: UnifiedAuthProviderSwitchState,
  checked: boolean,
  builtinProviderId: string,
  availableProviderIds: Iterable<string>,
): UnifiedAuthProviderSwitchState {
  if (checked) {
    const previousProviderId =
      state.providerId === builtinProviderId
        ? state.previousProviderId
        : state.providerId
    return { providerId: builtinProviderId, previousProviderId }
  }
  if (state.providerId !== builtinProviderId) {
    return { providerId: state.providerId, previousProviderId: null }
  }
  const available = new Set(availableProviderIds)
  const previous = state.previousProviderId
  const canRestore =
    previous !== null &&
    previous !== builtinProviderId &&
    available.has(previous)
  return {
    providerId: canRestore ? previous : null,
    previousProviderId: null,
  }
}

const PREVIOUS_UNIFIED_PROVIDER_PREFIX =
  'pingwaf:oidc:previous-unified-provider:'

/** Remembers the external provider before unified auth was switched on. */
export function loadPreviousUnifiedProvider(siteId: string): string | null {
  if (!siteId) {
    return null
  }
  try {
    return webStorage()?.getItem(`${PREVIOUS_UNIFIED_PROVIDER_PREFIX}${siteId}`) || null
  } catch {
    return null
  }
}

export function savePreviousUnifiedProvider(
  siteId: string,
  providerId: string | null,
): void {
  if (!siteId) {
    return
  }
  try {
    const storage = webStorage()
    if (!storage) {
      return
    }
    const key = `${PREVIOUS_UNIFIED_PROVIDER_PREFIX}${siteId}`
    if (providerId) {
      storage.setItem(key, providerId)
    } else {
      storage.removeItem(key)
    }
  } catch {
    // Storage can be unavailable in private browsing/SSR; the switch still
    // works in memory for the current render.
  }
}

export type UnifiedAuthSourceStatus =
  | { kind: 'unknown' }
  | { kind: 'portalDisabled' }
  | { kind: 'providerDisabled' }
  | { kind: 'local' }
  | { kind: 'oidc'; providerName: string | null }
  | { kind: 'both'; providerName: string | null }

export function resolveUnifiedAuthSource(
  settings:
    | Pick<UnifiedAuthSettings, 'enabled' | 'auth_mode' | 'provider_id'>
    | null
    | undefined,
  providers: Pick<OidcProvider, 'id' | 'name' | 'enabled'>[],
): UnifiedAuthSourceStatus {
  if (!settings) {
    return { kind: 'unknown' }
  }
  if (!settings.enabled) {
    return { kind: 'portalDisabled' }
  }
  if (settings.auth_mode === 'local') {
    return { kind: 'local' }
  }
  const provider = settings.provider_id
    ? providers.find((candidate) => candidate.id === settings.provider_id)
    : undefined
  if (!provider) {
    if (settings.auth_mode === 'both') {
      return { kind: 'both', providerName: null }
    }
    return { kind: 'oidc', providerName: null }
  }
  if (!provider.enabled) {
    return { kind: 'providerDisabled' }
  }
  if (settings.auth_mode === 'both') {
    return { kind: 'both', providerName: provider.name }
  }
  return { kind: 'oidc', providerName: provider.name }
}

/** The shape the server describes for a site that never saved OIDC settings. */
export function defaultSiteOidc(siteId: string): SiteOidc {
  const now = new Date().toISOString()
  return {
    id: '',
    site_id: siteId,
    enabled: false,
    provider_id: null,
    provider_name: null,
    cookie_secret: '',
    redirect_path: OIDC_DEFAULT_REDIRECT_PATH,
    logout_path: '',
    redirect_url: '',
    cookie_name: OIDC_DEFAULT_COOKIE_NAME,
    session_ttl_seconds: OIDC_DEFAULT_SESSION_TTL_SECONDS,
    claims_to_headers: [],
    auth_mode: 'oidc',
    access_mode: 'allow_all',
    access_rules: [],
    path: '',
    match_type: 'prefix',
    created_at: now,
    updated_at: now,
  }
}

export default siteOidcApi
/**
 * Visitor accounts — `/api/v1/visitors`.
 *
 * The people a protected site admits. They sign in at the site's own login
 * page (rendered by the data plane) and never reach this console, so the
 * console only creates and grants them. No read path returns a password: there
 * is no "keep the stored value" case, because the console is not the party that
 * signs in with it.
 */
export const visitorApi = {
  list: () => apiClient.get<Visitor[]>('/visitors'),

  get: (visitorId: string) => apiClient.get<Visitor>(`/visitors/${visitorId}`),

  create: (data: CreateVisitorRequest) =>
    apiClient.post<Visitor>('/visitors', data),

  update: (visitorId: string, data: UpdateVisitorRequest) =>
    apiClient.put<Visitor>(`/visitors/${visitorId}`, data),

  remove: (visitorId: string) =>
    apiClient.delete<{ deleted: boolean }>(`/visitors/${visitorId}`),
}

export const visitorKeys = {
  all: ['visitors'] as const,
  detail: (visitorId: string) => [...visitorKeys.all, visitorId] as const,
}

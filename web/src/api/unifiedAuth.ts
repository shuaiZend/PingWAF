import { apiClient } from './client'
import type {
  UnifiedAuthSettings,
  UpdateUnifiedAuthRequest,
} from './types'

/** Unified authentication portal — `/api/v1/unified-auth`. */
export const unifiedAuthApi = {
  get: () => apiClient.get<UnifiedAuthSettings>('/unified-auth'),

  update: (data: UpdateUnifiedAuthRequest) =>
    apiClient.put<UnifiedAuthSettings>('/unified-auth', data),
}

export const unifiedAuthKeys = {
  all: ['unified-auth'] as const,
}

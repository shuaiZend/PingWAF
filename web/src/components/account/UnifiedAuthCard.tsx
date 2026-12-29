import { useState } from 'react'
import { useTranslation } from 'react-i18next'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { Button } from '@/components/ui/Button'
import { Card, CardBody, CardFooter, CardHeader } from '@/components/ui/Card'
import { ErrorState } from '@/components/ErrorState'
import { Input } from '@/components/ui/Input'
import { Select } from '@/components/ui/Select'
import { SkeletonCard } from '@/components/ui/Skeleton'
import { Switch } from '@/components/ui/Switch'
import { useToast } from '@/components/ui/Toast'
import {
  oidcProviderApi,
  oidcProviderKeys,
} from '@/api/siteOidc'
import { unifiedAuthApi, unifiedAuthKeys } from '@/api/unifiedAuth'
import type { UnifiedAuthMode } from '@/api/types'

interface FormState {
  enabled: boolean
  domain: string
  auth_mode: UnifiedAuthMode
  provider_id: string
}

const EMPTY_FORM: FormState = {
  enabled: false,
  domain: '',
  auth_mode: 'both',
  provider_id: '',
}

/** Deployment-wide unified authentication portal configuration. */
export function UnifiedAuthCard({ canWrite }: { canWrite: boolean }) {
  const { t } = useTranslation()
  const toast = useToast()
  const queryClient = useQueryClient()
  const [form, setForm] = useState<FormState>(EMPTY_FORM)
  const [dirty, setDirty] = useState(false)

  const settingsQuery = useQuery({
    queryKey: unifiedAuthKeys.all,
    queryFn: unifiedAuthApi.get,
    retry: false,
  })
  const providersQuery = useQuery({
    queryKey: oidcProviderKeys.all,
    queryFn: oidcProviderApi.list,
    retry: false,
  })

  const settings = settingsQuery.data
  const [syncedSettings, setSyncedSettings] = useState(settings)
  if (settings && settings !== syncedSettings && !dirty) {
    setSyncedSettings(settings)
    setForm({
      enabled: settings.enabled,
      domain: settings.domain,
      auth_mode: settings.auth_mode,
      provider_id: settings.provider_id ?? '',
    })
  }

  const updateForm = (updater: (current: FormState) => FormState) => {
    setDirty(true)
    setForm(updater)
  }

  const externalProviders = (providersQuery.data ?? []).filter(
    (provider) =>
      provider.enabled &&
      !provider.managed &&
      provider.id !== settings?.builtin_provider_id,
  )

  const save = useMutation({
    mutationFn: () =>
      unifiedAuthApi.update({
        enabled: form.enabled,
        domain: form.domain.trim(),
        auth_mode: form.auth_mode,
        provider_id: form.provider_id || null,
      }),
    onSuccess: () => {
      setDirty(false)
      toast.success(t('pages.siteAuth.unifiedSaved'))
      void queryClient.invalidateQueries({ queryKey: unifiedAuthKeys.all })
      void queryClient.invalidateQueries({ queryKey: oidcProviderKeys.all })
    },
    onError: (error: unknown) => {
      toast.error(
        error instanceof Error ? error.message : t('pages.siteAuth.unifiedSaveFailed'),
      )
    },
  })

  const needsDomain = form.enabled
  const needsProvider = form.enabled && form.auth_mode !== 'local'
  const blockedReason = needsDomain && !form.domain.trim()
    ? t('pages.siteAuth.unifiedDomainHint')
    : needsProvider && !form.provider_id
      ? t('pages.siteAuth.unifiedProviderHint')
      : ''

  return (
    <Card>
      <CardHeader
        title={t('pages.siteAuth.unifiedTitle')}
        description={t('pages.siteAuth.unifiedDescription')}
      />
      <CardBody>
        {settingsQuery.isError ? (
          <ErrorState
            variant="inline"
            error={settingsQuery.error}
            onRetry={() => void settingsQuery.refetch()}
            retrying={settingsQuery.isFetching}
          />
        ) : settingsQuery.isPending ? (
          <SkeletonCard />
        ) : (
          <div className="flex max-w-3xl flex-col gap-4">
            <Switch
              label={t('pages.siteAuth.unifiedEnabled')}
              description={t('pages.siteAuth.unifiedEnabledHint')}
              checked={form.enabled}
              disabled={!canWrite}
              onCheckedChange={(checked) =>
                updateForm((current) => ({ ...current, enabled: checked }))
              }
            />
            <Input
              label={t('pages.siteAuth.unifiedDomain')}
              hint={t('pages.siteAuth.unifiedDomainHint')}
              placeholder="sso.pingwaf.local"
              value={form.domain}
              disabled={!canWrite}
              onChange={(event) =>
                updateForm((current) => ({
                  ...current,
                  domain: event.target.value,
                }))
              }
            />
            <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
              <Select
                label={t('pages.siteAuth.unifiedAuthMode')}
                value={form.auth_mode}
                disabled={!canWrite}
                onChange={(event) =>
                  updateForm((current) => ({
                    ...current,
                    auth_mode: event.target.value as UnifiedAuthMode,
                  }))
                }
                options={[
                  { value: 'local', label: t('pages.siteAuth.unifiedAuthModeLocal') },
                  { value: 'oidc', label: t('pages.siteAuth.unifiedAuthModeOidc') },
                  { value: 'both', label: t('pages.siteAuth.unifiedAuthModeBoth') },
                ]}
              />
              <Select
                label={t('pages.siteAuth.unifiedProvider')}
                hint={t('pages.siteAuth.unifiedProviderHint')}
                value={form.provider_id}
                disabled={!canWrite}
                onChange={(event) =>
                  updateForm((current) => ({
                    ...current,
                    provider_id: event.target.value,
                  }))
                }
                options={[
                  { value: '', label: t('pages.siteAuth.unifiedProviderNone') },
                  ...externalProviders.map((provider) => ({
                    value: provider.id,
                    label: provider.name,
                  })),
                ]}
              />
            </div>
            {settings?.callback_url ? (
              <div className="flex flex-col gap-1 rounded-md border border-line bg-recessed px-3 py-2">
                <span className="text-xs text-fg-subtle">
                  {t('pages.siteAuth.unifiedCallback')}
                </span>
                <code className="pw-mono break-all text-xs text-fg">
                  {settings.callback_url}
                </code>
              </div>
            ) : null}
            <div className="flex flex-col gap-1 rounded-md border border-line bg-recessed px-3 py-2">
              <span className="text-xs text-fg-subtle">
                {t('pages.siteAuth.unifiedInternalUpstream')}
              </span>
              <code className="pw-mono break-all text-xs text-fg">
                {settings?.internal_upstream ?? ''}
              </code>
              <span className="text-xs text-fg-subtle">
                {t('pages.siteAuth.unifiedInternalUpstreamHint')}
              </span>
            </div>
          </div>
        )}
      </CardBody>
      <CardFooter>
        {blockedReason ? (
          <span className="mr-auto text-xs text-fg-subtle">{blockedReason}</span>
        ) : null}
        <Button
          variant="primary"
          loading={save.isPending}
          disabled={
            !canWrite ||
            settingsQuery.isPending ||
            settingsQuery.isError ||
            !settingsQuery.data ||
            blockedReason !== ''
          }
          onClick={() => save.mutate()}
        >
          {t('pages.siteAuth.unifiedSave')}
        </Button>
      </CardFooter>
    </Card>
  )
}

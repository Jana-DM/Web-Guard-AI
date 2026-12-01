import React, { useEffect, useState } from 'react'
import { Bell, CheckCircle2, Plus, RefreshCw, Send, ShieldAlert, Trash2, XCircle } from 'lucide-react'
import { Card, ErrorBanner, LoadingState } from '../../components/common/UIPrimitives'
import { intelligenceApi } from '../../services/intelligence/intelligenceApi'
import type { WebhookConfig, WebhookDeliveryLog, WebhookProvider, WebhookSeverityThreshold } from '../../types'

export const SettingsPage: React.FC = () => {
  const [settings, setSettings] = useState<Record<string, unknown> | null>(null)
  const [webhooks, setWebhooks] = useState<WebhookConfig[]>([])
  const [deliveryLogs, setDeliveryLogs] = useState<WebhookDeliveryLog[]>([])
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState<string | null>(null)
  const [savedMsg, setSavedMsg] = useState<string | null>(null)

  // New webhook form state
  const [name, setName] = useState('')
  const [provider, setProvider] = useState<WebhookProvider>('slack')
  const [webhookUrl, setWebhookUrl] = useState('')
  const [signingSecret, setSigningSecret] = useState('')
  const [minSeverity, setMinSeverity] = useState<WebhookSeverityThreshold>('high')
  const [notifyOnSecrets, setNotifyOnSecrets] = useState(true)
  const [notifyOnCodeScan, setNotifyOnCodeScan] = useState(true)
  const [notifyOnDomainScan, setNotifyOnDomainScan] = useState(true)
  const [busyWebhook, setBusyWebhook] = useState(false)
  const [testingId, setTestingId] = useState<string | null>(null)

  const loadAll = async () => {
    try {
      const [sData, wData, lData] = await Promise.all([
        intelligenceApi.getSettings(),
        intelligenceApi.listWebhooks().catch(() => [] as WebhookConfig[]),
        intelligenceApi.listWebhookLogs(20).catch(() => [] as WebhookDeliveryLog[]),
      ])
      setSettings(sData)
      setWebhooks(wData)
      setDeliveryLogs(lData)
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to load settings')
    } finally {
      setLoading(false)
    }
  }

  useEffect(() => {
    void loadAll()
  }, [])

  const handleSave = async (e: React.FormEvent) => {
    e.preventDefault()
    if (!settings) return
    setError(null)
    setSavedMsg(null)
    try {
      await intelligenceApi.updateSettings({
        scan_http_timeout_seconds: Number(settings.scan_http_timeout_seconds),
        scan_max_redirects: Number(settings.scan_max_redirects),
        scan_max_endpoints: Number(settings.scan_max_endpoints),
        intelligence_sync_hour_utc: Number(settings.intelligence_sync_hour_utc),
      })
      setSavedMsg('Platform scanner & intelligence schedule settings updated.')
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Settings update failed (Admin role required)')
    }
  }

  const refreshWebhooksAndLogs = async () => {
    const [wData, lData] = await Promise.all([
      intelligenceApi.listWebhooks(),
      intelligenceApi.listWebhookLogs(20),
    ])
    setWebhooks(wData)
    setDeliveryLogs(lData)
  }

  const handleCreateWebhook = async (e: React.FormEvent) => {
    e.preventDefault()
    setError(null)
    setSavedMsg(null)
    setBusyWebhook(true)
    try {
      await intelligenceApi.createWebhook({
        name: name.trim(),
        provider,
        webhook_url: webhookUrl.trim(),
        signing_secret: provider === 'generic' && signingSecret.trim() ? signingSecret.trim() : undefined,
        is_active: true,
        min_severity: minSeverity,
        notify_on_secrets: notifyOnSecrets,
        notify_on_code_scan: notifyOnCodeScan,
        notify_on_domain_scan: notifyOnDomainScan,
      })
      setName('')
      setWebhookUrl('')
      setSigningSecret('')
      setSavedMsg('Webhook alert destination registered (URL verified with SSRF policy).')
      await refreshWebhooksAndLogs()
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to create webhook')
    } finally {
      setBusyWebhook(false)
    }
  }

  const handleToggleWebhook = async (hook: WebhookConfig) => {
    setError(null)
    try {
      await intelligenceApi.updateWebhook(hook.id, { is_active: !hook.is_active })
      await refreshWebhooksAndLogs()
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to update webhook')
    }
  }

  const handleTestWebhook = async (hook: WebhookConfig) => {
    setError(null)
    setSavedMsg(null)
    setTestingId(hook.id)
    try {
      const res = await intelligenceApi.testWebhook(hook.id)
      if (res.delivered) {
        setSavedMsg(res.message)
      } else {
        setError(res.message)
      }
      await refreshWebhooksAndLogs()
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to send test webhook')
    } finally {
      setTestingId(null)
    }
  }

  const handleDeleteWebhook = async (hook: WebhookConfig) => {
    setError(null)
    try {
      await intelligenceApi.deleteWebhook(hook.id)
      setSavedMsg(`Removed webhook "${hook.name}".`)
      await refreshWebhooksAndLogs()
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to delete webhook')
    }
  }

  if (loading) return <LoadingState />

  return (
    <div className="space-y-6">
      {error && <ErrorBanner message={error} onClose={() => setError(null)} />}
      {savedMsg && (
        <div className="bg-emerald-950/50 border border-emerald-500/40 text-emerald-200 px-4 py-3 rounded-lg text-sm">
          {savedMsg}
        </div>
      )}

      {settings && (
        <Card title="Scanner Safety & Sync Configuration" subtitle="SSRF protection and non-destructive policies remain permanently enforced.">
          <form onSubmit={handleSave} className="grid grid-cols-1 md:grid-cols-2 gap-4 max-w-2xl">
            <div>
              <label className="block text-xs text-slate-400 mb-1">HTTP Timeout (seconds)</label>
              <input
                type="number"
                step="0.5"
                value={Number(settings.scan_http_timeout_seconds ?? 8)}
                onChange={(e) => setSettings({ ...settings, scan_http_timeout_seconds: e.target.value })}
                className="w-full bg-[#060a13] border border-slate-700 rounded-lg px-3 py-2 text-sm text-slate-100"
              />
            </div>
            <div>
              <label className="block text-xs text-slate-400 mb-1">Max Redirect Hops</label>
              <input
                type="number"
                value={Number(settings.scan_max_redirects ?? 3)}
                onChange={(e) => setSettings({ ...settings, scan_max_redirects: e.target.value })}
                className="w-full bg-[#060a13] border border-slate-700 rounded-lg px-3 py-2 text-sm text-slate-100"
              />
            </div>
            <div>
              <label className="block text-xs text-slate-400 mb-1">Max Endpoints Per Scan</label>
              <input
                type="number"
                value={Number(settings.scan_max_endpoints ?? 40)}
                onChange={(e) => setSettings({ ...settings, scan_max_endpoints: e.target.value })}
                className="w-full bg-[#060a13] border border-slate-700 rounded-lg px-3 py-2 text-sm text-slate-100"
              />
            </div>
            <div>
              <label className="block text-xs text-slate-400 mb-1">Daily Sync Hour (UTC)</label>
              <input
                type="number"
                min={0}
                max={23}
                value={Number(settings.intelligence_sync_hour_utc ?? 2)}
                onChange={(e) => setSettings({ ...settings, intelligence_sync_hour_utc: e.target.value })}
                className="w-full bg-[#060a13] border border-slate-700 rounded-lg px-3 py-2 text-sm text-slate-100"
              />
            </div>
            <div className="md:col-span-2">
              <button type="submit" className="px-4 py-2 rounded-lg bg-cyan-600 hover:bg-cyan-500 text-white text-sm font-semibold">
                Save Configuration
              </button>
            </div>
          </form>
        </Card>
      )}

      <Card
        title="Real-Time Security Alerts & Webhooks"
        subtitle="Dispatch Slack, Discord, or HMAC-signed HTTPS notifications automatically when critical/high risks or secrets are found."
      >
        <form onSubmit={handleCreateWebhook} className="grid grid-cols-1 md:grid-cols-3 gap-4 pb-6 border-b border-slate-800/80">
          <div>
            <label className="block text-xs text-slate-400 mb-1">Channel Name</label>
            <input
              type="text"
              required
              minLength={2}
              value={name}
              onChange={(e) => setName(e.target.value)}
              placeholder="e.g. SecOps Slack Alerts"
              className="w-full bg-[#060a13] border border-slate-700 rounded-lg px-3 py-2 text-sm text-slate-100"
            />
          </div>
          <div>
            <label className="block text-xs text-slate-400 mb-1">Provider Format</label>
            <select
              value={provider}
              onChange={(e) => setProvider(e.target.value as WebhookProvider)}
              className="w-full bg-[#060a13] border border-slate-700 rounded-lg px-3 py-2 text-sm text-slate-100"
            >
              <option value="slack">Slack (Block Kit)</option>
              <option value="discord">Discord (Rich Embed)</option>
              <option value="generic">Generic HTTPS Webhook (JSON + HMAC)</option>
            </select>
          </div>
          <div>
            <label className="block text-xs text-slate-400 mb-1">Minimum Alert Severity</label>
            <select
              value={minSeverity}
              onChange={(e) => setMinSeverity(e.target.value as WebhookSeverityThreshold)}
              className="w-full bg-[#060a13] border border-slate-700 rounded-lg px-3 py-2 text-sm text-slate-100"
            >
              <option value="critical">Critical Only</option>
              <option value="high">High &amp; Critical (Recommended)</option>
              <option value="medium">Medium &amp; Above</option>
              <option value="low">Low &amp; Above</option>
              <option value="any">All Completed Scans</option>
            </select>
          </div>

          <div className="md:col-span-2">
            <label className="block text-xs text-slate-400 mb-1">Webhook HTTPS Endpoint URL</label>
            <input
              type="url"
              required
              value={webhookUrl}
              onChange={(e) => setWebhookUrl(e.target.value)}
              placeholder="https://hooks.slack.com/services/T000/B000/XXXX"
              className="w-full bg-[#060a13] border border-slate-700 rounded-lg px-3 py-2 text-sm text-slate-100 font-mono"
            />
          </div>

          {provider === 'generic' && (
            <div>
              <label className="block text-xs text-slate-400 mb-1">Signing Secret (Optional HMAC-SHA256)</label>
              <input
                type="password"
                value={signingSecret}
                onChange={(e) => setSigningSecret(e.target.value)}
                placeholder="whsec_..."
                className="w-full bg-[#060a13] border border-slate-700 rounded-lg px-3 py-2 text-sm text-slate-100 font-mono"
              />
            </div>
          )}

          <div className="md:col-span-3 flex flex-wrap items-center gap-6 text-xs text-slate-300 pt-1">
            <label className="inline-flex items-center gap-2 cursor-pointer">
              <input type="checkbox" checked={notifyOnSecrets} onChange={(e) => setNotifyOnSecrets(e.target.checked)} className="rounded border-slate-600 bg-slate-900" />
              Alert immediately when sensitive secrets are detected (values remain masked)
            </label>
            <label className="inline-flex items-center gap-2 cursor-pointer">
              <input type="checkbox" checked={notifyOnCodeScan} onChange={(e) => setNotifyOnCodeScan(e.target.checked)} className="rounded border-slate-600 bg-slate-900" />
              Code Scans
            </label>
            <label className="inline-flex items-center gap-2 cursor-pointer">
              <input type="checkbox" checked={notifyOnDomainScan} onChange={(e) => setNotifyOnDomainScan(e.target.checked)} className="rounded border-slate-600 bg-slate-900" />
              Domain Scans
            </label>
          </div>

          <div className="md:col-span-3">
            <button
              type="submit"
              disabled={busyWebhook}
              className="inline-flex items-center gap-2 px-4 py-2 rounded-lg bg-cyan-600 hover:bg-cyan-500 text-white text-sm font-semibold disabled:opacity-50"
            >
              <Plus className="w-4 h-4" />
              {busyWebhook ? 'Registering...' : 'Add Alert Webhook'}
            </button>
          </div>
        </form>

        <div className="mt-5 space-y-3">
          {webhooks.length === 0 ? (
            <div className="text-sm text-slate-500 flex items-center gap-2 py-2">
              <Bell className="w-4 h-4 text-slate-600" />
              No alert webhooks configured yet. Add a Slack, Discord, or HTTPS endpoint above.
            </div>
          ) : (
            webhooks.map((hook) => (
              <div
                key={hook.id}
                className="flex flex-col md:flex-row md:items-center justify-between gap-3 p-4 rounded-xl bg-[#060a13]/80 border border-slate-800"
              >
                <div className="space-y-1 min-w-0">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="font-semibold text-sm text-slate-100">{hook.name}</span>
                    <span className="px-2 py-0.5 rounded text-[10px] font-mono uppercase bg-slate-800 text-cyan-300 border border-slate-700">
                      {hook.provider}
                    </span>
                    <span className={`px-2 py-0.5 rounded text-[10px] font-mono uppercase border ${hook.is_active ? 'bg-emerald-950/60 border-emerald-500/40 text-emerald-300' : 'bg-slate-800 border-slate-700 text-slate-400'}`}>
                      {hook.is_active ? 'Active' : 'Paused'}
                    </span>
                    {hook.has_signing_secret && (
                      <span className="px-2 py-0.5 rounded text-[10px] font-mono bg-indigo-950/60 border border-indigo-500/30 text-indigo-300">
                        HMAC Signed
                      </span>
                    )}
                    {hook.last_status && (
                      <span className={`inline-flex items-center gap-1 px-2 py-0.5 rounded text-[10px] font-mono ${hook.last_status === 'success' ? 'text-emerald-300 bg-emerald-950/40' : 'text-red-300 bg-red-950/40'}`} title={hook.last_error || ''}>
                        {hook.last_status === 'success' ? <CheckCircle2 className="w-3 h-3" /> : <XCircle className="w-3 h-3" />}
                        Last: {hook.last_status}
                      </span>
                    )}
                  </div>
                  <div className="text-xs font-mono text-slate-400 truncate">{hook.webhook_url_masked}</div>
                  <div className="text-[11px] text-slate-500 flex flex-wrap gap-3">
                    <span>Min Severity: <strong className="text-slate-300 uppercase">{hook.min_severity}</strong></span>
                    <span>Secrets Alert: <strong className="text-slate-300">{hook.notify_on_secrets ? 'On' : 'Off'}</strong></span>
                    <span>Sources: {[hook.notify_on_code_scan && 'Code', hook.notify_on_domain_scan && 'Domain'].filter(Boolean).join(', ') || 'None'}</span>
                  </div>
                </div>

                <div className="flex items-center gap-2 shrink-0">
                  <button
                    type="button"
                    disabled={testingId === hook.id}
                    onClick={() => handleTestWebhook(hook)}
                    className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-slate-800 hover:bg-cyan-700 text-slate-200 text-xs font-medium disabled:opacity-50"
                  >
                    <Send className="w-3.5 h-3.5" />
                    {testingId === hook.id ? 'Sending...' : 'Test Ping'}
                  </button>
                  <button
                    type="button"
                    onClick={() => handleToggleWebhook(hook)}
                    className="px-3 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 text-slate-300 text-xs font-medium"
                  >
                    {hook.is_active ? 'Pause' : 'Resume'}
                  </button>
                  <button
                    type="button"
                    onClick={() => handleDeleteWebhook(hook)}
                    className="p-1.5 rounded-lg bg-slate-900 hover:bg-red-900/60 text-slate-400 hover:text-red-300 border border-slate-800"
                    title="Delete webhook"
                  >
                    <Trash2 className="w-4 h-4" />
                  </button>
                </div>
              </div>
            ))
          )}
        </div>
      </Card>

      <Card
        title="Recent Alert Delivery Logs"
        subtitle="Audit log of outbound security notifications triggered by completed scans or test pings"
        action={
          <button
            type="button"
            onClick={() => void refreshWebhooksAndLogs()}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 text-slate-300 text-xs"
          >
            <RefreshCw className="w-3.5 h-3.5" /> Refresh
          </button>
        }
      >
        {deliveryLogs.length === 0 ? (
          <div className="text-sm text-slate-500 flex items-center gap-2">
            <ShieldAlert className="w-4 h-4 text-slate-600" />
            No webhook deliveries recorded yet.
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead>
                <tr className="border-b border-slate-800 text-slate-400">
                  <th className="py-2 pr-4">Channel</th>
                  <th className="py-2 pr-4">Event</th>
                  <th className="py-2 pr-4">Target</th>
                  <th className="py-2 pr-4">Status</th>
                  <th className="py-2 pr-4">HTTP</th>
                  <th className="py-2">Detail</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/60">
                {deliveryLogs.map((log) => (
                  <tr key={log.id}>
                    <td className="py-2.5 pr-4 font-medium text-slate-200">{log.webhook_name || log.webhook_id}</td>
                    <td className="py-2.5 pr-4 font-mono text-cyan-300">{log.event_type}</td>
                    <td className="py-2.5 pr-4 text-slate-300">{String(log.payload_summary?.target_label || '—')}</td>
                    <td className="py-2.5 pr-4">
                      <span className={`px-2 py-0.5 rounded font-mono uppercase text-[10px] ${log.status === 'delivered' ? 'bg-emerald-950/60 text-emerald-300 border border-emerald-500/30' : 'bg-red-950/60 text-red-300 border border-red-500/30'}`}>
                        {log.status}
                      </span>
                    </td>
                    <td className="py-2.5 pr-4 font-mono text-slate-400">{log.http_status ?? '—'}</td>
                    <td className="py-2.5 text-slate-400 truncate max-w-xs" title={log.response_excerpt || ''}>
                      {log.response_excerpt || 'OK'}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Card>
    </div>
  )
}

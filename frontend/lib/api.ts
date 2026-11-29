import { generateNonce } from './utils'
import type {
  AiAlert,
  AiAnomaly,
  AiMetrics,
  CloudStatus,
  Group,
  MqttClient,
  MqttTopic,
  PendingAction,
  Role,
  ScheduledJob,
  SubscriptionData,
  TopicAnnotation,
  User,
  Watcher,
} from '@/types'

function parseNameList(raw: unknown): string[] {
  if (Array.isArray(raw)) return raw.map(String).filter(Boolean)
  if (typeof raw !== 'string' || !raw.trim()) return []
  return raw
    .split('\n')
    .map((l) => l.trim())
    .filter((l) => l && !l.includes(':') && !l.startsWith('-'))
}

function parseClients(res: unknown): MqttClient[] {
  const raw = (res as Record<string, unknown>)?.clients ?? res
  return parseNameList(raw).map((username) => ({ username }))
}

function parseRoles(res: unknown): Role[] {
  const raw = (res as Record<string, unknown>)?.roles ?? res
  return parseNameList(raw).map((rolename) => ({ rolename }))
}

function parseGroups(res: unknown): Group[] {
  const raw = (res as Record<string, unknown>)?.groups ?? res
  return parseNameList(raw).map((groupname) => ({ groupname }))
}

const DYNSEC_API_URL = '/api/proxy/dynsec'
const MONITOR_API_URL = '/api/proxy/monitor'
const AWS_BRIDGE_API_URL = '/api/proxy/aws-bridge'
const AZURE_BRIDGE_API_URL = '/api/proxy/azure-bridge'
const CLIENTLOGS_API_URL = '/api/proxy/clientlogs'

const enc = (v: string) => encodeURIComponent(v)

function buildUrl(base: string, path: string): string {
  const nonce = generateNonce()
  const timestamp = Date.now()
  const url = `${base}${path}`
  const separator = url.includes('?') ? '&' : '?'
  return `${url}${separator}nonce=${nonce}&timestamp=${timestamp}`
}

function getHeaders(extra?: Record<string, string>): HeadersInit {
  return {
    'Content-Type': 'application/json',
    ...extra,
  }
}

async function request<T>(url: string, options?: RequestInit): Promise<T> {
  const response = await fetch(url, {
    ...options,
    headers: {
      ...getHeaders(),
      ...((options?.headers as Record<string, string>) || {}),
    },
  })

  const text = await response.text()
  if (!response.ok) {
    let msg = text
    try {
      const parsed = JSON.parse(text)
      msg = parsed.error || parsed.detail || parsed.message || text
    } catch {
      // plain text / HTML fallback
    }
    throw new Error(msg || `HTTP ${response.status}`)
  }

  if (!text) return {} as T
  return JSON.parse(text) as T
}

async function safeJson<T>(url: string, options?: RequestInit): Promise<T> {
  const response = await fetch(url, options)
  const text = await response.text()
  let parsed: Record<string, unknown> = {}
  if (text) {
    try {
      parsed = JSON.parse(text)
    } catch {
      if (!response.ok) {
        throw new Error(`HTTP ${response.status}`)
      }
      throw new Error('Invalid JSON response from server')
    }
  }
  if (!response.ok) {
    const errMsg =
      (parsed.error as string) ||
      (parsed.detail as string) ||
      (parsed.message as string) ||
      `HTTP ${response.status}`
    throw new Error(errMsg)
  }
  return parsed as T
}

// ─── DynSec API ─────────────────────────────────────────────────────────────

export const dynsecApi = {
  getClients: () => request(buildUrl(DYNSEC_API_URL, '/clients')).then(parseClients),
  getClient: (username: string) =>
    request(buildUrl(DYNSEC_API_URL, `/clients/${enc(username)}`)),
  createClient: (data: { username: string; password: string }) =>
    request(buildUrl(DYNSEC_API_URL, '/clients'), {
      method: 'POST',
      body: JSON.stringify(data),
    }),
  deleteClient: (username: string) =>
    request(buildUrl(DYNSEC_API_URL, `/clients/${enc(username)}`), {
      method: 'DELETE',
    }),

  enableClient: (username: string) =>
    request(buildUrl(DYNSEC_API_URL, `/clients/${enc(username)}/enable`), {
      method: 'PUT',
    }),
  disableClient: (username: string) =>
    request(buildUrl(DYNSEC_API_URL, `/clients/${enc(username)}/disable`), {
      method: 'PUT',
    }),

  addClientRole: (username: string, rolename: string) =>
    request(buildUrl(DYNSEC_API_URL, `/clients/${enc(username)}/roles`), {
      method: 'POST',
      body: JSON.stringify({ role_name: rolename }),
    }),
  removeClientRole: (username: string, rolename: string) =>
    request(
      buildUrl(DYNSEC_API_URL, `/clients/${enc(username)}/roles/${enc(rolename)}`),
      { method: 'DELETE' }
    ),

  addClientToGroup: (groupname: string, username: string, priority?: number) =>
    request(buildUrl(DYNSEC_API_URL, `/groups/${enc(groupname)}/clients`), {
      method: 'POST',
      body: JSON.stringify({ username, ...(priority !== undefined && { priority }) }),
    }),
  removeClientFromGroup: (groupname: string, username: string) =>
    request(
      buildUrl(DYNSEC_API_URL, `/groups/${enc(groupname)}/clients/${enc(username)}`),
      { method: 'DELETE' }
    ),

  getRoles: () => request(buildUrl(DYNSEC_API_URL, '/roles')).then(parseRoles),
  getRole: (rolename: string) =>
    request(buildUrl(DYNSEC_API_URL, `/roles/${enc(rolename)}`)),
  createRole: (data: { name: string }) =>
    request(buildUrl(DYNSEC_API_URL, '/roles'), {
      method: 'POST',
      body: JSON.stringify(data),
    }),
  deleteRole: (rolename: string) =>
    request(buildUrl(DYNSEC_API_URL, `/roles/${enc(rolename)}`), {
      method: 'DELETE',
    }),

  addRoleACL: (
    rolename: string,
    acl: { topic: string; aclType: string; permission: string }
  ) =>
    request(buildUrl(DYNSEC_API_URL, `/roles/${enc(rolename)}/acls`), {
      method: 'POST',
      body: JSON.stringify(acl),
    }),
  removeRoleACL: (rolename: string, aclType: string, topic: string) =>
    request(
      buildUrl(DYNSEC_API_URL, `/roles/${enc(rolename)}/acls`) +
        `&acl_type=${enc(aclType)}&topic=${enc(topic)}`,
      { method: 'DELETE' }
    ),

  getGroups: () => request(buildUrl(DYNSEC_API_URL, '/groups')).then(parseGroups),
  getGroup: (groupname: string) =>
    request(buildUrl(DYNSEC_API_URL, `/groups/${enc(groupname)}`)),
  createGroup: (data: { name: string }) =>
    request(buildUrl(DYNSEC_API_URL, '/groups'), {
      method: 'POST',
      body: JSON.stringify(data),
    }),
  deleteGroup: (groupname: string) =>
    request(buildUrl(DYNSEC_API_URL, `/groups/${enc(groupname)}`), {
      method: 'DELETE',
    }),

  addGroupRole: (groupname: string, rolename: string) =>
    request(buildUrl(DYNSEC_API_URL, `/groups/${enc(groupname)}/roles`), {
      method: 'POST',
      body: JSON.stringify({ role_name: rolename }),
    }),
  removeGroupRole: (groupname: string, rolename: string) =>
    request(
      buildUrl(DYNSEC_API_URL, `/groups/${enc(groupname)}/roles/${enc(rolename)}`),
      { method: 'DELETE' }
    ),

  importPassword: (formData: FormData) =>
    fetch(
      `/api/proxy/dynsec/import-password-file?nonce=${generateNonce()}&t=${Date.now()}`,
      {
        method: 'POST',
        body: formData,
      }
    ),
}

// ─── Monitor API ─────────────────────────────────────────────────────────────

export const monitorApi = {
  getStats: () => request(buildUrl(MONITOR_API_URL, '/stats')),
  getTopics: () => request<{ topics: MqttTopic[] }>(buildUrl(MONITOR_API_URL, '/topics')),
  publishMessage: (data: {
    topic: string
    payload: string
    qos?: number
    retain?: boolean
  }) =>
    request(buildUrl(MONITOR_API_URL, '/publish'), {
      method: 'POST',
      body: JSON.stringify(data),
    }),
  getBrokerLogs: () => request<{ logs: string[] }>('/api/logs/broker'),
  getClientLogs: () => request<{ logs: string[] }>('/api/logs/clients'),
}

// ─── Config API ──────────────────────────────────────────────────────────────

export const configApi = {
  getMosquittoConfig: () =>
    request<{ config: string; content: string }>(
      `/api/proxy/config/mosquitto-config?nonce=${generateNonce()}&t=${Date.now()}`
    ),
  saveMosquittoConfig: (configData: unknown) =>
    request(`/api/proxy/config/mosquitto-config?nonce=${generateNonce()}&t=${Date.now()}`, {
      method: 'POST',
      body: JSON.stringify(configData),
    }),
  resetMosquittoConfig: () =>
    request(
      `/api/proxy/config/reset-mosquitto-config?nonce=${generateNonce()}&t=${Date.now()}`,
      { method: 'POST' }
    ),
  getDynSecJson: () =>
    request(`/api/proxy/config/dynsec-json?nonce=${generateNonce()}&t=${Date.now()}`),
  importDynSecJson: (formData: FormData) =>
    fetch(
      `/api/proxy/config/import-dynsec-json?nonce=${generateNonce()}&t=${Date.now()}`,
      {
        method: 'POST',
        body: formData,
      }
    ),
  importAcl: (data: unknown) =>
    request<{
      success: boolean
      message: string
      stats?: { clients: number; groups: number; roles: number }
    }>(`/api/proxy/config/import-acl?nonce=${generateNonce()}&t=${Date.now()}`, {
      method: 'POST',
      body: JSON.stringify(data),
    }),
  exportDynSecJson: () =>
    fetch(
      `/api/proxy/config/export-dynsec-json?nonce=${generateNonce()}&t=${Date.now()}`,
      { headers: { Accept: 'application/json' } }
    ),
  resetDynSecJson: () =>
    request(`/api/proxy/config/reset-dynsec-json?nonce=${generateNonce()}&t=${Date.now()}`, {
      method: 'POST',
    }),
}

// ─── AWS Bridge API ──────────────────────────────────────────────────────────

export const awsApi = {
  getConfig: () => request(buildUrl(AWS_BRIDGE_API_URL, '/config')),
  saveConfig: (formData: FormData) =>
    fetch(buildUrl(AWS_BRIDGE_API_URL, '/config'), {
      method: 'POST',
      body: formData,
    }),
}

// ─── Azure Bridge API ────────────────────────────────────────────────────────

export const azureApi = {
  getConfig: () => request(buildUrl(AZURE_BRIDGE_API_URL, '/config')),
  saveConfig: (data: unknown) =>
    request(buildUrl(AZURE_BRIDGE_API_URL, '/config'), {
      method: 'POST',
      body: JSON.stringify(data),
    }),
}

// ─── Client Logs API ─────────────────────────────────────────────────────────

export const clientlogsApi = {
  getEvents: () => request<{ events: unknown[] }>(buildUrl(CLIENTLOGS_API_URL, '/events')),
  getConnectedClients: () =>
    request<{ clients: unknown[] }>(buildUrl(CLIENTLOGS_API_URL, '/connected-clients')),
  enableClient: (username: string) =>
    request(buildUrl(CLIENTLOGS_API_URL, `/enable/${enc(username)}`), {
      method: 'POST',
    }),
  disableClient: (username: string) =>
    request(buildUrl(CLIENTLOGS_API_URL, `/disable/${enc(username)}`), {
      method: 'POST',
    }),
}

// ─── BunkerM Cloud API ────────────────────────────────────────────────────────

export const cloudApi = {
  getStatus: () => safeJson<CloudStatus>('/api/settings/cloud-status'),
  getAnnotations: () => safeJson<TopicAnnotation[]>('/api/ai/annotations'),
  saveAnnotations: (annotations: TopicAnnotation[]) =>
    safeJson('/api/ai/annotations', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(annotations),
    }),
  annotateTopics: (topics: string[], payloads: Record<string, string> = {}) =>
    safeJson<{
      annotations?: Array<{
        topic: string
        description: string
        direction: string
        example_payloads: string[]
      }>
      error?: string
    }>('/api/ai/annotations/generate', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ topics, payloads }),
    }),
}

// ─── AI Chat API ─────────────────────────────────────────────────────────────

export const chatApi = {
  send: (message: string, user_id: string) =>
    safeJson<{ reply?: string; error?: string; pending?: PendingAction }>('/api/ai/chat', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ message, user_id }),
    }),
  getHistory: () =>
    safeJson<{
      messages: Array<{ role: string; content: string; ts: string; connector?: string }>
    }>('/api/ai/chat'),
  isConfigured: () =>
    safeJson<{ has_api_key?: boolean; cloud_url?: string }>('/api/settings/cloud-config')
      .then((c) => Boolean(c.has_api_key && c.cloud_url)),
  confirm: (pending_id: string, user_id: string) =>
    safeJson<{ ok?: boolean; error?: string }>('/api/ai/chat/confirm', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ pending_id, user_id }),
    }),
  cancel: (pending_id: string, user_id: string) =>
    safeJson<{ ok?: boolean }>('/api/ai/chat/cancel', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ pending_id, user_id }),
    }),
}

// ─── Local LLM API (LM Studio) ───────────────────────────────────────────────

export const localLlmApi = {
  getConfig: () =>
    safeJson<{ enabled: boolean; url: string; model: string; error?: string }>(
      '/api/ai/local-llm/config'
    ),
  saveConfig: (config: { enabled: boolean; url: string; model: string }) =>
    safeJson<{ enabled: boolean; url: string; model: string; error?: string }>(
      '/api/ai/local-llm/config',
      {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(config),
      }
    ),
  getModels: () =>
    safeJson<{ models: string[]; error?: string }>('/api/ai/local-llm/models'),
  chat: (messages: Array<{ role: string; content: string }>, model: string) =>
    safeJson<{
      reply?: string
      error?: string
      pending_action?: PendingAction
    }>('/api/ai/local-llm/chat', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ messages, model }),
    }),
  confirm: (pending_id: string) =>
    safeJson<{ reply?: string; error?: string }>('/api/ai/local-llm/confirm', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ pending_id }),
    }),
  cancel: (pending_id: string) =>
    safeJson<{ ok?: boolean }>('/api/ai/local-llm/cancel', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ pending_id }),
    }),
}

// ─── Admin Users API ─────────────────────────────────────────────────────────

export const adminApi = {
  getUsers: () => safeJson<{ users: User[] }>('/api/admin/users'),
  createUser: (data: {
    email: string
    password: string
    firstName: string
    lastName: string
  }) =>
    safeJson<{ user?: User; error?: string }>('/api/admin/users', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(data),
    }),
  updateUser: (
    id: string,
    data: Partial<{
      firstName: string
      lastName: string
      email: string
      password: string
      role: string
    }>
  ) =>
    safeJson<{ user?: User; error?: string }>(`/api/admin/users/${enc(id)}`, {
      method: 'PATCH',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(data),
    }),
  deleteUser: (id: string) =>
    safeJson<{ ok?: boolean; error?: string }>(`/api/admin/users/${enc(id)}`, {
      method: 'DELETE',
    }),
  revokeTelegramConnector: () =>
    safeJson<{ ok?: boolean; error?: string }>('/api/settings/telegram-setup', {
      method: 'DELETE',
    }),
  revokeSlackConnector: () =>
    safeJson<{ ok?: boolean; error?: string }>('/api/settings/slack-setup', {
      method: 'DELETE',
    }),
}

// ─── Schedules API ───────────────────────────────────────────────────────────

export const schedulesApi = {
  list: () =>
    safeJson<{ jobs: ScheduledJob[]; error?: string }>('/api/ai/schedules'),
  create: (data: {
    description: string
    cron: string
    topic: string
    payload: string
    qos?: number
    retain?: boolean
  }) =>
    safeJson<{ job?: ScheduledJob; error?: string }>('/api/ai/schedules', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(data),
    }),
  delete: (id: string) =>
    safeJson<{ ok?: boolean; error?: string }>(`/api/ai/schedules/${enc(id)}`, {
      method: 'DELETE',
    }),
}

// ─── Watchers API ─────────────────────────────────────────────────────────────

export const watchersApi = {
  list: () =>
    safeJson<{ watchers: Watcher[]; error?: string }>('/api/ai/watchers'),
  events: (since?: string) =>
    safeJson<{
      events: {
        id: string
        watcher_id: string
        watcher_description: string
        message: string
        fired_at: string
      }[]
    }>(`/api/ai/watcher-events${since ? `?since=${enc(since)}` : ''}`),
  create: (data: {
    description: string
    topic: string
    condition_operator: string
    condition_value: string
    response_template: string
    condition_field?: string
    one_shot?: boolean
    cooldown_seconds?: number
    expires_after_days?: number
  }) =>
    safeJson<{ watcher?: Watcher; error?: string }>('/api/ai/watchers', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(data),
    }),
  delete: (id: string) =>
    safeJson<{ ok?: boolean; error?: string }>(`/api/ai/watchers/${enc(id)}`, {
      method: 'DELETE',
    }),
}

// ─── Smart Anomaly Detection API ─────────────────────────────────────────────

const AI_API_URL = '/api/proxy/ai'

export const aiApi = {
  getAlerts: (params?: { severity?: string; acknowledged?: boolean; limit?: number }) => {
    const qs = new URLSearchParams()
    if (params?.severity) qs.set('severity', params.severity)
    if (params?.acknowledged !== undefined)
      qs.set('acknowledged', String(params.acknowledged))
    if (params?.limit !== undefined) qs.set('limit', String(params.limit))
    const query = qs.toString() ? `?${qs}` : ''
    return request<{ alerts: AiAlert[] }>(buildUrl(AI_API_URL, `/alerts${query}`))
  },
  acknowledgeAlert: (id: string) =>
    request(buildUrl(AI_API_URL, `/alerts/${enc(id)}/acknowledge`), {
      method: 'POST',
    }),

  getAnomalies: (params?: {
    entity_id?: string
    anomaly_type?: string
    limit?: number
  }) => {
    const qs = new URLSearchParams()
    if (params?.entity_id) qs.set('entity_id', params.entity_id)
    if (params?.anomaly_type) qs.set('anomaly_type', params.anomaly_type)
    if (params?.limit !== undefined) qs.set('limit', String(params.limit))
    const query = qs.toString() ? `?${qs}` : ''
    return request<{ anomalies: AiAnomaly[] }>(
      buildUrl(AI_API_URL, `/anomalies${query}`)
    )
  },

  getEntities: (entity_type = 'topic') =>
    request<{ entity_type: string; entities: string[] }>(
      buildUrl(AI_API_URL, `/metrics/entities?entity_type=${enc(entity_type)}`)
    ),
  getMetrics: (entity_id: string, window: '1h' | '24h' = '1h', entity_type = 'topic') =>
    request<AiMetrics>(
      buildUrl(
        AI_API_URL,
        `/metrics?entity_type=${enc(entity_type)}&entity_id=${enc(entity_id)}&window=${window}`
      )
    ),

  getHealth: () =>
    request<{ status: string; tier: string }>(buildUrl(AI_API_URL, '/health')),
}

// ── Subscription API ──────────────────────────────────────────────────────────

export const subscriptionApi = {
  getSubscription: () =>
    safeJson<SubscriptionData & { error?: string }>('/api/ai/credits'),
  getPortalUrl: (returnUrl: string) =>
    safeJson<{ portal_url?: string; error?: string }>('/api/ai/billing/portal', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ return_url: returnUrl }),
    }),
  subscribe: (plan: string, returnUrl: string) =>
    safeJson<{ checkout_url?: string; error?: string; detail?: string }>(
      '/api/ai/billing/subscribe',
      {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ plan, return_url: returnUrl }),
      }
    ),
  resendVerification: () =>
    safeJson<{ message?: string; error?: string }>(
      '/api/ai/billing/resend-verification',
      { method: 'POST' }
    ),
  recoverApiKey: (email: string) =>
    safeJson<{ message?: string; error?: string }>('/api/ai/billing/recover-api-key', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ email }),
    }),
  cloudLogin: (email: string, password: string) =>
    safeJson<{
      api_key?: string
      tenant_id?: string
      detail?: string
      error?: string
    }>('/api/ai/billing/login', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ email, password }),
    }),
  forgotPassword: (email: string) =>
    safeJson<{ message?: string; error?: string }>('/api/ai/billing/forgot-password', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ email }),
    }),
}

export const creditsApi = subscriptionApi

// ─── History API ─────────────────────────────────────────────────────────────

const HISTORY_API_URL = '/api/proxy/history'

export const historyApi = {
  getStats: () =>
    request<import('@/types').HistoryStats>(buildUrl(HISTORY_API_URL, '/stats')),

  getTopics: () =>
    request<{ topics: import('@/types').HistoryTopic[] }>(
      buildUrl(HISTORY_API_URL, '/topics')
    ),

  getMessages: (params: import('@/types').HistoryQuery = {}) => {
    const qs = new URLSearchParams()
    if (params.topic) qs.set('topic', params.topic)
    if (params.search) qs.set('search', params.search)
    if (params.from_ts !== undefined) qs.set('from_ts', String(params.from_ts))
    if (params.to_ts !== undefined) qs.set('to_ts', String(params.to_ts))
    if (params.limit !== undefined) qs.set('limit', String(params.limit))
    if (params.offset !== undefined) qs.set('offset', String(params.offset))
    const suffix = qs.toString() ? `/messages?${qs}` : '/messages'
    return request<{
      total: number
      messages: import('@/types').HistoryMessage[]
    }>(buildUrl(HISTORY_API_URL, suffix))
  },

  replay: (data: { topic: string; payload?: string; qos?: number; retain?: boolean }) =>
    request<{ status: string; topic: string }>(buildUrl(HISTORY_API_URL, '/replay'), {
      method: 'POST',
      body: JSON.stringify(data),
    }),

  clearHistory: () =>
    request<{ status: string }>(buildUrl(HISTORY_API_URL, '/messages'), {
      method: 'DELETE',
    }),
}

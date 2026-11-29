import { readFileSync } from 'fs'
import { CLOUD_CONFIG_FILE, atomicWriteFileSync } from '@/lib/dataDir'

const DEFAULT_CLOUD_URL = process.env.BUNKERAI_CLOUD_URL ?? 'https://api.bunkerai.dev'

const ALLOWED_CONFIG_KEYS = new Set([
  'cloud_url',
  'ws_url',
  'api_key',
  'tenant_id',
  'telegram_bot_token',
  'telegram_connected',
  'slack_connected',
  'public_url',
  'local_llm_url',
  'local_llm_model',
  'alert_forwarding',
  'alert_min_severity',
])

function getAllowedCloudOrigins(): Set<string> {
  const raw = process.env.ALLOWED_CLOUD_URLS || ''
  const entries = raw
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean)
  entries.push(DEFAULT_CLOUD_URL)
  const origins = new Set<string>()
  for (const item of entries) {
    try {
      origins.add(new URL(item).origin)
    } catch {
      // ignore invalid entries
    }
  }
  return origins
}

export function isValidCloudUrl(urlStr: string): boolean {
  try {
    const parsed = new URL(urlStr)
    if (parsed.protocol !== 'https:') return false
    return getAllowedCloudOrigins().has(parsed.origin)
  } catch {
    return false
  }
}

export function isSafeHttpsUrl(urlStr: string): boolean {
  try {
    const parsed = new URL(urlStr)
    return parsed.protocol === 'https:'
  } catch {
    return false
  }
}

export function readCloudConfig(): Record<string, unknown> {
  try {
    return JSON.parse(readFileSync(CLOUD_CONFIG_FILE, 'utf-8'))
  } catch {
    return {}
  }
}

export function writeCloudConfig(config: Record<string, unknown>): void {
  atomicWriteFileSync(CLOUD_CONFIG_FILE, JSON.stringify(config, null, 2), 0o600)
}

export function sanitizeCloudConfigInput(
  input: Record<string, unknown>
): { data?: Record<string, unknown>; error?: string } {
  const out: Record<string, unknown> = {}
  for (const [k, v] of Object.entries(input)) {
    if (!ALLOWED_CONFIG_KEYS.has(k)) continue
    if (k === 'cloud_url') {
      if (typeof v !== 'string' || !isValidCloudUrl(v)) {
        return { error: 'Invalid or disallowed cloud_url (must be an allowed HTTPS origin)' }
      }
      out.cloud_url = v.replace(/\/+$/, '')
      continue
    }
    if (k === 'ws_url') {
      if (typeof v !== 'string' || !v.startsWith('wss://')) {
        return { error: 'ws_url must use wss://' }
      }
    }
    out[k] = v
  }
  return { data: out }
}

function maskSecret(val: unknown): string | null {
  if (typeof val !== 'string' || !val) return null
  if (val.length <= 8) return '••••••••'
  return `${val.slice(0, 4)}${'•'.repeat(12)}${val.slice(-4)}`
}

export function maskCloudConfig(cfg: Record<string, unknown>): Record<string, unknown> {
  const { api_key, telegram_bot_token, ...rest } = cfg
  return {
    ...rest,
    has_api_key: typeof api_key === 'string' && api_key.length > 0,
    masked_api_key: maskSecret(api_key),
    has_telegram_bot_token:
      typeof telegram_bot_token === 'string' && telegram_bot_token.length > 0,
    masked_telegram_bot_token: maskSecret(telegram_bot_token),
  }
}

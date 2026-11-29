import { readFileSync } from 'fs'
import { API_KEY_FILE } from '@/lib/dataDir'

export const DEFAULT_API_KEY = 'default_api_key_replace_in_production'

export function getApiKey(): string {
  try {
    const fileKey = readFileSync(API_KEY_FILE, 'utf8').trim()
    if (fileKey && fileKey !== DEFAULT_API_KEY) {
      return fileKey
    }
  } catch {
    // file missing or unreadable; fall back to env if configured
  }

  const envKey = process.env.API_KEY?.trim()
  if (envKey && envKey !== DEFAULT_API_KEY) {
    return envKey
  }

  return ''
}

export function getApiKeySource(): 'env' | 'file' | 'none' {
  if (process.env.API_KEY_LOCKED === 'true') {
    return 'env'
  }
  const envKey = process.env.API_KEY?.trim()
  if (envKey && envKey !== DEFAULT_API_KEY) {
    return 'env'
  }
  try {
    const fileKey = readFileSync(API_KEY_FILE, 'utf8').trim()
    if (fileKey && fileKey !== DEFAULT_API_KEY) {
      return 'file'
    }
  } catch {
    // ignore
  }
  return 'none'
}

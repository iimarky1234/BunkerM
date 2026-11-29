import { NextRequest, NextResponse } from 'next/server'
import { randomBytes } from 'crypto'
import { API_KEY_FILE, atomicWriteFileSync } from '@/lib/dataDir'
import { getApiKey, getApiKeySource } from '@/lib/apiKey'
import { requireAdmin } from '@/lib/serverAuth'

export const dynamic = 'force-dynamic'

export async function GET(req: NextRequest) {
  const auth = await requireAdmin(req)
  if (auth instanceof NextResponse) return auth

  const key = getApiKey()
  const source = getApiKeySource()
  const masked = key ? `${key.slice(0, 4)}...${key.slice(-4)}` : null
  return NextResponse.json({
    configured: Boolean(key),
    masked,
    source,
  })
}

export async function POST(req: NextRequest) {
  const auth = await requireAdmin(req)
  if (auth instanceof NextResponse) return auth

  const body = await req.json().catch(() => ({}))
  if (body.action !== 'regenerate') {
    return NextResponse.json({ error: 'Invalid action' }, { status: 400 })
  }

  if (getApiKeySource() === 'env') {
    return NextResponse.json(
      { error: 'API key is locked by the API_KEY environment variable. Unset it to manage keys via the UI.' },
      { status: 409 }
    )
  }

  const newKey = randomBytes(32).toString('hex')
  try {
    atomicWriteFileSync(API_KEY_FILE, newKey, 0o600)
  } catch (err) {
    console.error('[settings] Failed to write API key file:', err)
    return NextResponse.json({ error: 'Failed to persist new key' }, { status: 500 })
  }

  return NextResponse.json({
    key: newKey,
    masked: `${newKey.slice(0, 4)}...${newKey.slice(-4)}`,
    source: 'file',
    message: 'API key regenerated. Copy it now — it will not be shown in full again.',
  })
}

import { NextRequest, NextResponse } from 'next/server'
import { getApiKey } from '@/lib/apiKey'
import { requireAuth } from '@/lib/serverAuth'
import { isValidCloudUrl, readCloudConfig } from '@/lib/cloudConfig'

export const dynamic = 'force-dynamic'

const AGENT_API = 'http://127.0.0.1:1006'

export async function POST(request: NextRequest) {
  const auth = await requireAuth(request)
  if (auth instanceof NextResponse) return auth

  const { pending_id } = await request.json()
  const config = readCloudConfig()
  const cloud_url = typeof config.cloud_url === 'string' ? config.cloud_url : ''
  const cloudApiKey = typeof config.api_key === 'string' ? config.api_key : ''

  if (!cloudApiKey || !cloud_url || !isValidCloudUrl(cloud_url)) {
    return NextResponse.json({ error: 'BunkerAI Cloud not configured' }, { status: 503 })
  }

  try {
    const resp = await fetch(`${cloud_url}/chat/confirm`, {
      cache: 'no-store',
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'x-api-key': cloudApiKey },
      body: JSON.stringify({ pending_id, user_id: auth.user.id }),
    })
    const data = await resp.json()
    if (!resp.ok) return NextResponse.json(data, { status: resp.status })

    const internalApiKey = getApiKey()
    if (internalApiKey) {
      if (data.action_type === 'schedule' && data.job) {
        fetch(`${AGENT_API}/schedules`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', 'x-api-key': internalApiKey },
          body: JSON.stringify(data.job),
        }).catch(() => {})
      }

      if (data.action_type === 'watcher' && data.watcher) {
        fetch(`${AGENT_API}/watchers`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', 'x-api-key': internalApiKey },
          body: JSON.stringify(data.watcher),
        }).catch(() => {})
      }
    }

    return NextResponse.json(data)
  } catch {
    return NextResponse.json({ error: 'Cloud service unreachable' }, { status: 502 })
  }
}

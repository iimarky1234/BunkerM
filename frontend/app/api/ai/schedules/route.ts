import { NextRequest, NextResponse } from 'next/server'
import { getApiKey } from '@/lib/apiKey'
import { requireAuth } from '@/lib/serverAuth'
import { isValidCloudUrl, readCloudConfig } from '@/lib/cloudConfig'

export const dynamic = 'force-dynamic'

const AGENT_API = 'http://127.0.0.1:1006'

export async function GET(request: NextRequest) {
  const auth = await requireAuth(request)
  if (auth instanceof NextResponse) return auth

  const config = readCloudConfig()
  const cloud_url = typeof config.cloud_url === 'string' ? config.cloud_url : ''
  const cloudApiKey = typeof config.api_key === 'string' ? config.api_key : ''
  try {
    if (cloudApiKey && cloud_url && isValidCloudUrl(cloud_url)) {
      const resp = await fetch(`${cloud_url}/schedules`, {
        cache: 'no-store',
        headers: { 'x-api-key': cloudApiKey },
      })
      const data = await resp.json()
      return NextResponse.json(data, { status: resp.status })
    }
    const apiKey = getApiKey()
    if (!apiKey) {
      return NextResponse.json({ error: 'API key not configured' }, { status: 503 })
    }
    const resp = await fetch(`${AGENT_API}/schedules`, {
      headers: { 'x-api-key': apiKey },
    })
    const data = await resp.json()
    return NextResponse.json(data, { status: resp.status })
  } catch {
    return NextResponse.json({ error: 'Agent service unreachable' }, { status: 502 })
  }
}

export async function POST(request: NextRequest) {
  const auth = await requireAuth(request)
  if (auth instanceof NextResponse) return auth

  const config = readCloudConfig()
  const cloud_url = typeof config.cloud_url === 'string' ? config.cloud_url : ''
  const cloudApiKey = typeof config.api_key === 'string' ? config.api_key : ''
  try {
    const body = await request.json()
    if (cloudApiKey && cloud_url && isValidCloudUrl(cloud_url)) {
      const resp = await fetch(`${cloud_url}/schedules`, {
        cache: 'no-store',
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'x-api-key': cloudApiKey },
        body: JSON.stringify(body),
      })
      const data = await resp.json()
      return NextResponse.json(data, { status: resp.status })
    }
    const apiKey = getApiKey()
    if (!apiKey) {
      return NextResponse.json({ error: 'API key not configured' }, { status: 503 })
    }
    const resp = await fetch(`${AGENT_API}/schedules`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'x-api-key': apiKey },
      body: JSON.stringify(body),
    })
    const data = await resp.json()
    return NextResponse.json(data, { status: resp.status })
  } catch {
    return NextResponse.json({ error: 'Agent service unreachable' }, { status: 502 })
  }
}

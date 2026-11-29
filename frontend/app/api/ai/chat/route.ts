import { NextRequest, NextResponse } from 'next/server'
import { requireAuth } from '@/lib/serverAuth'
import { isValidCloudUrl, readCloudConfig } from '@/lib/cloudConfig'

export const dynamic = 'force-dynamic'

export async function GET(request: NextRequest) {
  const auth = await requireAuth(request)
  if (auth instanceof NextResponse) return auth

  const config = readCloudConfig()
  const cloud_url = typeof config.cloud_url === 'string' ? config.cloud_url : ''
  const api_key = typeof config.api_key === 'string' ? config.api_key : ''

  if (!api_key || !cloud_url || !isValidCloudUrl(cloud_url)) {
    return NextResponse.json({ messages: [] })
  }

  try {
    const resp = await fetch(`${cloud_url}/chat/history`, {
      headers: { 'x-api-key': api_key },
    })
    const data = await resp.json()
    return NextResponse.json(data)
  } catch {
    return NextResponse.json({ messages: [] })
  }
}

export async function POST(request: NextRequest) {
  const auth = await requireAuth(request)
  if (auth instanceof NextResponse) return auth

  const { message } = await request.json()
  const config = readCloudConfig()
  const cloud_url = typeof config.cloud_url === 'string' ? config.cloud_url : ''
  const api_key = typeof config.api_key === 'string' ? config.api_key : ''

  if (!api_key || !cloud_url || !isValidCloudUrl(cloud_url)) {
    return NextResponse.json({ error: 'BunkerAI Cloud not configured' }, { status: 503 })
  }

  try {
    const resp = await fetch(`${cloud_url}/chat`, {
      cache: 'no-store',
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'x-api-key': api_key },
      body: JSON.stringify({ message, user_id: auth.user.id }),
    })
    const data = await resp.json()
    return NextResponse.json(data)
  } catch {
    return NextResponse.json({ error: 'Cloud service unreachable' }, { status: 502 })
  }
}

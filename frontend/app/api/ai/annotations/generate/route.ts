import { NextRequest, NextResponse } from 'next/server'
import { requireAuth } from '@/lib/serverAuth'
import { isValidCloudUrl, readCloudConfig } from '@/lib/cloudConfig'

export const dynamic = 'force-dynamic'

export async function POST(request: NextRequest) {
  const auth = await requireAuth(request)
  if (auth instanceof NextResponse) return auth

  const { topics, payloads } = await request.json()

  if (!Array.isArray(topics) || topics.length === 0) {
    return NextResponse.json({ error: 'topics array is required' }, { status: 400 })
  }

  const config = readCloudConfig()
  const cloud_url = typeof config.cloud_url === 'string' ? config.cloud_url : ''
  const api_key = typeof config.api_key === 'string' ? config.api_key : ''
  if (!api_key || !cloud_url || !isValidCloudUrl(cloud_url)) {
    return NextResponse.json({ error: 'BunkerAI Cloud not configured' }, { status: 503 })
  }

  try {
    const resp = await fetch(`${cloud_url}/ai/annotate`, {
      cache: 'no-store',
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'x-api-key': api_key },
      body: JSON.stringify({ topics, payloads: payloads ?? {} }),
    })
    const data = await resp.json()
    if (!resp.ok) {
      return NextResponse.json({ error: data.detail ?? 'Cloud error' }, { status: 502 })
    }
    return NextResponse.json(data)
  } catch (err: unknown) {
    const msg = err instanceof Error ? err.message : String(err)
    return NextResponse.json({ error: `Cloud unreachable: ${msg}` }, { status: 502 })
  }
}

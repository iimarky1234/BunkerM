import { NextRequest, NextResponse } from 'next/server'
import { requireAdmin } from '@/lib/serverAuth'
import { isSafeHttpsUrl, isValidCloudUrl, readCloudConfig } from '@/lib/cloudConfig'

export const dynamic = 'force-dynamic'

export async function POST(request: NextRequest) {
  const auth = await requireAdmin(request)
  if (auth instanceof NextResponse) return auth

  const config = readCloudConfig()
  const cloud_url = typeof config.cloud_url === 'string' ? config.cloud_url : ''
  const api_key = typeof config.api_key === 'string' ? config.api_key : ''
  if (!api_key || !cloud_url || !isValidCloudUrl(cloud_url)) {
    return NextResponse.json({ error: 'BunkerAI Cloud not configured' }, { status: 503 })
  }
  try {
    const body = await request.json()
    const resp = await fetch(`${cloud_url}/billing/portal`, {
      cache: 'no-store',
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'x-api-key': api_key },
      body: JSON.stringify(body),
    })
    const data = await resp.json()
    if (data?.portal_url && !isSafeHttpsUrl(String(data.portal_url))) {
      return NextResponse.json({ error: 'Invalid portal URL returned' }, { status: 502 })
    }
    return NextResponse.json(data, { status: resp.status })
  } catch {
    return NextResponse.json({ error: 'Cloud service unreachable' }, { status: 502 })
  }
}

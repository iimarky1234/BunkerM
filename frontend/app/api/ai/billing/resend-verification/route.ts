import { NextRequest, NextResponse } from 'next/server'
import { requireAdmin } from '@/lib/serverAuth'
import { isValidCloudUrl, readCloudConfig } from '@/lib/cloudConfig'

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
    const resp = await fetch(`${cloud_url}/auth/resend-verification`, {
      method: 'POST',
      headers: { 'x-api-key': api_key },
      cache: 'no-store',
    })
    const data = await resp.json()
    return NextResponse.json(data, { status: resp.status })
  } catch {
    return NextResponse.json({ error: 'Cloud service unreachable' }, { status: 502 })
  }
}

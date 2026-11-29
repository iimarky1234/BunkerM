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
    return NextResponse.json({ error: 'BunkerM Cloud not configured' }, { status: 503 })
  }

  const body = await request.json()

  try {
    const resp = await fetch(`${cloud_url}/billing/checkout`, {
      cache: 'no-store',
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'x-api-key': api_key,
      },
      body: JSON.stringify(body),
    })
    const data = await resp.json()
    if (data?.checkout_url && !isSafeHttpsUrl(String(data.checkout_url))) {
      return NextResponse.json({ error: 'Invalid checkout URL returned' }, { status: 502 })
    }
    return NextResponse.json(data, { status: resp.status })
  } catch {
    return NextResponse.json({ error: 'Cloud service unreachable' }, { status: 502 })
  }
}

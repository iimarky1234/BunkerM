import { NextRequest, NextResponse } from 'next/server'
import { requireAdmin } from '@/lib/serverAuth'
import { isValidCloudUrl, readCloudConfig, writeCloudConfig } from '@/lib/cloudConfig'

export async function DELETE(request: NextRequest) {
  const auth = await requireAdmin(request)
  if (auth instanceof NextResponse) return auth

  const config = readCloudConfig()
  const cloud_url = typeof config.cloud_url === 'string' ? config.cloud_url : ''
  const api_key = typeof config.api_key === 'string' ? config.api_key : ''
  if (!cloud_url || !api_key || !isValidCloudUrl(cloud_url)) {
    return NextResponse.json({ error: 'BunkerM Cloud not configured' }, { status: 400 })
  }

  try {
    const res = await fetch(`${cloud_url}/connectors/slack`, {
      method: 'DELETE',
      headers: { 'x-api-key': api_key },
    })
    if (!res.ok && res.status !== 404) {
      const text = await res.text()
      return NextResponse.json(
        { error: `Cloud API error (${res.status}): ${text}` },
        { status: 502 }
      )
    }
  } catch (err: unknown) {
    const msg = err instanceof Error ? err.message : String(err)
    return NextResponse.json(
      { error: `Could not reach bunkerai-cloud: ${msg}` },
      { status: 502 }
    )
  }

  delete config.slack_connected
  writeCloudConfig(config)
  return NextResponse.json({ ok: true })
}

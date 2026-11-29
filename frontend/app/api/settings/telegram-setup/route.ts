import { NextRequest, NextResponse } from 'next/server'
import { requireAdmin } from '@/lib/serverAuth'
import { isValidCloudUrl, readCloudConfig, writeCloudConfig } from '@/lib/cloudConfig'

export async function POST(request: NextRequest) {
  const auth = await requireAdmin(request)
  if (auth instanceof NextResponse) return auth

  const { bot_token, public_url } = await request.json()
  if (!bot_token) {
    return NextResponse.json({ error: 'bot_token is required' }, { status: 400 })
  }

  const config = readCloudConfig()
  const cloud_url = typeof config.cloud_url === 'string' ? config.cloud_url : ''
  const api_key = typeof config.api_key === 'string' ? config.api_key : ''
  if (!cloud_url || !api_key || !isValidCloudUrl(cloud_url)) {
    return NextResponse.json(
      { error: 'Incomplete cloud config — set up BunkerAI Cloud first' },
      { status: 400 }
    )
  }

  let webhookUrl: string
  try {
    const res = await fetch(`${cloud_url}/connectors/telegram`, {
      method: 'POST',
      headers: {
        'x-api-key': api_key,
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({ bot_token }),
    })

    if (!res.ok) {
      const text = await res.text()
      return NextResponse.json(
        { error: `Cloud API error (${res.status}): ${text}` },
        { status: 502 }
      )
    }

    const data = await res.json()
    webhookUrl = data.webhook_url
  } catch (err: unknown) {
    const msg = err instanceof Error ? err.message : String(err)
    return NextResponse.json(
      { error: `Could not reach bunkerai-cloud: ${msg}` },
      { status: 502 }
    )
  }

  config.telegram_bot_token = bot_token
  config.telegram_connected = 'true'
  if (public_url) config.public_url = public_url
  writeCloudConfig(config)

  return NextResponse.json({ ok: true, webhook_url: webhookUrl })
}

export async function DELETE(request: NextRequest) {
  const auth = await requireAdmin(request)
  if (auth instanceof NextResponse) return auth

  const config = readCloudConfig()
  const cloud_url = typeof config.cloud_url === 'string' ? config.cloud_url : ''
  const api_key = typeof config.api_key === 'string' ? config.api_key : ''
  if (!cloud_url || !api_key || !isValidCloudUrl(cloud_url)) {
    return NextResponse.json({ error: 'Incomplete cloud config' }, { status: 400 })
  }

  try {
    const res = await fetch(`${cloud_url}/connectors/telegram`, {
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

  delete config.telegram_bot_token
  delete config.telegram_connected
  writeCloudConfig(config)

  return NextResponse.json({ ok: true })
}

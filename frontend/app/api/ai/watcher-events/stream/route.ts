import { NextRequest, NextResponse } from 'next/server'
import { getApiKey } from '@/lib/apiKey'
import { requireAuth } from '@/lib/serverAuth'

export const dynamic = 'force-dynamic'

const AGENT_API = 'http://127.0.0.1:1006'

export async function GET(request: NextRequest) {
  const auth = await requireAuth(request)
  if (auth instanceof NextResponse) return auth

  const encoder = new TextEncoder()
  let lastFiredAt: string | null = null
  let closed = false
  const abortController = new AbortController()

  request.signal.addEventListener('abort', () => {
    closed = true
    abortController.abort()
  })

  const stream = new ReadableStream({
    async start(controller) {
      const send = (data: object) => {
        try {
          controller.enqueue(encoder.encode(`data: ${JSON.stringify(data)}\n\n`))
        } catch {
          closed = true
        }
      }

      const initialKey = getApiKey()
      if (initialKey) {
        try {
          const resp = await fetch(`${AGENT_API}/watcher-events?limit=50`, {
            headers: { 'x-api-key': initialKey },
            signal: abortController.signal,
          })
          if (resp.ok) {
            const data = await resp.json()
            const events: { fired_at: string }[] = data.events ?? []
            if (events.length > 0) lastFiredAt = events[0].fired_at
            send({ events, initial: true })
          }
        } catch {
          // ignore
        }
      }

      while (!closed) {
        await new Promise((r) => setTimeout(r, 2000))
        if (closed) break

        try {
          controller.enqueue(encoder.encode(': heartbeat\n\n'))
        } catch {
          break
        }

        const apiKey = getApiKey()
        if (!apiKey) continue

        try {
          const url = lastFiredAt
            ? `${AGENT_API}/watcher-events?since=${encodeURIComponent(lastFiredAt)}&limit=20`
            : `${AGENT_API}/watcher-events?limit=20`
          const resp = await fetch(url, {
            headers: { 'x-api-key': apiKey },
            signal: abortController.signal,
          })
          if (resp.ok) {
            const data = await resp.json()
            const newEvents: { fired_at: string }[] = data.events ?? []
            if (newEvents.length > 0) {
              lastFiredAt = newEvents[0].fired_at
              send({ events: newEvents, initial: false })
            }
          }
        } catch {
          // ignore
        }
      }

      try {
        controller.close()
      } catch {
        // ignore
      }
    },
    cancel() {
      closed = true
      abortController.abort()
    },
  })

  return new Response(stream, {
    headers: {
      'Content-Type': 'text/event-stream',
      'Cache-Control': 'no-cache, no-transform',
      Connection: 'keep-alive',
      'X-Accel-Buffering': 'no',
    },
  })
}

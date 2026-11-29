import fs from 'fs'
import path from 'path'

export const DATA_DIR = process.env.DATA_DIR || path.join(process.cwd(), 'data')
export const USERS_FILE = path.join(DATA_DIR, 'users.json')
export const API_KEY_FILE = path.join(DATA_DIR, '.api_key')
export const AUTH_SECRET_FILE = path.join(DATA_DIR, '.auth_secret')
export const CLOUD_CONFIG_FILE = path.join(DATA_DIR, 'bunkerai_config.json')
export const ANNOTATIONS_FILE = path.join(DATA_DIR, 'topic_annotations.json')

export function ensureDataDir(): void {
  if (!fs.existsSync(DATA_DIR)) {
    fs.mkdirSync(DATA_DIR, { recursive: true, mode: 0o700 })
  }
}

export function atomicWriteFileSync(
  filePath: string,
  content: string,
  mode = 0o600
): void {
  const dir = path.dirname(filePath)
  if (!fs.existsSync(dir)) {
    fs.mkdirSync(dir, { recursive: true, mode: 0o700 })
  }
  const tmpPath = path.join(
    dir,
    `.${path.basename(filePath)}.${process.pid}.${Date.now()}.tmp`
  )
  try {
    fs.writeFileSync(tmpPath, content, { encoding: 'utf8', mode })
    fs.chmodSync(tmpPath, mode)
    fs.renameSync(tmpPath, filePath)
  } catch (err) {
    try {
      if (fs.existsSync(tmpPath)) fs.unlinkSync(tmpPath)
    } catch {
      // ignore cleanup error
    }
    throw err
  }
}

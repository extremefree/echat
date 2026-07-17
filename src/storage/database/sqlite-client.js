/**
 * SQLite 数据库客户端
 * 使用 better-sqlite3（同步 API，性能极佳）
 * 数据存储在 data/chat.db 单文件
 *
 * 此文件为纯 CJS（.js），避免 tsx ESM 转换导致 better-sqlite3 原生模块无法加载
 */
const { mkdirSync, accessSync, constants: FSC } = require('fs');
const { dirname, join } = require('path');
const Database = require('better-sqlite3');

let dbInstance = null;

function resolveDbPath() {
  const fromEnv = process.env.SQLITE_DB_PATH;
  if (fromEnv) return fromEnv;

  // 从当前文件位置回溯找项目根目录
  let dir = __dirname;
  for (let i = 0; i < 10; i++) {
    try {
      accessSync(join(dir, 'package.json'), FSC.R_OK);
      return join(dir, 'data', 'chat.db');
    } catch { }
    dir = dirname(dir);
  }
  return join(process.cwd(), 'data', 'chat.db');
}

function ensureDir(filePath) {
  const dir = dirname(filePath);
  try {
    mkdirSync(dir, { recursive: true });
  } catch { }
}

function getDb() {
  if (dbInstance) return dbInstance;

  const dbPath = resolveDbPath();
  ensureDir(dbPath);
  dbInstance = new Database(dbPath);

  // WAL 模式提升并发性能
  dbInstance.pragma('journal_mode = WAL');

  // 初始化所有表
  initTables(dbInstance);

  return dbInstance;
}

function initTables(db) {
  db.exec(`
    CREATE TABLE IF NOT EXISTS chat_users (
      id TEXT PRIMARY KEY,
      username TEXT UNIQUE NOT NULL,
      password_hash TEXT NOT NULL,
      password2_hash TEXT,
      password3_hash TEXT,
      email TEXT,
      role TEXT NOT NULL DEFAULT 'user',
      muted INTEGER NOT NULL DEFAULT 0,
      hardware_id TEXT,
      last_login_at TEXT,
      last_login_ip TEXT,
      created_at TEXT NOT NULL DEFAULT (datetime('now'))
    );

    CREATE TABLE IF NOT EXISTS chat_sessions (
      id TEXT PRIMARY KEY,
      user_id TEXT NOT NULL REFERENCES chat_users(id),
      token TEXT UNIQUE NOT NULL,
      device_id TEXT,
      page_token TEXT,
      ip_address TEXT,
      user_agent TEXT,
      hardware_id TEXT,
      last_active_at TEXT,
      expires_at TEXT,
      created_at TEXT NOT NULL DEFAULT (datetime('now'))
    );

    CREATE TABLE IF NOT EXISTS chat_messages (
      id TEXT PRIMARY KEY,
      username TEXT NOT NULL,
      content TEXT NOT NULL,
      user_id TEXT REFERENCES chat_users(id),
      recalled INTEGER NOT NULL DEFAULT 0,
      type TEXT NOT NULL DEFAULT 'text',
      file_url TEXT,
      file_name TEXT,
      file_size INTEGER,
      created_at TEXT NOT NULL DEFAULT (datetime('now'))
    );

    CREATE TABLE IF NOT EXISTS ip_bans (
      id TEXT PRIMARY KEY DEFAULT (lower(hex(randomblob(16)))),
      ip_address TEXT UNIQUE NOT NULL,
      reason TEXT,
      banned_by TEXT,
      created_at TEXT NOT NULL DEFAULT (datetime('now'))
    );

    CREATE TABLE IF NOT EXISTS login_attempts (
      id TEXT PRIMARY KEY DEFAULT (lower(hex(randomblob(16)))),
      identifier TEXT NOT NULL,
      ip_address TEXT NOT NULL,
      success INTEGER NOT NULL DEFAULT 0,
      created_at TEXT NOT NULL DEFAULT (datetime('now'))
    );

    CREATE TABLE IF NOT EXISTS admin_audit_logs (
      id TEXT PRIMARY KEY DEFAULT (lower(hex(randomblob(16)))),
      admin_username TEXT NOT NULL,
      admin_id TEXT NOT NULL,
      action TEXT NOT NULL,
      target_type TEXT,
      target_value TEXT,
      detail TEXT,
      ip_address TEXT,
      created_at TEXT NOT NULL DEFAULT (datetime('now'))
    );

    CREATE TABLE IF NOT EXISTS muted_devices (
      id TEXT PRIMARY KEY DEFAULT (lower(hex(randomblob(16)))),
      device_id TEXT UNIQUE NOT NULL,
      created_at TEXT NOT NULL DEFAULT (datetime('now'))
    );

    CREATE TABLE IF NOT EXISTS banned_devices (
      id TEXT PRIMARY KEY DEFAULT (lower(hex(randomblob(16)))),
      device_id TEXT UNIQUE NOT NULL,
      created_at TEXT NOT NULL DEFAULT (datetime('now'))
    );

    CREATE TABLE IF NOT EXISTS banned_usernames (
      id TEXT PRIMARY KEY DEFAULT (lower(hex(randomblob(16)))),
      username TEXT UNIQUE NOT NULL,
      created_at TEXT NOT NULL DEFAULT (datetime('now'))
    );
  `);
}

// 生成 UUID (v4)
function uuid() {
  const { randomBytes } = require('crypto');
  const bytes = randomBytes(16);
  bytes[6] = (bytes[6] & 0x0f) | 0x40; // version 4
  bytes[8] = (bytes[8] & 0x3f) | 0x80; // variant 10
  const hex = bytes.toString('hex');
  return [
    hex.slice(0, 8),
    hex.slice(8, 12),
    hex.slice(12, 16),
    hex.slice(16, 20),
    hex.slice(20, 32)
  ].join('-');
}

// 获取当前 UTC 时间字符串（SQLite datetime 格式）
function now() {
  return new Date().toISOString().replace('T', ' ').replace(/\.\d+Z$/, '');
}

module.exports = { getDb, Database, uuid, now };

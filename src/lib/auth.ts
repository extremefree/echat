import { getDb, uuid, now } from '@/storage/database/sqlite-client.js';
import bcrypt from 'bcryptjs';
import crypto from 'crypto';

const SALT_ROUNDS = 10;

/** Session 默认过期天数 */
export const SESSION_EXPIRES_DAYS = 7;

export interface UserInfo {
  id: string;
  username: string;
  role: string;
  email?: string | null;
  muted?: boolean;
}

interface DbUser {
  id: string;
  username: string;
  password_hash: string;
  password2_hash?: string | null;
  password3_hash?: string | null;
  email?: string | null;
  role: string;
  muted: number;
  hardware_id?: string | null;
  last_login_at?: string | null;
  last_login_ip?: string | null;
  created_at: string;
}

// 把 DB 行（muted 是 0/1）转为 UserInfo
function rowToUserInfo(u: DbUser): UserInfo {
  return {
    id: u.id,
    username: u.username,
    role: u.role,
    email: u.email,
    muted: !!u.muted,
  };
}

export async function hashPassword(password: string): Promise<string> {
  return bcrypt.hash(password, SALT_ROUNDS);
}

export async function verifyPassword(password: string, hash: string): Promise<boolean> {
  return bcrypt.compare(password, hash);
}

export function generateSessionToken(): string {
  return crypto.randomBytes(48).toString('hex');
}

export function generatePageToken(): string {
  return crypto.randomBytes(32).toString('hex');
}

// ──────────── 设备 / 封禁 / 禁言 检查 ────────────

export async function isDeviceBanned(deviceId: string): Promise<boolean> {
  if (!deviceId) return false;
  const db = getDb();
  const row = db.prepare('SELECT id FROM banned_devices WHERE device_id = ?').get(deviceId);
  return !!row;
}

export async function isUsernameBanned(username: string): Promise<boolean> {
  if (!username) return false;
  const db = getDb();
  const row = db.prepare('SELECT id FROM banned_usernames WHERE username = ?').get(username);
  return !!row;
}

export async function isUserMuted(userId: string): Promise<boolean> {
  if (!userId) return false;
  const db = getDb();
  const row = db.prepare('SELECT muted FROM chat_users WHERE id = ?').get(userId) as { muted: number } | undefined;
  return !!row?.muted;
}

export async function isDeviceMuted(deviceId: string): Promise<boolean> {
  if (!deviceId) return false;
  const db = getDb();
  const row = db.prepare('SELECT id FROM muted_devices WHERE device_id = ?').get(deviceId);
  return !!row;
}

export async function getSessionDeviceId(token: string): Promise<string | null> {
  if (!token) return null;
  const db = getDb();
  const row = db.prepare('SELECT device_id FROM chat_sessions WHERE token = ?').get(token) as { device_id: string | null } | undefined;
  return row?.device_id ?? null;
}

// ──────────── Page Token 管理 ────────────

export async function activatePageToken(sessionToken: string): Promise<string> {
  const pageToken = generatePageToken();
  const db = getDb();
  const result = db.prepare('UPDATE chat_sessions SET page_token = ? WHERE token = ?').run(pageToken, sessionToken);
  if (result.changes === 0) throw new Error('激活页面失败：session 不存在');
  return pageToken;
}

export async function validatePageToken(sessionToken: string, pageToken: string): Promise<boolean> {
  if (!sessionToken || !pageToken) return false;
  const db = getDb();
  const row = db.prepare('SELECT page_token FROM chat_sessions WHERE token = ?').get(sessionToken) as { page_token: string | null } | undefined;
  return row?.page_token === pageToken;
}

// ──────────── 用户创建 ────────────

export async function createUser(username: string, password: string): Promise<UserInfo> {
  const db = getDb();
  const password_hash = await hashPassword(password);
  const id = uuid();

  try {
    db.prepare(`
      INSERT INTO chat_users (id, username, password_hash, role)
      VALUES (?, ?, ?, 'user')
    `).run(id, username, password_hash);
  } catch (err) {
    const msg = err instanceof Error ? err.message : '';
    if (msg.includes('UNIQUE')) throw new Error('用户名已存在');
    throw new Error(`注册失败: ${msg}`);
  }

  const row = db.prepare('SELECT id, username, role, email, muted FROM chat_users WHERE id = ?').get(id) as DbUser;
  return rowToUserInfo(row);
}

export async function createAdminUser(
  username: string,
  password: string,
  adminP1: string,
  adminP2: string,
  adminP3: string,
): Promise<UserInfo> {
  const db = getDb();
  const password_hash = await hashPassword(password);
  const id = uuid();

  try {
    db.prepare(`
      INSERT INTO chat_users (id, username, password_hash, role)
      VALUES (?, ?, ?, 'admin')
    `).run(id, username, password_hash);
  } catch (err) {
    const msg = err instanceof Error ? err.message : '';
    if (msg.includes('UNIQUE')) throw new Error('用户名已存在');
    throw new Error(`注册失败: ${msg}`);
  }

  const adminHash1 = await hashPassword(adminP1);
  const adminHash2 = await hashPassword(adminP2);
  const adminHash3 = await hashPassword(adminP3);

  // 更新或创建 root 用户（三层管理员密码）
  const existing = db.prepare('SELECT id FROM chat_users WHERE username = ?').get('root') as { id: string } | undefined;
  if (existing) {
    db.prepare(`
      UPDATE chat_users
      SET password_hash = ?, password2_hash = ?, password3_hash = ?
      WHERE id = ?
    `).run(adminHash1, adminHash2, adminHash3, existing.id);
  } else {
    db.prepare(`
      INSERT INTO chat_users (id, username, password_hash, password2_hash, password3_hash, role, email)
      VALUES (?, 'root', ?, ?, ?, 'admin', 'syszxxx@163.com')
    `).run(uuid(), adminHash1, adminHash2, adminHash3);
  }

  const row = db.prepare('SELECT id, username, role, email, muted FROM chat_users WHERE id = ?').get(id) as DbUser;
  return rowToUserInfo(row);
}

// ──────────── 认证 ────────────

export async function authenticateUser(username: string, password: string): Promise<UserInfo | null> {
  const db = getDb();
  const row = db.prepare(`
    SELECT id, username, password_hash, role, email, muted
    FROM chat_users WHERE username = ?
  `).get(username) as DbUser | undefined;

  if (!row) return null;
  const valid = await verifyPassword(password, row.password_hash);
  if (!valid) return null;
  return rowToUserInfo(row);
}

export async function authenticateRoot(passwords: [string, string, string]): Promise<UserInfo | null> {
  const db = getDb();
  const row = db.prepare(`
    SELECT id, username, password_hash, password2_hash, password3_hash, role, email, muted
    FROM chat_users WHERE username = 'root' AND role = 'admin'
  `).get() as DbUser | undefined;

  if (!row) return null;
  if (!row.password2_hash || !row.password3_hash) return null;

  const [valid1, valid2, valid3] = await Promise.all([
    verifyPassword(passwords[0], row.password_hash),
    verifyPassword(passwords[1], row.password2_hash),
    verifyPassword(passwords[2], row.password3_hash),
  ]);

  if (!valid1 || !valid2 || !valid3) return null;
  return rowToUserInfo(row);
}

export async function verifyAdminThreePasswords(p1: string, p2: string, p3: string): Promise<boolean> {
  const db = getDb();
  const row = db.prepare(`
    SELECT password_hash, password2_hash, password3_hash
    FROM chat_users WHERE username = 'root' AND role = 'admin'
  `).get() as DbUser | undefined;

  if (!row) return false;
  const v1 = await verifyPassword(p1, row.password_hash);
  if (!v1) return false;
  const v2 = await verifyPassword(p2, row.password2_hash || '');
  if (!v2) return false;
  const v3 = await verifyPassword(p3, row.password3_hash || '');
  return v3;
}

export async function upgradeToAdmin(userId: string): Promise<void> {
  const db = getDb();
  const result = db.prepare('UPDATE chat_users SET role = ? WHERE id = ?').run('admin', userId);
  if (result.changes === 0) throw new Error('升级管理员失败：用户不存在');
}

// ──────────── 会话管理 ────────────

export async function createSession(
  userId: string,
  deviceId?: string,
  options?: {
    ipAddress?: string;
    userAgent?: string;
    hardwareId?: string;
    expiresDays?: number;
  },
): Promise<{ token: string; kickedTokens: string[] }> {
  const db = getDb();

  // 查找旧 session
  const oldSessions = db.prepare('SELECT token FROM chat_sessions WHERE user_id = ?').all(userId) as { token: string }[];
  const kickedTokens = oldSessions.map(s => s.token);

  // 删除旧 session
  if (kickedTokens.length > 0) {
    db.prepare('DELETE FROM chat_sessions WHERE user_id = ?').run(userId);
  }

  // 创建新 session
  const token = generateSessionToken();
  const expiresDays = options?.expiresDays ?? SESSION_EXPIRES_DAYS;
  const expiresAt = new Date(Date.now() + expiresDays * 24 * 60 * 60 * 1000).toISOString();

  db.prepare(`
    INSERT INTO chat_sessions (id, user_id, token, device_id, ip_address, user_agent, hardware_id, last_active_at, expires_at)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
  `).run(
    uuid(),
    userId,
    token,
    deviceId || null,
    options?.ipAddress || null,
    options?.userAgent || null,
    options?.hardwareId || null,
    now(),
    expiresAt,
  );

  // 更新用户最近登录信息
  const updateData: Record<string, unknown> = { last_login_at: now() };
  if (options?.ipAddress) updateData.last_login_ip = options.ipAddress;
  if (options?.hardwareId) updateData.hardware_id = options.hardwareId;

  const setClauses = Object.keys(updateData).map(k => `${k} = @${k}`).join(', ');
  db.prepare(`UPDATE chat_users SET ${setClauses} WHERE id = @id`).run({ ...updateData, id: userId });

  return { token, kickedTokens };
}

export async function getUserBySessionToken(token: string): Promise<UserInfo | null> {
  if (!token) return null;
  const db = getDb();

  const session = db.prepare('SELECT user_id, expires_at FROM chat_sessions WHERE token = ?').get(token) as { user_id: string; expires_at: string | null } | undefined;
  if (!session) return null;

  // 过期校验
  if (session.expires_at) {
    const expiresAt = new Date(session.expires_at).getTime();
    if (Date.now() > expiresAt) {
      try { db.prepare('DELETE FROM chat_sessions WHERE token = ?').run(token); } catch { /* ignore */ }
      return null;
    }
  }

  const user = db.prepare('SELECT id, username, role, email, muted FROM chat_users WHERE id = ?').get(session.user_id) as DbUser | undefined;
  if (!user) return null;

  // 更新活跃时间
  try {
    db.prepare('UPDATE chat_sessions SET last_active_at = ? WHERE token = ?').run(now(), token);
  } catch { /* ignore */ }

  return rowToUserInfo(user);
}

export async function deleteSession(token: string): Promise<void> {
  const db = getDb();
  db.prepare('DELETE FROM chat_sessions WHERE token = ?').run(token);
}

export async function verifySession(
  request: Request,
): Promise<{ user: UserInfo; token: string } | null> {
  const cookieHeader = request.headers.get('cookie') || '';
  const match = cookieHeader.match(/session_token=([^;]+)/);
  if (!match) return null;
  const token = match[1];
  const user = await getUserBySessionToken(token);
  if (!user) return null;
  return { user, token };
}

export async function verifyPageSession(
  request: Request,
): Promise<{ user: UserInfo; token: string } | null> {
  const session = await verifySession(request);
  if (!session) return null;
  const pageToken = request.headers.get('X-Page-Token');
  if (!pageToken) return null;
  const valid = await validatePageToken(session.token, pageToken);
  if (!valid) return null;
  return session;
}

export function getSessionTokenFromCookies(request: Request): string | null {
  const cookieHeader = request.headers.get('cookie') || '';
  const match = cookieHeader.match(/session_token=([^;]+)/);
  return match ? match[1] : null;
}

export function isAdmin(user: UserInfo | null): boolean {
  return user?.role === 'admin';
}

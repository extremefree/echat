/**
 * 安全工具：IP 提取、密码强度、速率限制、IP 封禁
 */
import { getDb, uuid } from '@/storage/database/sqlite-client.js';

// ──────────── IP 提取 ────────────

/** 从请求中提取真实客户端 IP（支持代理/CDN） */
export function getClientIp(request: Request): string {
  const headers = request.headers;
  // 优先级：CF-Connecting-IP > X-Real-IP > X-Forwarded-For 第一段 > remoteAddr
  const cf = headers.get('cf-connecting-ip');
  if (cf) return cf.trim();

  const real = headers.get('x-real-ip');
  if (real) return real.trim();

  const forwarded = headers.get('x-forwarded-for');
  if (forwarded) {
    const first = forwarded.split(',')[0]?.trim();
    if (first) return first;
  }

  return 'unknown';
}

// ──────────── 密码强度 ────────────

export interface PasswordStrength {
  ok: boolean;
  reason?: string;
}

/** 校验密码强度：最少 8 位，包含字母和数字 */
export function validatePasswordStrength(password: string): PasswordStrength {
  if (!password || password.length < 8) {
    return { ok: false, reason: '密码长度至少 8 位' };
  }
  if (password.length > 128) {
    return { ok: false, reason: '密码长度不能超过 128 位' };
  }
  if (!/[a-zA-Z]/.test(password)) {
    return { ok: false, reason: '密码必须包含字母' };
  }
  if (!/[0-9]/.test(password)) {
    return { ok: false, reason: '密码必须包含数字' };
  }
  return { ok: true };
}

/** 用户名合法性 */
export function validateUsername(username: string): { ok: boolean; reason?: string } {
  if (!username || username.length < 2 || username.length > 50) {
    return { ok: false, reason: '用户名长度应为 2-50 个字符' };
  }
  // 禁止特殊字符（防止注入）
  if (!/^[a-zA-Z0-9_\u4e00-\u9fa5.-]+$/.test(username)) {
    return { ok: false, reason: '用户名只能包含字母、数字、下划线、中文、点、横线' };
  }
  return { ok: true };
}

// ──────────── 速率限制 ────────────

const MAX_ATTEMPTS = 5;
const WINDOW_MINUTES = 15;

interface LoginAttemptRecord {
  count: number;
  firstAt: number;
}

// 内存级快速限流（按进程，足以阻挡大多数暴力破解）
const memoryAttempts = new Map<string, LoginAttemptRecord>();

/** 检查是否被限流（被锁定） */
export function isRateLimited(identifier: string): boolean {
  cleanupMemoryAttempts();
  const rec = memoryAttempts.get(identifier);
  if (!rec) return false;
  return rec.count >= MAX_ATTEMPTS;
}

/** 获取剩余锁定秒数 */
export function getRateLimitRemaining(identifier: string): number {
  const rec = memoryAttempts.get(identifier);
  if (!rec) return 0;
  if (rec.count < MAX_ATTEMPTS) return 0;
  const elapsedMs = Date.now() - rec.firstAt;
  const windowMs = WINDOW_MINUTES * 60 * 1000;
  return Math.max(0, Math.ceil((windowMs - elapsedMs) / 1000));
}

/** 记录一次失败尝试 */
export function recordFailedAttempt(identifier: string): void {
  const now = Date.now();
  const windowMs = WINDOW_MINUTES * 60 * 1000;
  const existing = memoryAttempts.get(identifier);

  if (!existing || (now - existing.firstAt) > windowMs) {
    memoryAttempts.set(identifier, { count: 1, firstAt: now });
  } else {
    existing.count += 1;
  }
}

/** 成功登录后清除计数 */
export function clearAttempts(identifier: string): void {
  memoryAttempts.delete(identifier);
}

function cleanupMemoryAttempts(): void {
  const now = Date.now();
  const windowMs = WINDOW_MINUTES * 60 * 1000;
  for (const [key, rec] of memoryAttempts.entries()) {
    if (now - rec.firstAt > windowMs) {
      memoryAttempts.delete(key);
    }
  }
}

// ──────────── 持久化登录尝试到 DB（用于审计/分析）────────────

export async function logLoginAttempt(
  identifier: string,
  ipAddress: string,
  success: boolean,
): Promise<void> {
  try {
    const db = getDb();
    db.prepare(`
      INSERT INTO login_attempts (id, identifier, ip_address, success)
      VALUES (?, ?, ?, ?)
    `).run(
      uuid(),
      identifier,
      ipAddress || null,
      success ? 1 : 0,
    );
  } catch {
    // 不阻塞主流程
  }
}

// ──────────── IP 封禁 ────────────

/** 检查 IP 是否被封禁 */
export async function isIpBanned(ipAddress: string): Promise<boolean> {
  if (!ipAddress || ipAddress === 'unknown') return false;
  const db = getDb();
  const row = db.prepare('SELECT id FROM ip_bans WHERE ip_address = ?').get(ipAddress);
  return !!row;
}

// ──────────── 内容安全 ────────────

/** 消息长度限制 */
export const MAX_MESSAGE_LENGTH = 2000;

/** 清理消息内容：截断 + 去除零宽字符（防隐藏攻击） */
export function sanitizeMessageContent(content: string): string {
  if (!content) return '';
  // 移除零宽字符
  let cleaned = content.replace(/[\u200B-\u200D\uFEFF]/g, '');
  // 截断
  if (cleaned.length > MAX_MESSAGE_LENGTH) {
    cleaned = cleaned.substring(0, MAX_MESSAGE_LENGTH);
  }
  return cleaned;
}

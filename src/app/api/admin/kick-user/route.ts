import { NextRequest, NextResponse } from 'next/server';
import { getDb } from '@/storage/database/sqlite-client.js';
import { verifyPageSession, isAdmin } from '@/lib/auth';
import { getClientIp } from '@/lib/security';
import { writeAuditLog } from '@/lib/audit';

/** POST /api/admin/kick-user — 强制下线指定用户
 *  Body: { username: string, reason?: string }
 *  会清除该用户的所有 session 并通过 WS 踢出连接
 */
export async function POST(request: NextRequest) {
  try {
    const session = await verifyPageSession(request);
    if (!session) {
      return NextResponse.json({ error: '未登录或页面已失效' }, { status: 401 });
    }

    if (!isAdmin(session.user)) {
      return NextResponse.json({ error: '权限不足' }, { status: 403 });
    }

    const { username, reason } = await request.json() as { username: string; reason?: string };
    if (!username) {
      return NextResponse.json({ error: '缺少用户名' }, { status: 400 });
    }

    // 不能踢自己
    if (username === session.user.username) {
      return NextResponse.json({ error: '不能强制下线自己' }, { status: 400 });
    }

    const db = getDb();

    // 查询目标用户
    const target = db.prepare('SELECT id, role FROM chat_users WHERE username = ?').get(username) as
      | { id: string; role: string }
      | undefined;

    if (!target) {
      return NextResponse.json({ error: '用户不存在' }, { status: 404 });
    }

    // 保护其他管理员（仅 root 可以踢其他管理员）
    if (target.role === 'admin' && session.user.username !== 'root') {
      return NextResponse.json({ error: '不能强制下线其他管理员' }, { status: 403 });
    }

    // 删除该用户的所有 session
    db.prepare('DELETE FROM chat_sessions WHERE user_id = ?').run(target.id);

    // 通过 WS 踢出
    const broadcast = (globalThis as Record<string, unknown>).__chatBroadcast as {
      kickByUsername?: (username: string, reason?: string) => void;
    } | undefined;
    broadcast?.kickByUsername?.(username, reason || '你已被管理员强制下线');

    // 审计
    await writeAuditLog({
      adminId: session.user.id,
      adminUsername: session.user.username,
      action: 'kick_user',
      targetType: 'user',
      targetValue: username,
      detail: reason || '',
      ipAddress: getClientIp(request),
    });

    return NextResponse.json({ success: true, username });
  } catch (err) {
    console.error('强制下线失败:', err);
    return NextResponse.json({ error: '强制下线失败' }, { status: 500 });
  }
}

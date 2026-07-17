import { NextRequest, NextResponse } from 'next/server';
import { getDb } from '@/storage/database/sqlite-client.js';
import { verifyPageSession, isAdmin } from '@/lib/auth';

/** POST /api/chat/recall — 撤回消息
 *  普通用户：只能撤回20分钟内自己发的消息
 *  root：可以撤回任何消息
 */
export async function POST(request: NextRequest) {
  try {
    const session = await verifyPageSession(request);
    if (!session) {
      return NextResponse.json({ error: '未登录或页面已失效' }, { status: 401 });
    }

    const { messageId } = await request.json() as { messageId: string };
    if (!messageId) {
      return NextResponse.json({ error: '缺少消息ID' }, { status: 400 });
    }

    const db = getDb();

    // 查找消息
    const message = db.prepare(`
      SELECT id, username, user_id, created_at, recalled
      FROM chat_messages WHERE id = ?
    `).get(messageId) as
      | { id: string; username: string; user_id: string | null; created_at: string; recalled: number }
      | undefined;

    if (!message) {
      return NextResponse.json({ error: '消息不存在' }, { status: 404 });
    }

    if (message.recalled) {
      return NextResponse.json({ error: '消息已被撤回' }, { status: 400 });
    }

    const isRoot = isAdmin(session.user);

    // 非root用户：检查是否为自己的消息 + 20分钟限制
    if (!isRoot) {
      if (message.user_id !== session.user.id) {
        return NextResponse.json({ error: '只能撤回自己的消息' }, { status: 403 });
      }

      const msgTime = new Date(message.created_at).getTime();
      const now = Date.now();
      const twentyMinutes = 20 * 60 * 1000;

      if (now - msgTime > twentyMinutes) {
        return NextResponse.json({ error: '只能撤回20分钟内的消息' }, { status: 403 });
      }
    }

    // 标记消息为已撤回
    db.prepare('UPDATE chat_messages SET recalled = 1 WHERE id = ?').run(messageId);

    // 广播撤回事件
    const broadcast = (globalThis as Record<string, unknown>).__chatBroadcast as {
      broadcastRecallMessage?: (messageId: string, username: string) => void;
    } | undefined;
    broadcast?.broadcastRecallMessage?.(messageId, message.username);

    return NextResponse.json({
      success: true,
      messageId,
      username: message.username,
    });
  } catch (err) {
    console.error('撤回消息失败:', err);
    return NextResponse.json({ error: '撤回消息失败' }, { status: 500 });
  }
}

import { NextRequest, NextResponse } from 'next/server';
import { getDb } from '@/storage/database/sqlite-client.js';
import { verifyPageSession, isAdmin } from '@/lib/auth';

/** DELETE /api/admin/messages — 删除指定消息（admin only） */
export async function DELETE(request: NextRequest) {
  try {
    const session = await verifyPageSession(request);
    if (!session) {
      return NextResponse.json({ error: '未登录或页面已失效' }, { status: 401 });
    }

    if (!isAdmin(session.user)) {
      return NextResponse.json({ error: '权限不足' }, { status: 403 });
    }

    let messageId = '';
    try {
      const body = await request.json() as { messageId: string };
      messageId = body.messageId;
    } catch {
      // DELETE 请求可能没有 body
    }
    if (!messageId) {
      return NextResponse.json({ error: '缺少消息ID' }, { status: 400 });
    }

    const db = getDb();
    db.prepare('DELETE FROM chat_messages WHERE id = ?').run(messageId);

    // 广播事件
    const broadcast = (globalThis as Record<string, unknown>).__chatBroadcast as {
      broadcastAdminChange?: () => void;
    } | undefined;
    broadcast?.broadcastAdminChange?.();

    return NextResponse.json({ success: true, messageId });
  } catch (err) {
    console.error('删除消息失败:', err);
    return NextResponse.json({ error: '删除消息失败' }, { status: 500 });
  }
}

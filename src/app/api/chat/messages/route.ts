import { NextRequest, NextResponse } from 'next/server';
import { getDb } from '@/storage/database/sqlite-client.js';
import { verifyPageSession, isAdmin } from '@/lib/auth';

interface MessageRow {
  id: string;
  username: string;
  content: string;
  created_at: string;
  recalled: number;
  user_id: string | null;
  file_url: string | null;
  file_name: string | null;
  file_size: number | null;
}

/** GET /api/chat/messages — 获取聊天历史记录 */
export async function GET(request: NextRequest) {
  try {
    const session = await verifyPageSession(request);
    if (!session) {
      return NextResponse.json({ error: '未登录或页面已失效' }, { status: 401 });
    }

    const db = getDb();
    const { searchParams } = new URL(request.url);
    const limit = Math.min(parseInt(searchParams.get('limit') || '50', 10), 200);
    const before = searchParams.get('before'); // cursor: 加载更早的消息

    const selectCols = 'id, username, content, created_at, recalled, user_id, file_url, file_name, file_size';
    const rows = (before
      ? db.prepare(`
          SELECT ${selectCols}
          FROM chat_messages
          WHERE created_at < ?
          ORDER BY created_at DESC
          LIMIT ?
        `).all(before, limit + 1)
      : db.prepare(`
          SELECT ${selectCols}
          FROM chat_messages
          ORDER BY created_at DESC
          LIMIT ?
        `).all(limit + 1)) as MessageRow[];

    const hasMore = rows.length > limit;
    const messages = hasMore ? rows.slice(0, limit) : rows;
    // 翻转为时间正序
    messages.reverse();

    const isRoot = isAdmin(session.user);

    return NextResponse.json({
      messages: messages.map(m => ({
        id: m.id,
        username: m.username,
        content: m.recalled ? '' : m.content,
        created_at: m.created_at,
        recalled: !!m.recalled,
        // 文件信息（撤回的也隐藏文件）
        ...(m.file_url && !m.recalled ? {
          fileUrl: m.file_url,
          fileName: m.file_name,
          fileSize: m.file_size,
        } : {}),
        // root 可见原始内容和 user_id
        ...(isRoot && m.recalled ? { _original_content: m.content } : {}),
        ...(isRoot ? { user_id: m.user_id } : {}),
      })),
      hasMore,
    });
  } catch (err) {
    console.error('获取聊天记录失败:', err);
    return NextResponse.json({ error: '获取聊天记录失败' }, { status: 500 });
  }
}

/** DELETE /api/chat/messages — 删除全部聊天记录（仅管理员） */
export async function DELETE(request: NextRequest) {
  try {
    const session = await verifyPageSession(request);
    if (!session) {
      return NextResponse.json({ error: '未登录或页面已失效' }, { status: 401 });
    }

    if (!isAdmin(session.user)) {
      return NextResponse.json({ error: '仅管理员可清空聊天记录' }, { status: 403 });
    }

    const db = getDb();
    // 删除所有消息
    db.prepare('DELETE FROM chat_messages').run();

    // 通过 WS 广播清空消息事件
    const broadcast = (globalThis as Record<string, unknown>).__chatBroadcast as {
      broadcastClearMessages?: () => void;
    } | undefined;
    broadcast?.broadcastClearMessages?.();

    return NextResponse.json({ success: true });
  } catch (err) {
    console.error('删除聊天记录失败:', err);
    return NextResponse.json({ error: '删除聊天记录失败' }, { status: 500 });
  }
}

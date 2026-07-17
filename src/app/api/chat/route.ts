import { NextRequest, NextResponse } from 'next/server';
import { verifyPageSession, isUserMuted, isDeviceMuted, getSessionDeviceId } from '@/lib/auth';
import { getDb, uuid } from '@/storage/database/sqlite-client.js';

export async function POST(request: NextRequest) {
  try {
    const session = await verifyPageSession(request);
    if (!session) {
      return NextResponse.json({ error: '未登录或页面已失效' }, { status: 401 });
    }

    // 禁言检查
    if (await isUserMuted(session.user.id)) {
      return NextResponse.json({ error: '你已被禁言' }, { status: 403 });
    }
    const deviceId = await getSessionDeviceId(session.token);
    if (deviceId && await isDeviceMuted(deviceId)) {
      return NextResponse.json({ error: '你的设备已被禁言' }, { status: 403 });
    }

    const body = await request.json();
    const { content } = body as { content: string };

    if (!content || typeof content !== 'string' || content.trim().length === 0) {
      return NextResponse.json({ error: '消息内容不能为空' }, { status: 400 });
    }

    // 持久化消息到数据库
    const db = getDb();
    db.prepare(`
      INSERT INTO chat_messages (id, user_id, username, content)
      VALUES (?, ?, ?, ?)
    `).run(uuid(), session.user.id, session.user.username, content.trim());

    return NextResponse.json({ success: true });
  } catch (err) {
    console.error('发送消息失败:', err);
    return NextResponse.json({ error: '发送消息失败' }, { status: 500 });
  }
}

import { WebSocketServer, WebSocket } from 'ws';
import type { IncomingMessage } from 'http';
import { getDb, uuid, now as nowTs } from '@/storage/database/sqlite-client.js';
import { sanitizeMessageContent } from '@/lib/security';

interface ClientInfo {
  ws: WebSocket;
  username: string;
  userId: string;
  role: string;
  pageToken: string;
  deviceId: string;
  hardwareId: string;
  ipAddress: string;
  connectedAt: string;
}

const clients = new Map<WebSocket, ClientInfo>();

/** ws → 升级时从 cookie 中提取的 session_token（连接级，认证前用） */
const wsSessionTokens = new Map<WebSocket, string>();

/** 用户名 → 所有 WS 连接（同一用户可能多标签页） */
const usernameToSockets = new Map<string, Set<WebSocket>>();

/** 从请求头 cookie 中提取 session_token */
function extractSessionToken(req: IncomingMessage): string {
  const cookieHeader = req.headers.cookie || '';
  const match = cookieHeader.match(/session_token=([^;]+)/);
  return match ? match[1] : '';
}

/** 从请求中提取客户端 IP */
function extractClientIp(req: IncomingMessage): string {
  const cf = req.headers['cf-connecting-ip'];
  if (cf) return String(cf).trim();
  const real = req.headers['x-real-ip'];
  if (real) return String(real).trim();
  const forwarded = req.headers['x-forwarded-for'];
  if (forwarded) {
    const first = String(forwarded).split(',')[0]?.trim();
    if (first) return first;
  }
  return req.socket.remoteAddress || 'unknown';
}

export function setupChatHandler(wss: WebSocketServer): void {
  wss.on('connection', (ws: WebSocket, req: IncomingMessage) => {
    // 提前在握手阶段就把 session_token 提出来（浏览器 WS 会自动带 cookie）
    const sessionTokenFromCookie = extractSessionToken(req);
    const clientIp = extractClientIp(req);
    if (sessionTokenFromCookie) {
      wsSessionTokens.set(ws, sessionTokenFromCookie);
    }

    ws.on('message', async (raw: string) => {
      try {
        const msg = JSON.parse(raw as unknown as string);
        switch (msg.type) {
          case 'auth': {
            const { username, pageToken, deviceId, hardwareId } = msg.payload as {
              username: string;
              userId?: string;
              pageToken?: string;
              deviceId?: string;
              hardwareId?: string;
              sessionToken?: string;
            };
            if (!username) {
              rejectConnection(ws, '缺少用户名');
              return;
            }

            // === 强制认证：必须从 cookie 携带有效 session_token ===
            const sessionToken = wsSessionTokens.get(ws) || '';
            if (!sessionToken || !pageToken) {
              rejectConnection(ws, '认证信息缺失，请重新登录');
              return;
            }

            // 从 DB 查询用户 + session
            const db = getDb();
            const session = db.prepare('SELECT user_id, page_token, expires_at FROM chat_sessions WHERE token = ?').get(sessionToken) as { user_id: string; page_token: string | null; expires_at: string | null } | undefined;

            if (!session) {
              rejectConnection(ws, '会话无效，请重新登录');
              return;
            }

            // 过期校验
            if (session.expires_at && Date.now() > new Date(session.expires_at).getTime()) {
              try {
                db.prepare('DELETE FROM chat_sessions WHERE token = ?').run(sessionToken);
              } catch {
                // ignore
              }
              rejectConnection(ws, '会话已过期，请重新登录');
              return;
            }

            // page_token 校验
            if (session.page_token !== pageToken) {
              rejectConnection(ws, '页面已在其他标签页打开，当前页面已失效');
              return;
            }

            // 查询用户
            const user = db.prepare('SELECT id, username, role, muted FROM chat_users WHERE id = ?').get(session.user_id) as { id: string; username: string; role: string; muted: number } | undefined;

            if (!user) {
              rejectConnection(ws, '用户不存在');
              return;
            }

            // 用户名一致性校验
            if (user.username !== username) {
              rejectConnection(ws, '身份不一致');
              return;
            }

            const uid = user.id;
            const pt = pageToken;
            const did = deviceId || '';
            const hwid = hardwareId || '';

            const info: ClientInfo = {
              ws,
              username,
              userId: uid,
              role: user.role,
              pageToken: pt,
              deviceId: did,
              hardwareId: hwid,
              ipAddress: clientIp,
              connectedAt: new Date().toISOString(),
            };
            clients.set(ws, info);

            if (!usernameToSockets.has(username)) {
              usernameToSockets.set(username, new Set());
            }
            usernameToSockets.get(username)!.add(ws);

            // 单标签页强制：同一用户的旧 WS 连接，如果 pageToken 不同则踢出
            const sockets = usernameToSockets.get(username)!;
            for (const otherWs of sockets) {
              if (otherWs === ws) continue;
              const otherInfo = clients.get(otherWs);
              if (otherInfo && otherInfo.pageToken !== pt) {
                otherWs.send(JSON.stringify({
                  type: 'kicked',
                  payload: { reason: '页面已在其他标签页打开，当前页面已失效' },
                }));
                setTimeout(() => {
                  if (otherWs.readyState === WebSocket.OPEN) otherWs.close();
                }, 1000);
              }
            }

            const count = usernameToSockets.size;
            broadcast({
              type: 'user_joined',
              payload: { username, count },
            });
            broadcast({ type: 'online_count', payload: { count } });
            break;
          }

          case 'chat': {
            const info = clients.get(ws);
            if (!info) return;
            const { content, fileId } = msg.payload as { content?: string; fileId?: string };
            // 至少要有文字或文件
            if (!content?.trim() && !fileId) return;

            // 内容安全：清理 + 长度限制
            const cleaned = content ? sanitizeMessageContent(content) : '';
            if (content && !cleaned.trim() && !fileId) return;

            // 禁言检查
            const muted = await isUserOrDeviceMuted(info.userId, info.deviceId);
            if (muted) {
              ws.send(JSON.stringify({
                type: 'muted',
                payload: { reason: '你已被禁言，无法发送消息' },
              }));
              return;
            }

            // 解析文件元数据（如果携带 fileId）
            let fileUrl: string | null = null;
            let fileName: string | null = null;
            let fileSize: number | null = null;
            let fileType: string | null = null;
            if (fileId) {
              try {
                const { getFileMetadata } = await import('@/lib/file-storage');
                const meta = getFileMetadata(fileId);
                if (meta && meta.user_id === info.userId) {
                  fileUrl = `/api/chat/files/${meta.id}`;
                  fileName = meta.original_name;
                  fileSize = meta.size;
                  fileType = meta.mime_type;
                }
              } catch {
                // 文件查询失败，按纯文本处理
              }
            }

            // 持久化消息到数据库
            let messageId = '';
            try {
              const db = getDb();
              messageId = uuid();
              db.prepare(`
                INSERT INTO chat_messages (id, username, content, user_id, file_url, file_name, file_size)
                VALUES (?, ?, ?, ?, ?, ?, ?)
              `).run(
                messageId,
                info.username,
                cleaned.trim() || (fileName || ''),
                info.userId || null,
                fileUrl,
                fileName,
                fileSize,
              );
            } catch {
              // 持久化失败不阻塞广播
              messageId = '';
            }

            const timestamp = nowTs();
            broadcast({
              type: 'chat',
              payload: {
                id: messageId,
                username: info.username,
                content: cleaned.trim(),
                timestamp,
                ...(fileUrl ? {
                  fileUrl,
                  fileName,
                  fileSize,
                  fileType,
                } : {}),
              },
            });
            break;
          }

          case 'recall': {
            const info = clients.get(ws);
            if (!info) return;
            const { messageId } = msg.payload as { messageId: string };
            if (!messageId) return;

            const db = getDb();
            const msgData = db.prepare('SELECT id, username, created_at, recalled FROM chat_messages WHERE id = ?').get(messageId) as { id: string; username: string; created_at: string; recalled: number } | undefined;

            if (!msgData || msgData.recalled) return;

            const admin = info.role === 'admin';
            const isOwner = msgData.username === info.username;
            const withinTime = !msgData.created_at ||
              (Date.now() - new Date(msgData.created_at).getTime() < 20 * 60 * 1000);

            if (!admin && (!isOwner || !withinTime)) return;

            db.prepare('UPDATE chat_messages SET recalled = 1 WHERE id = ?').run(messageId);

            broadcast({
              type: 'recall',
              payload: { messageId, username: info.username },
            });
            break;
          }

          case 'ping': {
            ws.send(JSON.stringify({ type: 'pong', payload: null }));
            break;
          }
        }
      } catch {
        // ignore parse errors
      }
    });

    ws.on('close', () => {
      const info = clients.get(ws);
      clients.delete(ws);
      wsSessionTokens.delete(ws);

      if (info) {
        const sockets = usernameToSockets.get(info.username);
        if (sockets) {
          sockets.delete(ws);
          if (sockets.size === 0) {
            usernameToSockets.delete(info.username);
            const count = usernameToSockets.size;
            broadcast({
              type: 'user_left',
              payload: { username: info.username, count },
            });
            broadcast({ type: 'online_count', payload: { count } });
          }
        }
      }
    });
  });
}

/** 拒绝未认证连接 */
function rejectConnection(ws: WebSocket, reason: string): void {
  try {
    ws.send(JSON.stringify({
      type: 'kicked',
      payload: { reason },
    }));
    setTimeout(() => {
      if (ws.readyState === WebSocket.OPEN) ws.close();
    }, 1000);
  } catch {
    // ignore
  }
}

/** 广播消息给所有连接 */
export function broadcast(msg: { type: string; payload: unknown }): void {
  const raw = JSON.stringify(msg);
  for (const ws of clients.keys()) {
    if (ws.readyState === WebSocket.OPEN) {
      ws.send(raw);
    }
  }
}

/** 通过用户名踢出所有 WS 连接 */
export function kickByUsername(username: string, reason?: string): void {
  const sockets = usernameToSockets.get(username);
  if (!sockets) return;

  const msg = JSON.stringify({
    type: 'kicked',
    payload: { reason: reason || '您的账号在其他设备上登录，当前连接已断开' },
  });

  for (const ws of sockets) {
    if (ws.readyState === WebSocket.OPEN) {
      ws.send(msg);
      setTimeout(() => {
        if (ws.readyState === WebSocket.OPEN) ws.close();
      }, 1000);
    }
  }

  usernameToSockets.delete(username);
  for (const ws of sockets) {
    clients.delete(ws);
    wsSessionTokens.delete(ws);
  }

  const count = usernameToSockets.size;
  broadcast({ type: 'online_count', payload: { count } });
}

/** 广播系统公告（管理员发送） */
export function broadcastAnnouncement(message: string, adminUsername: string): void {
  broadcast({
    type: 'announcement',
    payload: { message, adminUsername, timestamp: new Date().toISOString() },
  });
}

/** 获取当前所有在线用户信息（含 IP、设备、登录时间） */
export function getOnlineClientsSnapshot(): Array<{
  username: string;
  userId: string;
  deviceId: string;
  hardwareId: string;
  connectedAt: string;
  connectionCount: number;
}> {
  const seen = new Map<string, ClientInfo & { connectionCount: number }>();
  for (const info of clients.values()) {
    const existing = seen.get(info.userId);
    if (existing) {
      existing.connectionCount += 1;
    } else {
      seen.set(info.userId, { ...info, connectionCount: 1 });
    }
  }
  return Array.from(seen.values()).map(({ ws: _ws, ...rest }) => rest);
}

/** 检查用户或设备是否被禁言 */
async function isUserOrDeviceMuted(userId: string, deviceId: string): Promise<boolean> {
  const db = getDb();

  // 检查用户禁言
  if (userId) {
    const row = db.prepare('SELECT muted FROM chat_users WHERE id = ?').get(userId) as { muted: number } | undefined;
    if (row?.muted) return true;
  }

  // 检查设备禁言
  if (deviceId) {
    const row = db.prepare('SELECT id FROM muted_devices WHERE device_id = ?').get(deviceId);
    if (row) return true;
  }

  return false;
}

/** 广播清空消息 */
export function broadcastClearMessages(): void {
  broadcast({ type: 'clear_messages', payload: {} });
}

/** 广播撤回消息 */
export function broadcastRecallMessage(messageId: string, username: string): void {
  broadcast({ type: 'recall', payload: { messageId, username } });
}

/** 广播管理员操作变更（让所有管理员静默刷新面板） */
export function broadcastAdminChange(action: string, detail?: Record<string, unknown>): void {
  broadcast({ type: 'admin_change', payload: { action, detail: detail || {} } });
}

/** 广播用户被禁言/解禁 */
export function broadcastUserMuted(username: string, muted: boolean): void {
  broadcast({ type: 'user_muted', payload: { username, muted } });
}

/** 广播用户被删除 */
export function broadcastUserDeleted(username: string): void {
  broadcast({ type: 'user_deleted', payload: { username } });
}

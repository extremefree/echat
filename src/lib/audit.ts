/**
 * 管理员审计日志工具
 */
import { getDb, uuid } from '@/storage/database/sqlite-client.js';

export type AuditAction =
  | 'ban_ip'
  | 'unban_ip'
  | 'ban_device'
  | 'unban_device'
  | 'ban_username'
  | 'unban_username'
  | 'mute_user'
  | 'unmute_user'
  | 'mute_device'
  | 'unmute_device'
  | 'delete_user'
  | 'delete_message'
  | 'recall_message'
  | 'clear_messages'
  | 'kick_user'
  | 'announce'
  | 'upgrade_role'
  | 'downgrade_role';

export type TargetType = 'user' | 'device' | 'ip' | 'message' | 'username' | 'announcement';

export interface AuditLogEntry {
  adminId: string;
  adminUsername: string;
  action: AuditAction;
  targetType?: TargetType;
  targetValue?: string;
  detail?: string;
  ipAddress?: string;
}

/** 写入审计日志，失败不阻塞主流程 */
export async function writeAuditLog(entry: AuditLogEntry): Promise<void> {
  try {
    const db = getDb();
    db.prepare(`
      INSERT INTO admin_audit_logs (id, admin_username, admin_id, action, target_type, target_value, detail, ip_address)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?)
    `).run(
      uuid(),
      entry.adminUsername,
      entry.adminId,
      entry.action,
      entry.targetType || null,
      entry.targetValue || null,
      entry.detail || null,
      entry.ipAddress || null,
    );
  } catch (err) {
    console.error('写入审计日志失败:', err);
  }
}

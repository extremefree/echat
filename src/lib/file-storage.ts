/**
 * 文件上传工具：白名单、大小限制、安全文件名
 */
import { join, extname, dirname } from 'path';
import { accessSync } from 'fs';
import { getDb, uuid } from '@/storage/database/sqlite-client.js';

/** 最大文件大小：10MB */
export const MAX_FILE_SIZE = 10 * 1024 * 1024;

/** 允许的文件扩展名（小写，不带点） */
export const ALLOWED_EXTENSIONS = new Set([
  // 图片
  'jpg', 'jpeg', 'png', 'gif', 'webp', 'bmp', 'svg',
  // 文档
  'pdf', 'doc', 'docx', 'xls', 'xlsx', 'ppt', 'pptx', 'txt', 'md', 'csv',
  // 压缩包
  'zip', 'rar', '7z', 'tar', 'gz', 'bz2',
  // 音频
  'mp3', 'wav', 'ogg', 'm4a', 'flac',
  // 视频
  'mp4', 'webm', 'mov', 'avi', 'mkv',
  // 代码
  'json', 'xml', 'yaml', 'yml', 'js', 'ts', 'py', 'go', 'rs', 'java', 'c', 'cpp', 'h',
]);

/** 判断扩展名是否允许 */
export function isAllowedExtension(ext: string): boolean {
  const normalized = ext.toLowerCase().replace(/^\./, '');
  return ALLOWED_EXTENSIONS.has(normalized);
}

/** 获取文件存储目录（项目根 data/files） */
export function getFilesDir(): string {
  // 复用 sqlite-client 的项目根查找逻辑
  // data/files 与 data/chat.db 同级
  const dbPath = process.env.SQLITE_DB_PATH;
  if (dbPath) {
    return join(dirname(dbPath), 'files');
  }
  // 从 __dirname 回溯
  let dir = __dirname;
  for (let i = 0; i < 10; i++) {
    try {
      accessSync(join(dir, 'package.json'));
      return join(dir, 'data', 'files');
    } catch {
      const parent = dirname(dir);
      if (parent === dir) break;
      dir = parent;
    }
  }
  return join(process.cwd(), 'data', 'files');
}

/** 根据扩展名推断 MIME 类型 */
export function guessMimeType(ext: string): string {
  const e = ext.toLowerCase().replace(/^\./, '');
  const map: Record<string, string> = {
    jpg: 'image/jpeg', jpeg: 'image/jpeg', png: 'image/png', gif: 'image/gif',
    webp: 'image/webp', bmp: 'image/bmp', svg: 'image/svg+xml',
    pdf: 'application/pdf',
    doc: 'application/msword',
    docx: 'application/vnd.openxmlformats-officedocument.wordprocessingml.document',
    xls: 'application/vnd.ms-excel',
    xlsx: 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet',
    ppt: 'application/vnd.ms-powerpoint',
    pptx: 'application/vnd.openxmlformats-officedocument.presentationml.presentation',
    txt: 'text/plain', md: 'text/markdown', csv: 'text/csv',
    json: 'application/json', xml: 'application/xml', yaml: 'application/x-yaml', yml: 'application/x-yaml',
    zip: 'application/zip', rar: 'application/x-rar-compressed', '7z': 'application/x-7z-compressed',
    mp3: 'audio/mpeg', wav: 'audio/wav', ogg: 'audio/ogg', m4a: 'audio/mp4', flac: 'audio/flac',
    mp4: 'video/mp4', webm: 'video/webm', mov: 'video/quicktime', avi: 'video/x-msvideo', mkv: 'video/x-matroska',
  };
  return map[e] || 'application/octet-stream';
}

/** 判断是否为图片类型 */
export function isImageFile(fileName: string, mimeType?: string): boolean {
  const ext = extname(fileName).toLowerCase().replace(/^\./, '');
  if (['jpg', 'jpeg', 'png', 'gif', 'webp', 'bmp', 'svg'].includes(ext)) return true;
  if (mimeType?.startsWith('image/')) return true;
  return false;
}

/** 文件元数据接口 */
export interface FileMetadata {
  id: string;
  url: string;
  fileName: string;
  originalName: string;
  size: number;
  mimeType: string;
  ext: string;
  uploadedBy: string;
  createdAt: string;
}

/** 生成安全的存储文件名（UUID + 原扩展名） */
export function generateSafeFileName(originalName: string): { id: string; storedName: string; ext: string } {
  const id = uuid();
  const ext = extname(originalName).toLowerCase(); // 含点
  const storedName = `${id}${ext}`;
  return { id, storedName, ext: ext.replace(/^\./, '') };
}

/** 记录文件元数据到数据库（chat_files 表）*/
export function recordFileUpload(meta: {
  id: string;
  storedName: string;
  originalName: string;
  size: number;
  mimeType: string;
  ext: string;
  uploadedBy: string;
  userId: string;
}): void {
  const db = getDb();
  // 表不存在则创建
  db.exec(`
    CREATE TABLE IF NOT EXISTS chat_files (
      id TEXT PRIMARY KEY,
      stored_name TEXT NOT NULL,
      original_name TEXT NOT NULL,
      size INTEGER NOT NULL,
      mime_type TEXT,
      ext TEXT,
      uploaded_by TEXT,
      user_id TEXT,
      created_at TEXT NOT NULL DEFAULT (datetime('now'))
    );
    CREATE INDEX IF NOT EXISTS idx_chat_files_user_id ON chat_files(user_id);
  `);
  db.prepare(`
    INSERT INTO chat_files (id, stored_name, original_name, size, mime_type, ext, uploaded_by, user_id)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?)
  `).run(
    meta.id,
    meta.storedName,
    meta.originalName,
    meta.size,
    meta.mimeType,
    meta.ext,
    meta.uploadedBy,
    meta.userId,
  );
}

/** 根据文件 ID 查询元数据 */
export function getFileMetadata(fileId: string): {
  id: string;
  stored_name: string;
  original_name: string;
  size: number;
  mime_type: string;
  ext: string;
  uploaded_by: string;
  user_id: string;
  created_at: string;
} | undefined {
  const db = getDb();
  return db.prepare('SELECT * FROM chat_files WHERE id = ?').get(fileId) as ReturnType<typeof getFileMetadata> | undefined;
}

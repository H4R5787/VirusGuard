import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';

export const MAX_FILE_SIZE_BYTES = 32 * 1024 * 1024;

export const ALLOWED_EXTENSIONS = new Set([
  'exe', 'dll', 'bin', 'elf', 'so', 'dylib', 'msi', 'com', 'scr', 'sys',
  'zip', 'rar', '7z', 'tar', 'gz', 'bz2', 'xz', 'iso', 'cab',
  'pdf', 'doc', 'docx', 'xls', 'xlsx', 'ppt', 'pptx', 'odt', 'rtf', 'txt',
  'py', 'js', 'vbs', 'ps1', 'sh', 'bat', 'cmd', 'php', 'html', 'apk', 'jar',
]);

export function isAllowedFile(filename: string): boolean {
  if (!filename || !filename.includes('.')) return false;
  const parts = filename.split('.');
  const ext = parts[parts.length - 1].toLowerCase();
  return ALLOWED_EXTENSIONS.has(ext);
}

export function sanitizeFilename(filename: string): string {
  const base = path.basename(filename || 'unnamed_sample');
  const cleaned = base.replace(/[^A-Za-z0-9._-]/g, '_').replace(/^\.+/, '');
  return cleaned || 'unnamed_sample';
}

export async function calculateSha256(filePath: string): Promise<string> {
  return new Promise((resolve, reject) => {
    const hash = crypto.createHash('sha256');
    const stream = fs.createReadStream(filePath);
    stream.on('data', (chunk) => hash.update(chunk));
    stream.on('end', () => resolve(hash.digest('hex')));
    stream.on('error', reject);
  });
}

export function deleteFile(filePath: string | null | undefined): boolean {
  try {
    if (filePath && fs.existsSync(filePath)) {
      fs.unlinkSync(filePath);
      return true;
    }
  } catch (err) {
    console.error(`[fileHandler] Error deleting file ${filePath}:`, err);
  }
  return false;
}

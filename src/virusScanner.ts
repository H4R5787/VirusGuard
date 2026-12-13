import fs from 'node:fs';
import path from 'node:path';
import type { VirusEngineResult } from './alertSystem.js';

const VT_BASE_URL = 'https://www.virustotal.com/api/v3';
const VT_DIRECT_UPLOAD_LIMIT_BYTES = 32 * 1024 * 1024;
const DEFAULT_POLL_INTERVAL_MS = 2000;
const DEFAULT_MAX_POLL_ATTEMPTS = 12;

export type VtErrorCode =
  | 'MISSING_KEY'
  | 'UNAUTHORIZED'
  | 'RATE_LIMITED'
  | 'UPLOAD_FAILED'
  | 'TIMEOUT';

export class VtApiError extends Error {
  readonly code: VtErrorCode;
  readonly statusCode: number;

  constructor(code: VtErrorCode, statusCode: number, message: string) {
    super(message);
    this.name = 'VtApiError';
    this.code = code;
    this.statusCode = statusCode;
  }
}

export interface VtStats {
  malicious?: number;
  suspicious?: number;
  harmless?: number;
  undetected?: number;
  [key: string]: number | undefined;
}

export interface HashReportResult {
  source: string;
  status: string;
  stats: VtStats;
  results: Record<string, VirusEngineResult>;
  sha256: string;
  meaningful_name: string;
}

export interface LiveScanResult {
  source: string;
  status: string;
  data: {
    attributes: {
      stats: VtStats;
      results: Record<string, VirusEngineResult>;
    };
  };
}

export function getVtApiKey(): string | null {
  const raw = (process.env.VIRUSTOTAL_API_KEY || '').trim();
  const key = raw.replace(/^['"]+|['"]+$/g, '').trim();
  if (!key) return null;
  const lower = key.toLowerCase();
  if (
    lower.includes('placeholder') ||
    lower.startsWith('your_') ||
    lower.startsWith('your-') ||
    lower === 'changeme' ||
    lower === 'demo' ||
    lower === 'none'
  ) {
    return null;
  }
  return key;
}

function headers(apiKey: string): Record<string, string> {
  return {
    'x-apikey': apiKey,
    Accept: 'application/json',
  };
}

function throwForVtAuthOrRateLimit(status: number, context: string): void {
  if (status === 401 || status === 403) {
    console.warn(`[virusScanner] ${context} rejected by VirusTotal (HTTP ${status}).`);
    throw new VtApiError(
      'UNAUTHORIZED',
      status,
      'VirusTotal API authentication failed (HTTP ' +
        status +
        '). Please verify VIRUSTOTAL_API_KEY in Settings → Secrets.'
    );
  }
  if (status === 429) {
    console.warn(`[virusScanner] ${context} rate-limited by VirusTotal (HTTP 429).`);
    throw new VtApiError(
      'RATE_LIMITED',
      status,
      'VirusTotal API rate limit exceeded. Please wait a minute and try again.'
    );
  }
}

export async function checkHashReport(fileHash: string): Promise<HashReportResult | null> {
  const apiKey = getVtApiKey();
  if (!apiKey) return null;

  try {
    const controller = new AbortController();
    const timeoutId = setTimeout(() => controller.abort(), 10000);
    const response = await fetch(`${VT_BASE_URL}/files/${fileHash}`, {
      headers: headers(apiKey),
      signal: controller.signal,
    });
    clearTimeout(timeoutId);

    if (response.status === 200) {
      const payload = (await response.json()) as {
        data?: { attributes?: Record<string, unknown> };
      };
      const attributes = payload.data?.attributes || {};
      return {
        source: 'hash_lookup',
        status: 'completed',
        stats: (attributes.last_analysis_stats as VtStats) || {},
        results: (attributes.last_analysis_results as Record<string, VirusEngineResult>) || {},
        sha256: (attributes.sha256 as string) || fileHash,
        meaningful_name: (attributes.meaningful_name as string) || '',
      };
    }

    if (response.status !== 404) {
      throwForVtAuthOrRateLimit(response.status, 'Hash lookup');
    }
    return null;
  } catch (err) {
    if (err instanceof VtApiError) throw err;
    console.warn(`[virusScanner] Hash lookup skipped for ${fileHash}:`, err);
    return null;
  }
}

async function getUploadUrl(apiKey: string): Promise<string> {
  const controller = new AbortController();
  const timeoutId = setTimeout(() => controller.abort(), 10000);
  const response = await fetch(`${VT_BASE_URL}/files/upload_url`, {
    headers: headers(apiKey),
    signal: controller.signal,
  });
  clearTimeout(timeoutId);

  if (!response.ok) {
    throwForVtAuthOrRateLimit(response.status, 'Upload URL request');
    throw new VtApiError(
      'UPLOAD_FAILED',
      response.status,
      `VirusTotal upload URL request failed (HTTP ${response.status}).`
    );
  }
  const json = (await response.json()) as { data: string };
  return json.data;
}

export async function scanFile(filePath: string): Promise<string | null> {
  const apiKey = getVtApiKey();
  if (!apiKey) {
    console.warn('[virusScanner] VIRUSTOTAL_API_KEY not configured.');
    return null;
  }

  try {
    const stat = fs.statSync(filePath);
    let uploadUrl = `${VT_BASE_URL}/files`;
    if (stat.size > VT_DIRECT_UPLOAD_LIMIT_BYTES) {
      uploadUrl = await getUploadUrl(apiKey);
    }

    const buffer = fs.readFileSync(filePath);
    const formData = new FormData();
    formData.append(
      'file',
      new Blob([buffer], { type: 'application/octet-stream' }),
      path.basename(filePath)
    );

    const controller = new AbortController();
    const timeoutId = setTimeout(() => controller.abort(), 60000);
    const response = await fetch(uploadUrl, {
      method: 'POST',
      headers: headers(apiKey),
      body: formData,
      signal: controller.signal,
    });
    clearTimeout(timeoutId);

    if (!response.ok) {
      throwForVtAuthOrRateLimit(response.status, 'File upload');
      console.warn(`[virusScanner] Upload returned HTTP ${response.status} for ${path.basename(filePath)}`);
      throw new VtApiError(
        'UPLOAD_FAILED',
        response.status,
        `VirusTotal rejected the sample upload (HTTP ${response.status}).`
      );
    }

    const data = (await response.json()) as { data?: { id?: string } };
    return data.data?.id || null;
  } catch (err) {
    if (err instanceof VtApiError) throw err;
    console.warn(`[virusScanner] Upload failed for ${path.basename(filePath)}:`, err);
    return null;
  }
}

interface VtAnalysisPayload {
  data?: {
    attributes?: {
      status?: string;
      stats?: VtStats;
      results?: Record<string, VirusEngineResult>;
    };
  };
}

export async function getScanResults(
  analysisId: string,
  pollIntervalMs = DEFAULT_POLL_INTERVAL_MS,
  maxPollAttempts = DEFAULT_MAX_POLL_ATTEMPTS
): Promise<LiveScanResult | null> {
  const apiKey = getVtApiKey();
  if (!apiKey || !analysisId) return null;

  const analysisUrl = `${VT_BASE_URL}/analyses/${analysisId}`;
  let lastPayload: VtAnalysisPayload | null = null;

  for (let attempt = 0; attempt < maxPollAttempts; attempt++) {
    try {
      const controller = new AbortController();
      const timeoutId = setTimeout(() => controller.abort(), 15000);
      const response = await fetch(analysisUrl, {
        headers: headers(apiKey),
        signal: controller.signal,
      });
      clearTimeout(timeoutId);

      if (!response.ok) {
        throwForVtAuthOrRateLimit(response.status, 'Analysis polling');
        console.warn(`[virusScanner] Polling HTTP ${response.status} on attempt ${attempt + 1}`);
        return null;
      }

      const payload = (await response.json()) as VtAnalysisPayload;
      lastPayload = payload;
      const status = payload.data?.attributes?.status;

      if (status === 'completed') {
        const attributes = payload.data?.attributes || {};
        return {
          source: 'live_scan',
          status: 'completed',
          data: {
            attributes: {
              stats: attributes.stats || {},
              results: attributes.results || {},
            },
          },
        };
      }
    } catch (err) {
      if (err instanceof VtApiError) throw err;
      console.warn(`[virusScanner] Polling error on attempt ${attempt + 1}:`, err);
      return null;
    }

    if (attempt < maxPollAttempts - 1) {
      await new Promise((resolve) => setTimeout(resolve, pollIntervalMs));
    }
  }

  const attrs = lastPayload?.data?.attributes;
  if (attrs?.stats) {
    const totalReported = Object.values(attrs.stats).reduce<number>(
      (sum, val) => sum + (typeof val === 'number' ? val : 0),
      0
    );
    if (totalReported > 0) {
      return {
        source: 'live_scan',
        status: 'in_progress',
        data: {
          attributes: {
            stats: attrs.stats || {},
            results: attrs.results || {},
          },
        },
      };
    }
  }

  return null;
}

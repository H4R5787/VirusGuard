import { XMLParser } from 'fast-xml-parser';
import { store } from './store.js';

const CVE_REGEX = /CVE-\d{4}-\d{4,7}/i;

const CRITICAL_KEYWORDS = [
  'critical',
  'rce',
  'remote code execution',
  'zero-day',
  '0-day',
  'actively exploited',
  'unauthenticated',
  'auth bypass',
  'privilege escalation',
];
const HIGH_KEYWORDS = [
  'high',
  'arbitrary file',
  'injection',
  'denial of service',
  'dos',
  'xss',
  'ssrf',
  'csrf',
  'backdoor',
  'ransomware',
  'trojan',
];
const MEDIUM_KEYWORDS = [
  'medium',
  'moderate',
  'spoofing',
  'information disclosure',
  'sensitive data',
  'bypass',
];

const USER_AGENT = 'Mozilla/5.0 (compatible; VirusGuard-ThreatIntel/2.0; +https://virusguard.security)';

const xmlParser = new XMLParser({
  ignoreAttributes: false,
  trimValues: true,
});

function decodeEntities(str: string): string {
  return str
    .replace(/&amp;/g, '&')
    .replace(/&lt;/g, '<')
    .replace(/&gt;/g, '>')
    .replace(/&quot;/g, '"')
    .replace(/&#39;/g, "'")
    .replace(/&nbsp;/g, ' ');
}

export function cleanHtml(rawHtml: unknown): string {
  if (!rawHtml || typeof rawHtml !== 'string') return '';
  const withoutTags = rawHtml.replace(/<[^>]+>/g, ' ');
  return decodeEntities(withoutTags).replace(/\s+/g, ' ').trim();
}

export function determineSeverity(text: string): string {
  const lower = text.toLowerCase();
  if (CRITICAL_KEYWORDS.some((kw) => lower.includes(kw))) return 'CRITICAL';
  if (HIGH_KEYWORDS.some((kw) => lower.includes(kw))) return 'HIGH';
  if (MEDIUM_KEYWORDS.some((kw) => lower.includes(kw))) return 'MEDIUM';
  return 'HIGH';
}

interface RawAdvisoryItem {
  title: string;
  cve_id: string | null;
  severity: string;
  source: string;
  author: string;
  summary: string;
  external_url: string;
  published_date: Date;
}

async function fetchRssFeed(
  url: string,
  source: string,
  author: string,
  limit: number
): Promise<RawAdvisoryItem[]> {
  const results: RawAdvisoryItem[] = [];
  try {
    const controller = new AbortController();
    const timeoutId = setTimeout(() => controller.abort(), 12000);
    const response = await fetch(url, {
      headers: { 'User-Agent': USER_AGENT },
      signal: controller.signal,
    });
    clearTimeout(timeoutId);

    if (!response.ok) return results;
    const xml = await response.text();
    const parsed = xmlParser.parse(xml) as {
      rss?: { channel?: { item?: unknown } };
    };
    const rawItems = parsed?.rss?.channel?.item;
    const items = Array.isArray(rawItems) ? rawItems : rawItems ? [rawItems] : [];

    for (const item of items.slice(0, limit)) {
      const rec = item as Record<string, unknown>;
      const title = cleanHtml(String(rec.title || ''));
      const link = String(rec.link || '').trim();
      const description = cleanHtml(String(rec.description || ''));

      const match = CVE_REGEX.exec(`${title} ${description}`);
      const cveId = match ? match[0].toUpperCase() : null;
      const severity = determineSeverity(`${title} ${description}`);

      if (title && link) {
        results.push({
          title,
          cve_id: cveId,
          severity,
          source,
          author,
          summary:
            description.length > 450 ? `${description.slice(0, 450)}...` : description,
          external_url: link,
          published_date: new Date(),
        });
      }
    }
  } catch (err) {
    console.warn(`[advisoryService] Feed error (${source}):`, err instanceof Error ? err.message : err);
  }
  return results;
}

export function getFallbackAdvisories(): RawAdvisoryItem[] {
  return [
    {
      title: 'Critical RCE in Apache HugeGraph Server: CVE-2024-27348',
      cve_id: 'CVE-2024-27348',
      severity: 'CRITICAL',
      source: 'Apache Security',
      author: 'Threat Research Desk',
      summary:
        'Apache HugeGraph-Server versions prior to 1.3.0 allow unauthenticated users to execute arbitrary OS commands remotely via Groovy script injection. Upgrade to version 1.3.0 or later immediately.',
      external_url: 'https://nvd.nist.gov/vuln/detail/CVE-2024-27348',
      published_date: new Date(),
    },
    {
      title: 'Check Point Security Gateways Information Disclosure: CVE-2024-24919',
      cve_id: 'CVE-2024-24919',
      severity: 'HIGH',
      source: 'Check Point Advisory',
      author: 'Security Response',
      summary:
        'Check Point Security Gateways with IPSec VPN or Mobile Access blades are vulnerable to unauthorized information disclosure, actively exploited in the wild. Hotfix installation required.',
      external_url: 'https://nvd.nist.gov/vuln/detail/CVE-2024-24919',
      published_date: new Date(),
    },
    {
      title: 'Critical Stored XSS in GitLab Web Editor: CVE-2024-4835',
      cve_id: 'CVE-2024-4835',
      severity: 'HIGH',
      source: 'GitLab Security',
      author: 'Security Engineering',
      summary:
        'GitLab Community and Enterprise Edition vulnerability allows malicious actors to execute arbitrary client script to hijack sessions. Patched in versions 17.0.1, 16.11.3, and 16.10.6.',
      external_url: 'https://nvd.nist.gov/vuln/detail/CVE-2024-4835',
      published_date: new Date(),
    },
    {
      title: 'Authentication Bypass in GitHub Enterprise Server: CVE-2024-4985',
      cve_id: 'CVE-2024-4985',
      severity: 'CRITICAL',
      source: 'GitHub Security',
      author: 'GitHub Response Team',
      summary:
        'SAML SSO assertions with encrypted responses enable unauthorized authentication bypass without prior credentials on versions prior to 3.13.0.',
      external_url: 'https://nvd.nist.gov/vuln/detail/CVE-2024-4985',
      published_date: new Date(),
    },
    {
      title: 'QNAP QTS Remote Code Execution Vulnerability: CVE-2024-27130',
      cve_id: 'CVE-2024-27130',
      severity: 'CRITICAL',
      source: 'QNAP Advisory',
      author: 'Network Storage Security',
      summary:
        'Buffer overflow flaw in QNAP NAS systems running QTS allows unauthenticated remote actors to execute arbitrary code. Upgrade to QTS 5.1.7.2770 or higher.',
      external_url: 'https://nvd.nist.gov/vuln/detail/CVE-2024-27130',
      published_date: new Date(),
    },
  ];
}

export async function syncLatestAdvisories(): Promise<[number, number]> {
  const [cisa, thn] = await Promise.all([
    fetchRssFeed(
      'https://www.cisa.gov/cybersecurity-advisories/all.xml',
      'CISA Advisory',
      'CISA Security Operations',
      15
    ),
    fetchRssFeed(
      'https://feeds.feedburner.com/TheHackersNews',
      'The Hacker News',
      'Cyber Threat Desk',
      20
    ),
  ]);

  const fetched: RawAdvisoryItem[] = [...cisa, ...thn];

  if (fetched.length === 0 && store.securityAdvisories.length === 0) {
    fetched.push(...getFallbackAdvisories());
  }

  let newCount = 0;
  for (const item of fetched) {
    if (!item.external_url) continue;
    if (!store.findAdvisoryByExternalUrl(item.external_url)) {
      store.createAdvisory(item);
      newCount += 1;
    }
  }

  if (newCount > 0) {
    console.log(`[advisoryService] Successfully ingested ${newCount} new vulnerability advisories.`);
  }

  return [newCount, store.securityAdvisories.length];
}

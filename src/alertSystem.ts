import nodemailer from 'nodemailer';
import path from 'node:path';

export interface VirusEngineResult {
  category?: string;
  result?: string | null;
}

export async function sendAlert(
  filePath: string,
  virusInfo: Record<string, VirusEngineResult>,
  filename?: string
): Promise<boolean> {
  const smtpServer = (process.env.SMTP_SERVER || '').trim();
  const smtpUser = (process.env.SMTP_USER || '').trim();
  const smtpPassword = (process.env.SMTP_PASSWORD || '').trim();
  const recipient = (process.env.ALERT_RECIPIENT_EMAIL || '').trim();
  const smtpPort = Number.parseInt(process.env.SMTP_PORT || '587', 10) || 587;

  if (!smtpServer || smtpServer.includes('example.com') || !recipient) {
    console.log('[alertSystem] SMTP not configured. Notification skipped.');
    return false;
  }

  const displayName = filename || path.basename(filePath);
  const detectedEngines: string[] = [];

  if (virusInfo && typeof virusInfo === 'object') {
    for (const [engine, data] of Object.entries(virusInfo)) {
      if (data && data.category === 'malicious') {
        detectedEngines.push(`- ${engine}: ${data.result || 'Malicious'}`);
      }
    }
  }

  const detectionSummary =
    detectedEngines.slice(0, 15).join('\n') || 'Malware detected by antivirus heuristics.';

  const body = `SECURITY ALERT: Malicious Payload Detected

File: ${displayName}
Detection Summary:
${detectionSummary}

Please review the VirusGuard dashboard for full AI threat analysis and containment steps.
`;

  try {
    const useTls = ['true', '1', 'yes'].includes(
      (process.env.SMTP_USE_TLS || 'true').toLowerCase()
    );

    const transporter = nodemailer.createTransport({
      host: smtpServer,
      port: smtpPort,
      secure: smtpPort === 465,
      requireTLS: useTls && smtpPort !== 465,
      auth: smtpUser && smtpPassword ? { user: smtpUser, pass: smtpPassword } : undefined,
      connectionTimeout: 5000,
      socketTimeout: 5000,
    });

    await transporter.sendMail({
      from: smtpUser || 'alerts@virusguard.security',
      to: recipient,
      subject: `🚨 [VirusGuard Alert] Malware Detected: ${displayName}`,
      text: body,
    });

    console.log(`[alertSystem] Security alert sent to ${recipient} for ${displayName}.`);
    return true;
  } catch (err) {
    console.error('[alertSystem] Failed to dispatch alert:', err);
    return false;
  }
}

import type { VirusEngineResult } from './alertSystem.js';

export type ExplanationTuple = [string, string];

export async function explainVirusInfo(
  virusInfo: Record<string, VirusEngineResult>,
  filename = 'sample'
): Promise<ExplanationTuple[]> {
  const categories: [string, string][] = [
    ['Explain Virus', 'Threat Overview'],
    ['Explain the History of the Virus', 'Historical Context'],
    ['Explain how the Virus works', 'Operational Mechanics'],
    ['Explain how to prevent the Virus', 'Mitigation & Prevention'],
  ];

  const threatLabels = new Set<string>();
  if (virusInfo && typeof virusInfo === 'object') {
    for (const data of Object.values(virusInfo)) {
      if (data && data.category === 'malicious' && data.result) {
        threatLabels.add(data.result);
      }
    }
  }

  const signaturesStr =
    threatLabels.size > 0
      ? Array.from(threatLabels).slice(0, 8).join(', ')
      : 'Generic Trojan/Malware';

  const apiKey = (process.env.GROQ_API_KEY || '').trim();
  if (!apiKey || apiKey.toLowerCase().includes('placeholder')) {
    return [
      [
        'Explain Virus',
        `Malware signatures identified: ${signaturesStr}. The uploaded sample matches known malicious threat vectors.`,
      ],
      [
        'Explain the History of the Virus',
        'This signature pattern corresponds to established malware families observed in global threat telemetry.',
      ],
      [
        'Explain how the Virus works',
        'Malicious binaries commonly attempt persistence, unauthorized code execution, credential exfiltration, or secondary payload deployment.',
      ],
      [
        'Explain how to prevent the Virus',
        'Quarantine the affected system, avoid executing untrusted attachments, update endpoint protection definitions, and inspect system logs.',
      ],
    ];
  }

  const prompt = `You are an enterprise cybersecurity threat intelligence analyst.
A file named '${filename}' was analyzed and flagged as malicious with signatures: ${signaturesStr}.

Provide a structured, human-readable threat briefing. Format your response into exactly four clearly marked sections with these headers:
### 1. Threat Overview
### 2. Historical Context
### 3. Operational Mechanics
### 4. Mitigation & Prevention

Be concise, technically accurate, and accessible to system administrators and engineers.
`;

  try {
    const modelName = process.env.GROQ_MODEL || 'llama-3.3-70b-versatile';
    const controller = new AbortController();
    const timeoutId = setTimeout(() => controller.abort(), 12000);

    const response = await fetch('https://api.groq.com/openai/v1/chat/completions', {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${apiKey}`,
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({
        model: modelName,
        messages: [{ role: 'user', content: prompt }],
        temperature: 0.3,
        max_tokens: 900,
      }),
      signal: controller.signal,
    });
    clearTimeout(timeoutId);

    if (!response.ok) {
      throw new Error(`Groq API returned HTTP ${response.status}`);
    }

    const json = (await response.json()) as {
      choices?: { message?: { content?: string } }[];
    };
    const content = json.choices?.[0]?.message?.content || '';

    const parsed: Record<string, string> = {};
    let currentHeader: string | null = null;
    let currentText: string[] = [];

    for (const line of content.split(/\r?\n/)) {
      const cleanLine = line.trim();
      if (cleanLine.includes('### 1.') || cleanLine.includes('Threat Overview')) {
        if (currentHeader) parsed[currentHeader] = currentText.join('\n').trim();
        currentHeader = 'Explain Virus';
        currentText = [];
      } else if (
        cleanLine.includes('### 2.') ||
        cleanLine.includes('Historical Context') ||
        cleanLine.includes('History')
      ) {
        if (currentHeader) parsed[currentHeader] = currentText.join('\n').trim();
        currentHeader = 'Explain the History of the Virus';
        currentText = [];
      } else if (
        cleanLine.includes('### 3.') ||
        cleanLine.includes('Operational Mechanics') ||
        cleanLine.includes('how the Virus works')
      ) {
        if (currentHeader) parsed[currentHeader] = currentText.join('\n').trim();
        currentHeader = 'Explain how the Virus works';
        currentText = [];
      } else if (
        cleanLine.includes('### 4.') ||
        cleanLine.includes('Mitigation') ||
        cleanLine.includes('prevent the Virus')
      ) {
        if (currentHeader) parsed[currentHeader] = currentText.join('\n').trim();
        currentHeader = 'Explain how to prevent the Virus';
        currentText = [];
      } else if (currentHeader) {
        currentText.push(line);
      }
    }

    if (currentHeader) {
      parsed[currentHeader] = currentText.join('\n').trim();
    }

    return categories.map(([catKey]) => {
      let body = parsed[catKey];
      if (!body || body.length < 10) {
        body = `Analysis for ${signaturesStr}: Refer to security advisories for detailed operational telemetry.`;
      }
      return [catKey, body];
    });
  } catch (err) {
    console.error('[aiExplainer] Threat intelligence generation failed:', err);
    return [
      ['Explain Virus', `Detected threat signatures: ${signaturesStr}.`],
      ['Explain the History of the Virus', 'Threat telemetry matches known malware variants.'],
      [
        'Explain how the Virus works',
        'Automated heuristics suggest potential unauthorized execution or privilege escalation.',
      ],
      [
        'Explain how to prevent the Virus',
        'Isolate infected endpoints and verify system integrity with updated antivirus signatures.',
      ],
    ];
  }
}

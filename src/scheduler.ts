import { syncLatestAdvisories } from './advisoryService.js';
import { syncThreatIntelligence } from './threatIntelService.js';

let schedulerStarted = false;

export function msUntilMidnight(): number {
  const now = new Date();
  const nextMidnight = new Date(now.getFullYear(), now.getMonth(), now.getDate() + 1, 0, 0, 2, 0);
  const delta = nextMidnight.getTime() - now.getTime();
  return Math.max(delta, 10000);
}

async function runSync(): Promise<void> {
  try {
    const [advNew, advTot] = await syncLatestAdvisories();
    const [intelNew, intelTot] = await syncThreatIntelligence();
    console.log(
      `[scheduler] Sync complete: +${advNew} advisories (${advTot} total), +${intelNew} threat intel (${intelTot} total).`
    );
  } catch (err) {
    console.error('[scheduler] Synchronization error:', err);
  }
}

function scheduleNextMidnightRun(): void {
  const waitMs = msUntilMidnight();
  const timer = setTimeout(async () => {
    console.log('[scheduler] 12:00 AM Triggered — Syncing Threat Knowledge Base & Advisories...');
    await runSync();
    scheduleNextMidnightRun();
  }, waitMs);
  timer.unref();
}

export function startAdvisoryScheduler(): void {
  if (schedulerStarted) return;
  schedulerStarted = true;

  // Initial startup catch-up sync after 5 seconds
  const startupTimer = setTimeout(() => {
    console.log('[scheduler] Running initial startup synchronization...');
    void runSync();
  }, 5000);
  startupTimer.unref();

  scheduleNextMidnightRun();
  console.log(
    '[scheduler] Automated 12:00 AM background scheduler initialized for Advisories & Threat Knowledge Base.'
  );
}

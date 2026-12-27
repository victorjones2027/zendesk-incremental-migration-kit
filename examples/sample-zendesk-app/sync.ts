// Sample TypeScript Zendesk sync (intentionally contains legacy patterns for offline audit demos)

const SUBDOMAIN = "samplehelp";
const EMAIL = process.env.ZENDESK_EMAIL ?? "ops@example.com";
const API_TOKEN = process.env.ZENDESK_API_TOKEN ?? "";

export function buildBasicHeader(): string {
  const raw = `${EMAIL}/token:${API_TOKEN}`;
  return `Basic ${Buffer.from(raw).toString("base64")}`;
}

export async function syncTicketsCursor(startTime: number): Promise<void> {
  const url = `https://${SUBDOMAIN}.zendesk.com/api/v2/incremental/tickets/cursor.json?start_time=${startTime}`;
  await fetch(url, {
    headers: { Authorization: buildBasicHeader() },
  });
}

export async function syncTicketEvents(startTime: number): Promise<void> {
  const url = `https://${SUBDOMAIN}.zendesk.com/api/v2/incremental/ticket_events.json?start_time=${startTime}`;
  await fetch(url, {
    headers: { Authorization: buildBasicHeader() },
  });
}

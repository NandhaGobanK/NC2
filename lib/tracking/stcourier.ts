import * as cheerio from 'cheerio';

export interface StCourierTimelineEvent {
  date: string;
  time: string;
  status: string;
  location: string;
  notes: string;
}

export interface StCourierTrackingResult {
  awb: string;
  headingText: string;
  currentStatus: string;
  currentLocation: string;
  isDelivered: boolean;
  timeline: StCourierTimelineEvent[];
  checkedAt: string;
}

const headers = {
  'User-Agent':
    'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36',
  Referer: 'https://stcourier.com/track/shipment',
  Origin: 'https://stcourier.com',
};

function parseLeafBrLines(htmlFragment: string | null | undefined): string[] {
  if (!htmlFragment) return [];
  return htmlFragment
    .split(/<br\s*\/?>/i)
    .map((part) => cheerio.load(`<div>${part}</div>`).text().replace(/\s+/g, ' ').trim())
    .filter(Boolean);
}

export async function fetchStCourierTimeline(awb: string): Promise<StCourierTrackingResult> {
  const cleanAwb = String(awb || '').trim();
  if (!/^\d{8,15}$/.test(cleanAwb)) {
    throw new Error('Invalid AWB format');
  }

  // Step 1: POST awb_no to doCheck and capture ci_session cookie
  const checkRes = await fetch('https://stcourier.com/track/doCheck', {
    method: 'POST',
    headers: {
      ...headers,
      'Content-Type': 'application/x-www-form-urlencoded; charset=UTF-8',
      'X-Requested-With': 'XMLHttpRequest',
    },
    body: new URLSearchParams({ awb_no: cleanAwb }),
    signal: AbortSignal.timeout(15000),
  });

  if (!checkRes.ok) {
    throw new Error(`ST Courier check request failed (${checkRes.status})`);
  }

  const rawSetCookie = checkRes.headers.get('set-cookie') || '';
  const cookieHeader = (rawSetCookie.match(/ci_session=[^;]+/) || [])[0] || '';

  // Step 2: Fetch /track/shipment with the session cookie
  const pageRes = await fetch('https://stcourier.com/track/shipment', {
    method: 'GET',
    headers: {
      ...headers,
      ...(cookieHeader ? { Cookie: cookieHeader } : {}),
    },
    signal: AbortSignal.timeout(15000),
  });

  if (!pageRes.ok) {
    throw new Error(`ST Courier tracking page failed (${pageRes.status})`);
  }

  const html = await pageRes.text();
  const $ = cheerio.load(html);

  const heading = $('h4')
    .filter((_, el) => $(el).text().includes('Status of AWB No.'))
    .first();

  const timeline: StCourierTimelineEvent[] = [];

  if (heading.length) {
    const container = heading.parent();

    // Find every leaf <div> (contains no child <div>) that has <br> line breaks
    const leafBlocks = container
      .find('div')
      .filter((_, el) => $(el).find('div').length === 0 && Boolean($(el).html()?.includes('<br')))
      .toArray();

    // Each scan event has 2 consecutive leaf blocks: [date/time, status/location]
    for (let i = 0; i + 1 < leafBlocks.length; i += 2) {
      const [date = '', time = ''] = parseLeafBrLines($(leafBlocks[i]).html());
      const [status = '', location = '', ...notes] = parseLeafBrLines($(leafBlocks[i + 1]).html());

      if (date || status) {
        timeline.push({
          date,
          time,
          status,
          location,
          notes: notes.join(' · '),
        });
      }
    }
  }

  const latest = timeline[0];
  const currentStatus = latest?.status || 'Unknown';
  const currentLocation = latest?.location || '';
  const isDelivered = /delivered/i.test(currentStatus);

  return {
    awb: cleanAwb,
    headingText: heading.text().trim() || '',
    currentStatus,
    currentLocation,
    isDelivered,
    timeline,
    checkedAt: new Date().toISOString(),
  };
}

export async function trackStCourierAwb(awbNo: string): Promise<StCourierTrackingResult> {
  return fetchStCourierTimeline(String(awbNo || '').trim());
}

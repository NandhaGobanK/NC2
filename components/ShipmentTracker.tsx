import React, { useCallback, useEffect, useMemo, useState } from 'react';
import {
  Check,
  Clock,
  Copy,
  ExternalLink,
  MapPin,
  PackageCheck,
  RefreshCw,
  Truck,
  AlertCircle,
} from 'lucide-react';

export interface ShipmentTimelineEvent {
  date: string;
  time: string;
  status: string;
  location: string;
  notes: string;
}

export interface ShipmentTrackingPayload {
  awb: string;
  headingText?: string;
  currentStatus: string;
  currentLocation: string;
  isDelivered: boolean;
  timeline: ShipmentTimelineEvent[];
  checkedAt: string;
  cached?: boolean;
  stale?: boolean;
  warning?: string;
  fallbackUrl?: string;
}

export interface ShipmentTrackerProps {
  awb: string;
  orderNumber?: string;
  courierName?: string;
  initialData?: Partial<ShipmentTrackingPayload> | null;
  onUpdated?: (data: ShipmentTrackingPayload) => void;
}

const ST_COURIER_FALLBACK_URL = 'https://stcourier.com/track/shipment';

function formatCheckedTime(iso: string): string {
  if (!iso) return '';
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) return iso;
  return date.toLocaleString('en-IN', {
    day: '2-digit',
    month: 'short',
    year: 'numeric',
    hour: '2-digit',
    minute: '2-digit',
  });
}

function getStatusBadgeStyle(status: string, isDelivered: boolean): string {
  if (isDelivered || /delivered/i.test(status)) {
    return 'bg-emerald-100 text-emerald-900 border-emerald-300';
  }
  if (/out\s*for\s*delivery|dispatched|transit|reached|received|manifest|booked|picked/i.test(status)) {
    return 'bg-[#F3ECF8] text-[#431067] border-[#431067]/25';
  }
  if (/return|rto|hold|failed|undelivered|cancel|exception/i.test(status)) {
    return 'bg-rose-100 text-rose-800 border-rose-300';
  }
  return 'bg-amber-50 text-amber-900 border-amber-200';
}

export const ShipmentTracker: React.FC<ShipmentTrackerProps> = ({
  awb,
  orderNumber,
  courierName = 'ST Courier',
  initialData = null,
  onUpdated,
}) => {
  const cleanAwb = useMemo(() => String(awb || '').trim(), [awb]);

  const [data, setData] = useState<ShipmentTrackingPayload | null>(() => {
    if (initialData && initialData.awb) {
      return {
        awb: String(initialData.awb),
        headingText: initialData.headingText || '',
        currentStatus: initialData.currentStatus || 'Unknown',
        currentLocation: initialData.currentLocation || '',
        isDelivered: Boolean(initialData.isDelivered),
        timeline: Array.isArray(initialData.timeline) ? initialData.timeline : [],
        checkedAt: initialData.checkedAt || '',
        cached: initialData.cached,
        fallbackUrl: initialData.fallbackUrl || ST_COURIER_FALLBACK_URL,
      };
    }
    return null;
  });

  const [loading, setLoading] = useState<boolean>(!initialData?.awb);
  const [refreshing, setRefreshing] = useState<boolean>(false);
  const [error, setError] = useState<string>('');
  const [copied, setCopied] = useState<boolean>(false);
  const [expanded, setExpanded] = useState<boolean>(false);

  const loadTracking = useCallback(
    async (forceRefresh = false) => {
      if (!cleanAwb) {
        setError('No AWB tracking number provided.');
        setLoading(false);
        return;
      }

      if (forceRefresh) {
        setRefreshing(true);
      } else {
        setLoading((prev) => prev || !data);
      }
      setError('');

      try {
        const url = `/api/tracking/${encodeURIComponent(cleanAwb)}${forceRefresh ? '?refresh=1' : ''}`;
        const resp = await fetch(url, {
          method: 'GET',
          headers: { Accept: 'application/json' },
        });
        const payload = (await resp.json().catch(() => ({}))) as Partial<ShipmentTrackingPayload> & {
          error?: string;
        };

        if (!resp.ok) {
          throw new Error(payload.error || 'Could not fetch ST Courier tracking details.');
        }

        const normalized: ShipmentTrackingPayload = {
          awb: String(payload.awb || cleanAwb),
          headingText: String(payload.headingText || ''),
          currentStatus: String(payload.currentStatus || 'Unknown'),
          currentLocation: String(payload.currentLocation || ''),
          isDelivered: Boolean(payload.isDelivered),
          timeline: Array.isArray(payload.timeline) ? payload.timeline : [],
          checkedAt: String(payload.checkedAt || new Date().toISOString()),
          cached: Boolean(payload.cached),
          stale: Boolean(payload.stale),
          warning: payload.warning ? String(payload.warning) : undefined,
          fallbackUrl: String(payload.fallbackUrl || ST_COURIER_FALLBACK_URL),
        };

        setData(normalized);
        if (onUpdated) {
          onUpdated(normalized);
        }
      } catch (err) {
        const message = err instanceof Error ? err.message : 'Live tracking is temporarily unavailable.';
        setError(message);
      } finally {
        setLoading(false);
        setRefreshing(false);
      }
    },
    [cleanAwb, onUpdated]
  );

  useEffect(() => {
    loadTracking(false);
  }, [cleanAwb]);

  const handleCopyAwb = async () => {
    if (!cleanAwb) return;
    try {
      if (navigator.clipboard && navigator.clipboard.writeText) {
        await navigator.clipboard.writeText(cleanAwb);
      }
      setCopied(true);
      window.setTimeout(() => setCopied(false), 1800);
    } catch {
      setCopied(false);
    }
  };

  const timeline = data?.timeline || [];
  const visibleEvents = expanded ? timeline : timeline.slice(0, 5);
  const currentStatus = data?.currentStatus || (loading ? 'Checking...' : 'Unavailable');
  const currentLocation = data?.currentLocation || '';
  const isDelivered = Boolean(data?.isDelivered);
  const checkedLabel = data?.checkedAt ? formatCheckedTime(data.checkedAt) : '';
  const fallbackUrl = data?.fallbackUrl || ST_COURIER_FALLBACK_URL;

  return (
    <div className="rounded-xl border border-[#E2D6EC] bg-[#FAF7FC] p-3.5 sm:p-4 space-y-3 text-stone-800">
      {/* Header Row: Status Badge, AWB Copy, and Refresh */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2.5">
        <div className="flex flex-wrap items-center gap-2 min-w-0">
          <span
            className={`inline-flex items-center gap-1.5 px-2.5 py-1 rounded-full text-[11px] font-bold border ${getStatusBadgeStyle(
              currentStatus,
              isDelivered
            )}`}
          >
            {isDelivered ? (
              <PackageCheck className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
            ) : (
              <Truck className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
            )}
            <span>{currentStatus}</span>
          </span>

          {orderNumber ? (
            <span className="text-[11px] font-medium text-stone-500">Order {orderNumber}</span>
          ) : null}

          <span className="inline-flex items-center gap-1.5 text-xs text-stone-700 bg-white border border-[#E2D6EC] rounded-lg px-2 py-0.5">
            <span className="text-[10px] uppercase tracking-wider font-semibold text-stone-500">AWB</span>
            <code className="font-mono font-semibold text-[#431067]">{cleanAwb}</code>
            <button
              type="button"
              onClick={handleCopyAwb}
              aria-label={`Copy AWB ${cleanAwb}`}
              className="inline-flex items-center gap-1 text-[11px] font-semibold text-[#431067] hover:text-[#2F094B] cursor-pointer pl-1 border-l border-[#E2D6EC]"
            >
              {copied ? (
                <>
                  <Check className="w-3 h-3 text-emerald-700" aria-hidden="true" />
                  <span className="text-emerald-700">Copied</span>
                </>
              ) : (
                <>
                  <Copy className="w-3 h-3" aria-hidden="true" />
                  <span>Copy</span>
                </>
              )}
            </button>
          </span>
        </div>

        <button
          type="button"
          onClick={() => loadTracking(true)}
          disabled={loading || refreshing}
          className="inline-flex items-center justify-center gap-1.5 px-3 py-1.5 text-xs font-semibold text-white bg-[#431067] hover:bg-[#2F094B] disabled:opacity-60 rounded-lg shadow-sm transition-colors self-start sm:self-auto cursor-pointer whitespace-nowrap"
        >
          <RefreshCw
            className={`w-3.5 h-3.5 ${loading || refreshing ? 'animate-spin' : ''}`}
            aria-hidden="true"
          />
          <span>{refreshing ? 'Refreshing...' : loading ? 'Checking...' : 'Refresh'}</span>
        </button>
      </div>

      {/* Latest Location & Last Checked Meta */}
      <div className="flex flex-wrap items-center justify-between gap-2 text-xs text-stone-600 bg-white/80 border border-[#E2D6EC]/80 rounded-lg px-3 py-2">
        <div className="flex items-center gap-1.5 min-w-0">
          <MapPin className="w-3.5 h-3.5 text-[#B8863B] shrink-0" aria-hidden="true" />
          <span className="truncate">
            <strong className="text-stone-800">{courierName}:</strong>{' '}
            {currentLocation || (loading ? 'Loading latest location...' : 'Awaiting hub scan')}
          </span>
        </div>
        {checkedLabel ? (
          <div className="inline-flex items-center gap-1 text-[11px] text-stone-500 shrink-0">
            <Clock className="w-3 h-3" aria-hidden="true" />
            <span>Last checked: {checkedLabel}</span>
          </div>
        ) : null}
      </div>

      {/* Error / Warning Notice */}
      {error ? (
        <div className="flex items-start gap-2 rounded-lg bg-rose-50 border border-rose-200 px-3 py-2 text-xs text-rose-800">
          <AlertCircle className="w-4 h-4 shrink-0 mt-0.5" aria-hidden="true" />
          <span>{error}</span>
        </div>
      ) : null}

      {data?.warning ? (
        <div className="flex items-start gap-2 rounded-lg bg-amber-50 border border-amber-200 px-3 py-2 text-xs text-amber-900">
          <AlertCircle className="w-4 h-4 shrink-0 mt-0.5" aria-hidden="true" />
          <span>{data.warning}</span>
        </div>
      ) : null}

      {/* Timeline Events or Fallback */}
      {loading && !data ? (
        <div className="py-4 text-center text-xs text-stone-500">
          Fetching shipment timeline from ST Courier...
        </div>
      ) : timeline.length > 0 ? (
        <div className="pt-1">
          <ol className="space-y-3 border-l-2 border-[#431067]/25 pl-4 ml-1.5">
            {visibleEvents.map((ev, idx) => {
              const isLatest = idx === 0;
              const dateTimeText = [ev.date, ev.time].filter(Boolean).join(' · ');
              return (
                <li key={`${ev.date}-${ev.time}-${ev.status}-${idx}`} className="relative text-xs">
                  <span
                    className={`w-2.5 h-2.5 rounded-full absolute -left-[22px] top-1 border border-white ${
                      isLatest
                        ? isDelivered
                          ? 'bg-emerald-600 ring-2 ring-emerald-200'
                          : 'bg-[#431067] ring-2 ring-[#431067]/25'
                        : 'bg-[#B8863B]/70'
                    }`}
                  />
                  <div className="flex flex-col sm:flex-row sm:items-baseline sm:justify-between gap-0.5 sm:gap-3">
                    <p className={`font-semibold ${isLatest ? 'text-stone-900' : 'text-stone-700'}`}>
                      {ev.status || 'Shipment Update'}
                    </p>
                    {dateTimeText ? (
                      <span className="text-[11px] tabular-nums text-stone-500 shrink-0">
                        {dateTimeText}
                      </span>
                    ) : null}
                  </div>
                  {ev.location ? (
                    <p className="text-[11px] text-stone-600 mt-0.5">{ev.location}</p>
                  ) : null}
                  {ev.notes ? (
                    <p className="text-[11px] text-stone-500 mt-0.5">{ev.notes}</p>
                  ) : null}
                </li>
              );
            })}
          </ol>

          {timeline.length > 5 ? (
            <button
              type="button"
              onClick={() => setExpanded((prev) => !prev)}
              className="mt-3 text-[11px] font-semibold text-[#431067] hover:underline cursor-pointer"
            >
              {expanded ? 'Show fewer events' : `Show all ${timeline.length} tracking events`}
            </button>
          ) : null}
        </div>
      ) : (
        <div className="rounded-lg border border-dashed border-[#E2D6EC] bg-white px-3.5 py-3 flex flex-col sm:flex-row sm:items-center justify-between gap-2.5">
          <p className="text-xs text-stone-600">
            No scan checkpoints are available for AWB <span className="font-mono font-semibold">{cleanAwb}</span> yet.
          </p>
          <a
            href={fallbackUrl}
            target="_blank"
            rel="noopener noreferrer"
            className="inline-flex items-center justify-center gap-1.5 px-3 py-1.5 text-xs font-semibold text-[#431067] bg-[#F3ECF8] hover:bg-[#E2D6EC]/70 border border-[#431067]/25 rounded-lg transition-colors whitespace-nowrap shrink-0"
          >
            <span>Track on ST Courier</span>
            <ExternalLink className="w-3.5 h-3.5" aria-hidden="true" />
          </a>
        </div>
      )}
    </div>
  );
};

export default ShipmentTracker;

import crypto from 'crypto';

const META_GRAPH_API_VERSION = 'v27.0';
const WHATSAPP_REQUEST_TIMEOUT_MS = 12000;

export interface WhatsAppSendResult {
  ok: boolean;
  messageId: string;
  errorCode: string;
  errorMessage: string;
  skipped?: boolean;
}

export interface WhatsAppOrderStatusInput {
  phone: string;
  customerName?: string;
  orderId: string;
  status: string;
  details: string;
}

export function getWhatsAppConfig() {
  const accessToken = String(process.env.WHATSAPP_ACCESS_TOKEN || '').trim();
  const phoneNumberId = String(process.env.WHATSAPP_PHONE_NUMBER_ID || '').trim();
  const verifyToken = String(process.env.WHATSAPP_VERIFY_TOKEN || '').trim();
  return {
    accessToken,
    phoneNumberId,
    verifyToken,
    configured: Boolean(accessToken && phoneNumberId),
  };
}

/**
 * Normalizes a phone number to digits with country code 91 for Indian numbers
 * (e.g., "99522 52961" or "+91-99522-52961" -> "919952252961").
 */
export function normalizeWhatsAppPhone(raw: unknown): string {
  let digits = String(raw || '').replace(/\D+/g, '');
  if (!digits) return '';
  if (digits.startsWith('00')) {
    digits = digits.slice(2);
  }
  if (digits.length === 11 && digits.startsWith('0')) {
    digits = digits.slice(1);
  }
  if (digits.length === 10) {
    return `91${digits}`;
  }
  if (digits.length >= 11 && digits.length <= 15) {
    return digits;
  }
  return '';
}

/**
 * Strips newlines, carriage returns, and tabs and collapses whitespace so
 * WhatsApp template parameters are strictly single-line.
 */
export function sanitizeWhatsAppParam(
  raw: unknown,
  fallback = '',
  maxLength = 240
): string {
  const cleaned = String(raw ?? '')
    .replace(/[\r\n\t]+/g, ' ')
    .replace(/\s{2,}/g, ' ')
    .trim();
  const value = cleaned || fallback;
  return value.length > maxLength ? value.slice(0, maxLength).trim() : value;
}

export function verifyWhatsAppWebhookToken(candidate: string): boolean {
  const { verifyToken } = getWhatsAppConfig();
  if (!verifyToken || !candidate) return false;
  const a = Buffer.from(candidate, 'utf8');
  const b = Buffer.from(verifyToken, 'utf8');
  if (a.length !== b.length) return false;
  return crypto.timingSafeEqual(a, b);
}

export function hashOtpCode(otp: string): { hash: string; salt: string } {
  const salt = crypto.randomBytes(16).toString('hex');
  const hash = crypto.scryptSync(otp, salt, 32).toString('hex');
  return { hash, salt };
}

export function verifyOtpCode(otp: string, expectedHash: string, salt: string): boolean {
  if (!otp || !expectedHash || !salt) return false;
  try {
    const derived = crypto.scryptSync(otp, salt, 32);
    const expected = Buffer.from(expectedHash, 'hex');
    if (derived.length !== expected.length) return false;
    return crypto.timingSafeEqual(derived, expected);
  } catch {
    return false;
  }
}

export function buildOrderStatusWhatsAppPreview(input: {
  customerName?: string;
  orderId: string;
  status: string;
  details: string;
}): string {
  const p1 = sanitizeWhatsAppParam(input.customerName, 'Customer', 80);
  const p2 = sanitizeWhatsAppParam(input.orderId, 'Order', 60);
  const p3 = sanitizeWhatsAppParam(input.status, 'Updated', 60);
  const p4 = sanitizeWhatsAppParam(input.details, 'Your order has been updated.', 240);
  return `Hi ${p1}, your Neydhal Clothing order ${p2} is now ${p3}. ${p4}`;
}

export function mapOrderStatusToWhatsAppLabel(
  rawStatus: string,
  opts?: { toBePacked?: boolean; packedReady?: boolean; paymentStatus?: string }
): string {
  const s = String(rawStatus || '').trim();
  if (s === 'Refunded' || opts?.paymentStatus === 'Refunded') return 'Refund Initiated';
  if (s === 'Cancelled') return 'Cancelled';
  if (s === 'Dispatched' || s === 'Shipped') return 'Shipped';
  if (s === 'Out for Delivery' || s === 'OutForDelivery') return 'Out for Delivery';
  if (s === 'Delivered') return 'Delivered';
  if (opts?.packedReady || s === 'PackedReady' || s === 'Packed') return 'Packed';
  if (opts?.toBePacked || s === 'ToBePacked') return 'Packed';
  if (s === 'Confirmed' || s === 'Paid') return 'Confirmed';
  return sanitizeWhatsAppParam(s, 'Confirmed', 40);
}

export function buildOrderStatusWhatsAppDetails(params: {
  statusLabel: string;
  courierName?: string;
  awbNumber?: string;
  trackingLink?: string;
  cancellationReason?: string;
  refundRef?: string;
  refundAmount?: number | string;
  refundMode?: string;
  paymentMode?: string;
  customDetails?: string;
}): string {
  const custom = sanitizeWhatsAppParam(params.customDetails, '', 220);
  if (custom) return custom;

  const st = String(params.statusLabel || '').trim();
  if (st === 'Shipped') {
    const parts: string[] = [];
    if (params.courierName) parts.push(`Courier: ${params.courierName}`);
    if (params.awbNumber) parts.push(`AWB: ${params.awbNumber}`);
    if (parts.length > 0) return sanitizeWhatsAppParam(parts.join(' | '), 'Your parcel has been dispatched.', 220);
    return 'Your parcel has been dispatched and is on its way.';
  }
  if (st === 'Refund Initiated') {
    const parts: string[] = [];
    const amt = Number(params.refundAmount);
    if (Number.isFinite(amt) && amt > 0) parts.push(`Amount: Rs.${amt.toLocaleString('en-IN')}`);
    if (params.refundRef) parts.push(`Ref: ${params.refundRef}`);
    if (params.refundMode) parts.push(`via ${params.refundMode}`);
    parts.push('Timeline: 5-7 business days');
    return sanitizeWhatsAppParam(parts.join(' | '), 'Refund initiated. Expected in 5-7 business days.', 220);
  }
  if (st === 'Cancelled') {
    const reason = sanitizeWhatsAppParam(params.cancellationReason, '', 140);
    return reason
      ? sanitizeWhatsAppParam(`Reason: ${reason}. Contact us if you need help.`, '', 220)
      : 'Your order has been cancelled. Contact us if you need help.';
  }
  if (st === 'Packed') {
    return 'Your order is packed and getting ready for dispatch.';
  }
  if (st === 'Out for Delivery') {
    return 'Your package is out for delivery today. Please stay available.';
  }
  if (st === 'Delivered') {
    return 'Thank you for shopping with Neydhal Clothing.';
  }
  if (st === 'Confirmed') {
    const mode = sanitizeWhatsAppParam(params.paymentMode, '', 60);
    return mode
      ? sanitizeWhatsAppParam(`Payment confirmed (${mode}). We are preparing your order.`, '', 220)
      : 'Payment confirmed. We are preparing your order for dispatch.';
  }
  return 'Thank you for shopping with Neydhal Clothing.';
}

async function sendMetaWhatsAppPayload(payload: Record<string, unknown>): Promise<WhatsAppSendResult> {
  const { accessToken, phoneNumberId, configured } = getWhatsAppConfig();
  if (!configured) {
    return {
      ok: false,
      messageId: '',
      errorCode: 'WHATSAPP_NOT_CONFIGURED',
      errorMessage: 'WhatsApp Cloud API credentials are not configured on the server.',
      skipped: true,
    };
  }

  const endpoint = `https://graph.facebook.com/${META_GRAPH_API_VERSION}/${encodeURIComponent(phoneNumberId)}/messages`;

  try {
    const response = await fetch(endpoint, {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${accessToken}`,
        'Content-Type': 'application/json',
      },
      body: JSON.stringify(payload),
      signal: AbortSignal.timeout(WHATSAPP_REQUEST_TIMEOUT_MS),
    });

    const rawText = await response.text().catch(() => '');
    let parsed: Record<string, unknown> = {};
    try {
      parsed = rawText ? (JSON.parse(rawText) as Record<string, unknown>) : {};
    } catch {
      parsed = {};
    }

    if (!response.ok) {
      const errObj =
        parsed.error && typeof parsed.error === 'object'
          ? (parsed.error as Record<string, unknown>)
          : {};
      const errorCode = String(errObj.code ?? response.status);
      const errorMessage = sanitizeWhatsAppParam(
        errObj.message || errObj.error_user_msg || `Meta API HTTP ${response.status}`,
        `Meta API HTTP ${response.status}`,
        240
      );
      console.error('[WhatsApp Cloud API] Send failed', {
        status: response.status,
        errorCode,
        errorType: errObj.type || '',
        errorSubcode: errObj.error_subcode || '',
        errorMessage,
      });
      return {
        ok: false,
        messageId: '',
        errorCode,
        errorMessage,
      };
    }

    const messages = Array.isArray(parsed.messages) ? parsed.messages : [];
    const firstMsg =
      messages[0] && typeof messages[0] === 'object'
        ? (messages[0] as Record<string, unknown>)
        : {};
    const messageId = String(firstMsg.id || '').trim();

    return {
      ok: true,
      messageId,
      errorCode: '',
      errorMessage: '',
    };
  } catch (err) {
    const errorMessage = sanitizeWhatsAppParam(
      err instanceof Error ? err.message : 'Network error calling Meta Graph API',
      'Network error calling Meta Graph API',
      240
    );
    console.error('[WhatsApp Cloud API] Request error', { errorMessage });
    return {
      ok: false,
      messageId: '',
      errorCode: 'WHATSAPP_NETWORK_ERROR',
      errorMessage,
    };
  }
}

/**
 * Sends a 6-digit login OTP using the Meta Authentication template
 * `neydhal_login_otp` (en_US) with the OTP in both body and copy-code button.
 */
export async function sendWhatsAppLoginOtp(params: {
  phone: string;
  otp: string;
}): Promise<WhatsAppSendResult> {
  const to = normalizeWhatsAppPhone(params.phone);
  const code = sanitizeWhatsAppParam(params.otp, '', 10).replace(/\D+/g, '');
  if (!to) {
    return {
      ok: false,
      messageId: '',
      errorCode: 'INVALID_PHONE',
      errorMessage: 'Invalid phone number for WhatsApp OTP delivery.',
    };
  }
  if (!/^\d{6}$/.test(code)) {
    return {
      ok: false,
      messageId: '',
      errorCode: 'INVALID_OTP',
      errorMessage: 'OTP must be a 6-digit code.',
    };
  }

  return sendMetaWhatsAppPayload({
    messaging_product: 'whatsapp',
    to,
    type: 'template',
    template: {
      name: 'neydhal_login_otp',
      language: { code: 'en_US' },
      components: [
        {
          type: 'body',
          parameters: [{ type: 'text', text: code }],
        },
        {
          type: 'button',
          sub_type: 'url',
          index: '0',
          parameters: [{ type: 'text', text: code }],
        },
      ],
    },
  });
}

/**
 * Reusable server-side helper to send the Utility template
 * `neydhal_order_update` (en_US) with 4 single-line body parameters.
 */
export async function sendOrderStatusWhatsApp(
  input: WhatsAppOrderStatusInput
): Promise<WhatsAppSendResult> {
  const to = normalizeWhatsAppPhone(input.phone);
  if (!to) {
    return {
      ok: false,
      messageId: '',
      errorCode: 'INVALID_PHONE',
      errorMessage: 'Order does not have a valid WhatsApp phone number.',
    };
  }

  const customerName = sanitizeWhatsAppParam(input.customerName, 'Customer', 80);
  const orderId = sanitizeWhatsAppParam(input.orderId, 'Order', 60);
  const status = sanitizeWhatsAppParam(input.status, 'Updated', 60);
  const details = sanitizeWhatsAppParam(input.details, 'Your order has been updated.', 240);

  return sendMetaWhatsAppPayload({
    messaging_product: 'whatsapp',
    to,
    type: 'template',
    template: {
      name: 'neydhal_order_update',
      language: { code: 'en_US' },
      components: [
        {
          type: 'body',
          parameters: [
            { type: 'text', text: customerName },
            { type: 'text', text: orderId },
            { type: 'text', text: status },
            { type: 'text', text: details },
          ],
        },
      ],
    },
  });
}

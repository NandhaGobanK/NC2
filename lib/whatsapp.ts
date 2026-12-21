import crypto from 'crypto';

const META_GRAPH_API_VERSION = 'v27.0';
const WHATSAPP_REQUEST_TIMEOUT_MS = 12000;

export type WhatsAppOrderStageLabel =
  | 'Confirmed and Paid'
  | 'Dispatched'
  | 'Cancelled'
  | 'Refund Initiated'
  | 'Partial Refund Initiated';

export const ALLOWED_WHATSAPP_ORDER_STAGES: readonly WhatsAppOrderStageLabel[] = [
  'Confirmed and Paid',
  'Dispatched',
  'Cancelled',
  'Refund Initiated',
  'Partial Refund Initiated',
] as const;

export const WHATSAPP_ORDER_TEMPLATE_NAMES: Record<WhatsAppOrderStageLabel, string> = {
  'Confirmed and Paid': 'neydhal_order_confirmed',
  Dispatched: 'neydhal_order_dispatched',
  Cancelled: 'neydhal_order_cancelled',
  'Refund Initiated': 'neydhal_order_refund_initiated',
  'Partial Refund Initiated': 'neydhal_order_partial_refund',
};

export interface WhatsAppOrderItemLike {
  sku?: unknown;
  title?: unknown;
  quantity?: unknown;
  qty?: unknown;
  unitPrice?: unknown;
  inclusiveUnitPrice?: unknown;
  lineTotal?: unknown;
}

export interface WhatsAppSendResult {
  ok: boolean;
  messageId: string;
  templateName?: string;
  errorCode: string;
  errorMessage: string;
  skipped?: boolean;
}

export interface WhatsAppOrderStatusInput {
  phone: string;
  customerName?: string;
  orderId: string;
  status: WhatsAppOrderStageLabel | string;
  items?: WhatsAppOrderItemLike[];
  itemsSummary?: string;
  itemsSubtotal?: number | string;
  deliveryState?: string;
  deliveryCharge?: number | string;
  totalAmount?: number | string;
  paymentMode?: string;
  courierName?: string;
  awbNumber?: string;
  cancellationReason?: string;
  refundAmount?: number | string;
  remainingAmount?: number | string;
  refundReason?: string;
  isPartialRefund?: boolean;
  refundRef?: string;
  refundMode?: string;
  refundTimeline?: string;
  details?: string;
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
 * WhatsApp template parameters are strictly single-line (required by Meta).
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

export function formatWhatsAppInr(raw: unknown, zeroLabel?: string): string {
  const num = Number(raw);
  if (!Number.isFinite(num) || num <= 0) {
    return zeroLabel !== undefined ? zeroLabel : '₹0';
  }
  const hasDecimals = Math.abs(num - Math.round(num)) > 0.005;
  return `₹${num.toLocaleString('en-IN', {
    minimumFractionDigits: hasDecimals ? 2 : 0,
    maximumFractionDigits: hasDecimals ? 2 : 0,
  })}`;
}

/**
 * Builds a single-line Meta-compliant order summary string from order items.
 * Multiple items are separated by " | " because Meta forbids newlines inside variables.
 */
export function formatOrderItemsForWhatsApp(items?: WhatsAppOrderItemLike[]): string {
  if (!Array.isArray(items) || items.length === 0) {
    return 'Order items attached in My Orders';
  }
  const lines: string[] = [];
  for (let i = 0; i < items.length; i += 1) {
    const it = items[i] || {};
    const sku = sanitizeWhatsAppParam(it.sku, '', 32).toUpperCase();
    const title = sanitizeWhatsAppParam(it.title, 'Item', 64);
    const qty = Math.max(1, Math.floor(Number(it.quantity ?? it.qty) || 1));
    const unit = Number(it.unitPrice ?? it.inclusiveUnitPrice ?? 0) || 0;
    const explicitTotal = Number(it.lineTotal);
    const lineAmt = Number.isFinite(explicitTotal) && explicitTotal > 0 ? explicitTotal : unit * qty;
    const skuPrefix = sku ? `[${sku}] ` : '';
    const priceSuffix = lineAmt > 0 ? ` — ${formatWhatsAppInr(lineAmt)}` : '';
    lines.push(`${i + 1}. ${skuPrefix}${title} × ${qty}${priceSuffix}`);
  }
  const joined = lines.join(' | ');
  if (joined.length <= 320) return joined;

  // Trim safely with remaining count so Meta body stays well under 1024 chars
  const kept: string[] = [];
  let len = 0;
  for (let i = 0; i < lines.length; i += 1) {
    const nextPart = kept.length > 0 ? ` | ${lines[i]}` : lines[i];
    const remaining = lines.length - (i + 1);
    const suffix = remaining > 0 ? ` | +${remaining} more item(s)` : '';
    if (len + nextPart.length + suffix.length > 320 && kept.length > 0) {
      return `${kept.join(' | ')} | +${lines.length - i} more item(s)`;
    }
    kept.push(lines[i]);
    len += nextPart.length;
  }
  return sanitizeWhatsAppParam(kept.join(' | '), 'Order items attached in My Orders', 320);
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

export function isPartialRefundAmount(refundAmount: unknown, totalAmount: unknown): boolean {
  const ref = Number(refundAmount);
  const total = Number(totalAmount);
  return Number.isFinite(ref) && Number.isFinite(total) && ref > 0 && total > 0 && ref < total - 0.01;
}

export function mapOrderStatusToWhatsAppLabel(
  rawStatus: string,
  opts?: { paymentStatus?: string; isPartialRefund?: boolean }
): WhatsAppOrderStageLabel | '' {
  const s = String(rawStatus || '').trim();
  if (s === 'Partial Refund Initiated') {
    return 'Partial Refund Initiated';
  }
  if (s === 'Refunded' || s === 'Refund Initiated' || opts?.paymentStatus === 'Refunded') {
    return opts?.isPartialRefund ? 'Partial Refund Initiated' : 'Refund Initiated';
  }
  if (s === 'Cancelled') return 'Cancelled';
  if (s === 'Dispatched' || s === 'Shipped') return 'Dispatched';
  if (s === 'Confirmed' || s === 'Paid' || s === 'Confirmed and Paid') {
    return 'Confirmed and Paid';
  }
  return '';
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
  refundTimeline?: string;
  paymentMode?: string;
  customDetails?: string;
}): string {
  const custom = sanitizeWhatsAppParam(params.customDetails, '', 220);
  if (custom) return custom;

  const st = String(params.statusLabel || '').trim();
  if (st === 'Dispatched') {
    const parts: string[] = [];
    if (params.courierName) parts.push(`Courier: ${params.courierName}`);
    if (params.awbNumber) parts.push(`AWB: ${params.awbNumber}`);
    return sanitizeWhatsAppParam(
      parts.join(' | '),
      'Dispatched via courier partner. Tracking details will update shortly.',
      220
    );
  }
  if (st === 'Refund Initiated' || st === 'Partial Refund Initiated') {
    const parts: string[] = [];
    if (params.refundMode) parts.push(params.refundMode);
    if (params.refundRef) parts.push(`Ref: ${params.refundRef}`);
    parts.push(params.refundTimeline || '5-7 business days');
    return sanitizeWhatsAppParam(parts.join(' | '), '5-7 business days', 220);
  }
  if (st === 'Cancelled') {
    return sanitizeWhatsAppParam(params.cancellationReason, 'Order cancelled', 180);
  }
  if (st === 'Confirmed and Paid') {
    return sanitizeWhatsAppParam(params.paymentMode, 'Online Payment', 80);
  }
  return 'Updated';
}

export function buildOrderStatusWhatsAppPreview(input: WhatsAppOrderStatusInput): string {
  const autoPartial =
    Boolean(input.isPartialRefund) || isPartialRefundAmount(input.refundAmount, input.totalAmount);
  const stage = mapOrderStatusToWhatsAppLabel(String(input.status || ''), {
    isPartialRefund: autoPartial,
  });
  const name = sanitizeWhatsAppParam(input.customerName, 'Customer', 80);
  const orderId = sanitizeWhatsAppParam(input.orderId, 'NC-ORD', 60);
  const summary = input.itemsSummary
    ? sanitizeWhatsAppParam(input.itemsSummary, 'Order items attached in My Orders', 320)
    : formatOrderItemsForWhatsApp(input.items);
  const subtotal = formatWhatsAppInr(input.itemsSubtotal ?? input.totalAmount);
  const state = sanitizeWhatsAppParam(input.deliveryState, 'India', 60);
  const delivery = formatWhatsAppInr(input.deliveryCharge, 'Free (₹0)');
  const total = formatWhatsAppInr(input.totalAmount);
  const trackUrl = `https://www.neydhalclothing.in/my-orders.html?order=${encodeURIComponent(orderId)}`;

  const headerBlock = [
    `Hello ${name},`,
    '',
    'Store Name: Neydhal Clothing',
    'Website: https://www.neydhalclothing.in',
    '',
    `Order Number: ${orderId}`,
    `Order Status: ${stage || sanitizeWhatsAppParam(input.status, 'Updated', 40)}`,
    '',
    'Order Summary:',
    summary,
    '',
    `Items Subtotal: ${subtotal}`,
    `Delivery State: ${state}`,
    `Delivery Charge: ${delivery}`,
    `Total Amount: ${total}`,
  ];

  if (stage === 'Confirmed and Paid') {
    const payMode = sanitizeWhatsAppParam(input.paymentMode, 'Online Payment', 80);
    return [
      ...headerBlock,
      `Payment Mode: ${payMode}`,
      '',
      'Thank you for your payment! Your order is confirmed and will be dispatched shortly. You can track your order anytime using the Track Order button below.',
      `[Button: Track Order → ${trackUrl}]`,
    ].join('\n');
  }

  if (stage === 'Dispatched') {
    const courier = sanitizeWhatsAppParam(input.courierName, 'Courier Partner', 80);
    const awb = sanitizeWhatsAppParam(input.awbNumber, 'Will be updated shortly', 60);
    return [
      ...headerBlock,
      '',
      'Dispatch Details:',
      `Courier Partner: ${courier}`,
      `AWB / Tracking Number: ${awb}`,
      '',
      'Your order has been dispatched and is on its way! You can track your shipment anytime using the Track Order button below.',
      `[Button: Track Order → ${trackUrl}]`,
    ].join('\n');
  }

  if (stage === 'Cancelled') {
    const reason = sanitizeWhatsAppParam(input.cancellationReason, 'Order cancelled', 180);
    return [
      ...headerBlock,
      '',
      `Cancellation Reason: ${reason}`,
      '',
      'Your order has been cancelled. If you paid for this order, your refund update will be shared separately. You can check your order status anytime using the Track Order button below.',
      `[Button: Track Order → ${trackUrl}]`,
    ].join('\n');
  }

  if (stage === 'Partial Refund Initiated') {
    const totalNum = Number(input.totalAmount) || 0;
    const refundNum = Number(input.refundAmount ?? input.totalAmount) || 0;
    const remainingNum =
      input.remainingAmount !== undefined && Number.isFinite(Number(input.remainingAmount))
        ? Math.max(0, Number(input.remainingAmount))
        : Math.max(0, Math.round((totalNum - refundNum) * 100) / 100);
    const refundAmt = formatWhatsAppInr(refundNum);
    const remainingAmt = formatWhatsAppInr(remainingNum);
    const reason = sanitizeWhatsAppParam(
      input.refundReason || input.cancellationReason,
      'Partial return / adjustment',
      180
    );
    const refParts: string[] = [];
    if (input.refundMode) refParts.push(sanitizeWhatsAppParam(input.refundMode, '', 60));
    if (input.refundRef) refParts.push(`Ref: ${sanitizeWhatsAppParam(input.refundRef, '', 60)}`);
    refParts.push(sanitizeWhatsAppParam(input.refundTimeline, '5-7 business days', 60));
    const refLine = sanitizeWhatsAppParam(refParts.join(' | '), '5-7 business days', 180);
    return [
      ...headerBlock,
      '',
      'Partial Refund Details:',
      `Refund Amount: ${refundAmt}`,
      `Remaining Order Value: ${remainingAmt}`,
      `Reason: ${reason}`,
      `Reference & Timeline: ${refLine}`,
      '',
      'A partial refund has been initiated for your order and will reflect in your original payment account based on your bank timeline. You can view your order and credit note details anytime using the Track Order button below.',
      `[Button: Track Order → ${trackUrl}]`,
    ].join('\n');
  }

  if (stage === 'Refund Initiated') {
    const refundAmt = formatWhatsAppInr(input.refundAmount ?? input.totalAmount);
    const refParts: string[] = [];
    if (input.refundMode) refParts.push(sanitizeWhatsAppParam(input.refundMode, '', 60));
    if (input.refundRef) refParts.push(`Ref: ${sanitizeWhatsAppParam(input.refundRef, '', 60)}`);
    refParts.push(sanitizeWhatsAppParam(input.refundTimeline, '5-7 business days', 60));
    const refLine = sanitizeWhatsAppParam(refParts.join(' | '), '5-7 business days', 180);
    return [
      ...headerBlock,
      '',
      'Refund Details:',
      `Refund Amount: ${refundAmt}`,
      `Reference & Timeline: ${refLine}`,
      '',
      'Your refund has been initiated and will reflect in your original payment account based on your bank timeline. You can view your order details anytime using the Track Order button below.',
      `[Button: Track Order → ${trackUrl}]`,
    ].join('\n');
  }

  return [...headerBlock, '', `[Button: Track Order → ${trackUrl}]`].join('\n');
}

async function sendMetaWhatsAppPayload(
  payload: Record<string, unknown>,
  templateName?: string
): Promise<WhatsAppSendResult> {
  const { accessToken, phoneNumberId, configured } = getWhatsAppConfig();
  if (!configured) {
    return {
      ok: false,
      messageId: '',
      templateName,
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
      const errData =
        errObj.error_data && typeof errObj.error_data === 'object'
          ? (errObj.error_data as Record<string, unknown>)
          : {};
      const errDetails = sanitizeWhatsAppParam(errData.details, '', 200);
      const baseErrMsg = String(
        errObj.message || errObj.error_user_msg || `Meta API HTTP ${response.status}`
      );
      const errorCode = String(errObj.code ?? response.status);
      const errorMessage = sanitizeWhatsAppParam(
        errDetails && !baseErrMsg.includes(errDetails) ? `${baseErrMsg} (${errDetails})` : baseErrMsg,
        `Meta API HTTP ${response.status}`,
        320
      );
      console.error('[WhatsApp Cloud API] Send failed', {
        status: response.status,
        templateName: templateName || '',
        errorCode,
        errorType: errObj.type || '',
        errorSubcode: errObj.error_subcode || '',
        errorDetails: errDetails,
        errorMessage,
      });
      return {
        ok: false,
        messageId: '',
        templateName,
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
      templateName,
      errorCode: '',
      errorMessage: '',
    };
  } catch (err) {
    const errorMessage = sanitizeWhatsAppParam(
      err instanceof Error ? err.message : 'Network error calling Meta Graph API',
      'Network error calling Meta Graph API',
      240
    );
    console.error('[WhatsApp Cloud API] Request error', {
      templateName: templateName || '',
      errorMessage,
    });
    return {
      ok: false,
      messageId: '',
      templateName,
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
      templateName: 'neydhal_login_otp',
      errorCode: 'INVALID_PHONE',
      errorMessage: 'Invalid phone number for WhatsApp OTP delivery.',
    };
  }
  if (!/^\d{6}$/.test(code)) {
    return {
      ok: false,
      messageId: '',
      templateName: 'neydhal_login_otp',
      errorCode: 'INVALID_OTP',
      errorMessage: 'OTP must be a 6-digit code.',
    };
  }

  return sendMetaWhatsAppPayload(
    {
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
    },
    'neydhal_login_otp'
  );
}

/**
 * Sends the stage-specific, Meta-compliant Utility template for one of the 5
 * supported order stages:
 *   - Confirmed and Paid       -> neydhal_order_confirmed (8 body params + URL button)
 *   - Dispatched               -> neydhal_order_dispatched (9 body params + URL button)
 *   - Cancelled                -> neydhal_order_cancelled (8 body params + URL button)
 *   - Refund Initiated         -> neydhal_order_refund_initiated (9 body params + URL button)
 *   - Partial Refund Initiated -> neydhal_order_partial_refund (11 body params + URL button)
 *
 * Every parameter is strictly single-line (no \r, \n, or \t) per Meta rules.
 */
export async function sendOrderStatusWhatsApp(
  input: WhatsAppOrderStatusInput
): Promise<WhatsAppSendResult> {
  const autoPartial =
    Boolean(input.isPartialRefund) || isPartialRefundAmount(input.refundAmount, input.totalAmount);
  const stage = mapOrderStatusToWhatsAppLabel(String(input.status || ''), {
    isPartialRefund: autoPartial,
  });
  if (!stage) {
    return {
      ok: false,
      messageId: '',
      errorCode: 'UNSUPPORTED_STAGE',
      errorMessage: `WhatsApp template is not configured for status "${sanitizeWhatsAppParam(input.status, '', 40)}".`,
      skipped: true,
    };
  }

  const templateName = WHATSAPP_ORDER_TEMPLATE_NAMES[stage];
  const to = normalizeWhatsAppPhone(input.phone);
  if (!to) {
    return {
      ok: false,
      messageId: '',
      templateName,
      errorCode: 'INVALID_PHONE',
      errorMessage: 'Order does not have a valid WhatsApp phone number.',
    };
  }

  const customerName = sanitizeWhatsAppParam(input.customerName, 'Customer', 80);
  const orderId = sanitizeWhatsAppParam(input.orderId, 'NC-ORD', 60);
  const itemsSummary = input.itemsSummary
    ? sanitizeWhatsAppParam(input.itemsSummary, 'Order items attached in My Orders', 320)
    : formatOrderItemsForWhatsApp(input.items);
  const itemsSubtotal = sanitizeWhatsAppParam(
    formatWhatsAppInr(input.itemsSubtotal ?? input.totalAmount),
    '₹0',
    30
  );
  const deliveryState = sanitizeWhatsAppParam(input.deliveryState, 'India', 60);
  const deliveryCharge = sanitizeWhatsAppParam(
    formatWhatsAppInr(input.deliveryCharge, 'Free (₹0)'),
    'Free (₹0)',
    30
  );
  const totalAmount = sanitizeWhatsAppParam(formatWhatsAppInr(input.totalAmount), '₹0', 30);

  const baseParams: Array<{ type: 'text'; text: string }> = [
    { type: 'text', text: customerName },
    { type: 'text', text: orderId },
    { type: 'text', text: itemsSummary },
    { type: 'text', text: itemsSubtotal },
    { type: 'text', text: deliveryState },
    { type: 'text', text: deliveryCharge },
    { type: 'text', text: totalAmount },
  ];

  let bodyParams = baseParams;
  if (stage === 'Confirmed and Paid') {
    const paymentMode = sanitizeWhatsAppParam(input.paymentMode, 'Online Payment', 80);
    bodyParams = [...baseParams, { type: 'text', text: paymentMode }];
  } else if (stage === 'Dispatched') {
    const courierName = sanitizeWhatsAppParam(input.courierName, 'Courier Partner', 80);
    const awbNumber = sanitizeWhatsAppParam(input.awbNumber, 'Will be updated shortly', 60);
    bodyParams = [
      ...baseParams,
      { type: 'text', text: courierName },
      { type: 'text', text: awbNumber },
    ];
  } else if (stage === 'Cancelled') {
    const cancellationReason = sanitizeWhatsAppParam(
      input.cancellationReason,
      'Order cancelled',
      180
    );
    bodyParams = [...baseParams, { type: 'text', text: cancellationReason }];
  } else if (stage === 'Partial Refund Initiated') {
    const totalNum = Number(input.totalAmount) || 0;
    const refundNum = Number(input.refundAmount ?? input.totalAmount) || 0;
    const remainingNum =
      input.remainingAmount !== undefined && Number.isFinite(Number(input.remainingAmount))
        ? Math.max(0, Number(input.remainingAmount))
        : Math.max(0, Math.round((totalNum - refundNum) * 100) / 100);
    const refundAmount = sanitizeWhatsAppParam(formatWhatsAppInr(refundNum), '₹0', 30);
    const remainingAmount = sanitizeWhatsAppParam(formatWhatsAppInr(remainingNum), '₹0', 30);
    const refundReason = sanitizeWhatsAppParam(
      input.refundReason || input.cancellationReason,
      'Partial return / adjustment',
      180
    );
    const refParts: string[] = [];
    if (input.refundMode) refParts.push(sanitizeWhatsAppParam(input.refundMode, '', 60));
    if (input.refundRef) refParts.push(`Ref: ${sanitizeWhatsAppParam(input.refundRef, '', 60)}`);
    refParts.push(sanitizeWhatsAppParam(input.refundTimeline, '5-7 business days', 60));
    const refAndTimeline = sanitizeWhatsAppParam(refParts.join(' | '), '5-7 business days', 180);
    bodyParams = [
      ...baseParams,
      { type: 'text', text: refundAmount },
      { type: 'text', text: remainingAmount },
      { type: 'text', text: refundReason },
      { type: 'text', text: refAndTimeline },
    ];
  } else if (stage === 'Refund Initiated') {
    const refundAmount = sanitizeWhatsAppParam(
      formatWhatsAppInr(input.refundAmount ?? input.totalAmount),
      '₹0',
      30
    );
    const refParts: string[] = [];
    if (input.refundMode) refParts.push(sanitizeWhatsAppParam(input.refundMode, '', 60));
    if (input.refundRef) refParts.push(`Ref: ${sanitizeWhatsAppParam(input.refundRef, '', 60)}`);
    refParts.push(sanitizeWhatsAppParam(input.refundTimeline, '5-7 business days', 60));
    const refAndTimeline = sanitizeWhatsAppParam(refParts.join(' | '), '5-7 business days', 180);
    bodyParams = [
      ...baseParams,
      { type: 'text', text: refundAmount },
      { type: 'text', text: refAndTimeline },
    ];
  }

  return sendMetaWhatsAppPayload(
    {
      messaging_product: 'whatsapp',
      to,
      type: 'template',
      template: {
        name: templateName,
        language: { code: 'en_US' },
        components: [
          {
            type: 'body',
            parameters: bodyParams,
          },
          {
            type: 'button',
            sub_type: 'url',
            index: '0',
            parameters: [{ type: 'text', text: encodeURIComponent(orderId) }],
          },
        ],
      },
    },
    templateName
  );
}

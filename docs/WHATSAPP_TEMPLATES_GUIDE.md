# WhatsApp Cloud API Templates Guide (Meta Approval)

This guide contains the **exact Meta-compliant Utility & Authentication templates** configured in `lib/whatsapp.ts`, `server.ts`, and `admin.html`. Every template is designed for direct copy-paste submission in **Meta Business Suite → WhatsApp Manager → Message Templates**.

---

## Meta Compliance Rules Built Into These Templates

- **Category:** `UTILITY` (strictly transactional, zero promotional copy)
- **Language:** `en` (**English**) for the 5 order templates (`neydhal_login_otp` remains `en_US` unless approved under `en`)
- **Zero newlines/tabs inside variable values:** Line breaks live in the template body itself. Multiple order items inside `{{3}}` are joined on one line with ` | ` (Meta rejects variables containing `\n`, `\r`, or `\t` with error `132018`).
- **No leading/trailing variables or adjacent variables:** Every variable is anchored by static text labels and ends with a full static sentence.
- **Dynamic Track Order CTA Button:** Tracking URLs use Meta's **Visit Website → Dynamic URL** button (`https://www.neydhalclothing.in/my-orders.html?order={{1}}`) instead of placing raw URLs inside body parameters (higher approval rate for Utility templates).
- **Under 1,024 chars:** All rendered bodies stay safely under Meta's 1,024-character limit (`{{3}}` order summary is capped at 320 chars).

---

## Quick Reference — Templates to Submit in Meta

| # | Stage / Purpose | Template Name | Category | Language | Body Vars | Button |
| :-: | :--- | :--- | :--- | :--- | :---: | :--- |
| 1 | **Confirmed and Paid** | `neydhal_order_confirmed` | `UTILITY` | `en` | 8 (`{{1}}`–`{{8}}`) | Dynamic URL (`Track Order`) |
| 2 | **Dispatched** | `neydhal_order_dispatched` | `UTILITY` | `en` | 9 (`{{1}}`–`{{9}}`) | Dynamic URL (`Track Order`) |
| 3 | **Cancelled** | `neydhal_order_cancelled` | `UTILITY` | `en` | 8 (`{{1}}`–`{{8}}`) | Dynamic URL (`Track Order`) |
| 4 | **Refund Initiated (Full)** | `neydhal_order_refund_initiated` | `UTILITY` | `en` | 9 (`{{1}}`–`{{9}}`) | Dynamic URL (`Track Order`) |
| 5 | **Partial Refund Initiated** | `neydhal_order_partial_refund` | `UTILITY` | `en` | 11 (`{{1}}`–`{{11}}`) | Dynamic URL (`Track Order`) |
| 6 | **Login / Account Linking OTP** | `neydhal_login_otp` | `AUTHENTICATION` | `en_US` | 1 (`{{1}}`) | Copy Code button (`{{1}}`) |

> Internal packing steps (*Yet to be packed*, *Packed and Ready to Dispatch*) do **not** send WhatsApp messages.
> When a refund amount entered in the Admin Refund Modal is less than the order total, the app automatically switches from `neydhal_order_refund_initiated` to `neydhal_order_partial_refund`.

---

## Common Button Setup (All 5 Order Templates)

Add **1 Call-to-Action button** to each of the 5 order templates below:

- **Type:** `Visit Website`
- **URL Type:** `Dynamic`
- **Button Text:** `Track Order`
- **Website URL:** `https://www.neydhalclothing.in/my-orders.html?order={{1}}`
- **Sample value for button `{{1}}`:** `NC-ORD-1052`

**Optional Static Footer (all 5 order templates):** `Neydhal Clothing`

---

## 1. Confirmed and Paid — `neydhal_order_confirmed`

- **Name:** `neydhal_order_confirmed`
- **Category:** `Utility`
- **Language:** `English` (`en`)
- **Header:** None

### Body (copy exactly)

```text
Hello {{1}},

Store Name: Neydhal Clothing
Website: https://www.neydhalclothing.in

Order Number: {{2}}
Order Status: Confirmed and Paid

Order Summary:
{{3}}

Items Subtotal: {{4}}
Delivery State: {{5}}
Delivery Charge: {{6}}
Total Amount: {{7}}
Payment Mode: {{8}}

Thank you for your payment! Your order is confirmed and will be dispatched shortly. You can track your order anytime using the Track Order button below.
```

### Sample Values for Meta Review

| Variable | Field | Sample Value |
| :--- | :--- | :--- |
| `{{1}}` | Customer Name | `Nandha Goban Kannan` |
| `{{2}}` | Order Number | `NC-ORD-1052` |
| `{{3}}` | Order Summary (single line) | `1. [NC-SAR-101] Royal Plum Kanjivaram Silk Saree × 1 — ₹12,760` |
| `{{4}}` | Items Subtotal | `₹12,760` |
| `{{5}}` | Delivery State | `Tamil Nadu` |
| `{{6}}` | Delivery Charge | `₹40` |
| `{{7}}` | Total Amount | `₹12,800` |
| `{{8}}` | Payment Mode | `Razorpay (UPI)` |
| Button `{{1}}` | Order Number | `NC-ORD-1052` |

---

## 2. Dispatched — `neydhal_order_dispatched`

- **Name:** `neydhal_order_dispatched`
- **Category:** `Utility`
- **Language:** `English` (`en`)
- **Header:** None

### Body (copy exactly)

```text
Hello {{1}},

Store Name: Neydhal Clothing
Website: https://www.neydhalclothing.in

Order Number: {{2}}
Order Status: Dispatched

Order Summary:
{{3}}

Items Subtotal: {{4}}
Delivery State: {{5}}
Delivery Charge: {{6}}
Total Amount: {{7}}

Dispatch Details:
Courier Partner: {{8}}
AWB / Tracking Number: {{9}}

Your order has been dispatched and is on its way! You can track your shipment anytime using the Track Order button below.
```

### Sample Values for Meta Review

| Variable | Field | Sample Value |
| :--- | :--- | :--- |
| `{{1}}` | Customer Name | `Nandha Goban Kannan` |
| `{{2}}` | Order Number | `NC-ORD-1052` |
| `{{3}}` | Order Summary (single line) | `1. [NC-SAR-101] Royal Plum Kanjivaram Silk Saree × 1 — ₹12,760` |
| `{{4}}` | Items Subtotal | `₹12,760` |
| `{{5}}` | Delivery State | `Tamil Nadu` |
| `{{6}}` | Delivery Charge | `₹40` |
| `{{7}}` | Total Amount | `₹12,800` |
| `{{8}}` | Courier Partner | `ST Courier` |
| `{{9}}` | AWB / Tracking Number | `1234567890` |
| Button `{{1}}` | Order Number | `NC-ORD-1052` |

---

## 3. Cancelled — `neydhal_order_cancelled`

- **Name:** `neydhal_order_cancelled`
- **Category:** `Utility`
- **Language:** `English` (`en`)
- **Header:** None

### Body (copy exactly)

```text
Hello {{1}},

Store Name: Neydhal Clothing
Website: https://www.neydhalclothing.in

Order Number: {{2}}
Order Status: Cancelled

Order Summary:
{{3}}

Items Subtotal: {{4}}
Delivery State: {{5}}
Delivery Charge: {{6}}
Total Amount: {{7}}

Cancellation Reason: {{8}}

Your order has been cancelled. If you paid for this order, your refund update will be shared separately. You can check your order status anytime using the Track Order button below.
```

### Sample Values for Meta Review

| Variable | Field | Sample Value |
| :--- | :--- | :--- |
| `{{1}}` | Customer Name | `Nandha Goban Kannan` |
| `{{2}}` | Order Number | `NC-ORD-1052` |
| `{{3}}` | Order Summary (single line) | `1. [NC-SAR-101] Royal Plum Kanjivaram Silk Saree × 1 — ₹12,760` |
| `{{4}}` | Items Subtotal | `₹12,760` |
| `{{5}}` | Delivery State | `Tamil Nadu` |
| `{{6}}` | Delivery Charge | `₹40` |
| `{{7}}` | Total Amount | `₹12,800` |
| `{{8}}` | Cancellation Reason | `Customer requested cancellation` |
| Button `{{1}}` | Order Number | `NC-ORD-1052` |

---

## 4. Refund Initiated — `neydhal_order_refund_initiated`

- **Name:** `neydhal_order_refund_initiated`
- **Category:** `Utility`
- **Language:** `English` (`en`)
- **Header:** None

### Body (copy exactly)

```text
Hello {{1}},

Store Name: Neydhal Clothing
Website: https://www.neydhalclothing.in

Order Number: {{2}}
Order Status: Refund Initiated

Order Summary:
{{3}}

Items Subtotal: {{4}}
Delivery State: {{5}}
Delivery Charge: {{6}}
Total Amount: {{7}}

Refund Details:
Refund Amount: {{8}}
Reference & Timeline: {{9}}

Your refund has been initiated and will reflect in your original payment account based on your bank timeline. You can view your order details anytime using the Track Order button below.
```

### Sample Values for Meta Review

| Variable | Field | Sample Value |
| :--- | :--- | :--- |
| `{{1}}` | Customer Name | `Nandha Goban Kannan` |
| `{{2}}` | Order Number | `NC-ORD-1052` |
| `{{3}}` | Order Summary (single line) | `1. [NC-SAR-101] Royal Plum Kanjivaram Silk Saree × 1 — ₹12,760` |
| `{{4}}` | Items Subtotal | `₹12,760` |
| `{{5}}` | Delivery State | `Tamil Nadu` |
| `{{6}}` | Delivery Charge | `₹40` |
| `{{7}}` | Total Amount | `₹12,800` |
| `{{8}}` | Refund Amount | `₹12,800` |
| `{{9}}` | Reference & Timeline | `Razorpay \| Ref: rfnd_Q1a2B3c4D5 \| 5-7 business days` |
| Button `{{1}}` | Order Number | `NC-ORD-1052` |

---

## 5. Partial Refund Initiated — `neydhal_order_partial_refund`

- **Name:** `neydhal_order_partial_refund`
- **Category:** `Utility`
- **Language:** `English` (`en`)
- **Header:** None

### Body (copy exactly)

```text
Hello {{1}},

Store Name: Neydhal Clothing
Website: https://www.neydhalclothing.in

Order Number: {{2}}
Order Status: Partial Refund Initiated

Order Summary:
{{3}}

Items Subtotal: {{4}}
Delivery State: {{5}}
Delivery Charge: {{6}}
Total Amount: {{7}}

Partial Refund Details:
Refund Amount: {{8}}
Remaining Order Value: {{9}}
Reason: {{10}}
Reference & Timeline: {{11}}

A partial refund has been initiated for your order and will reflect in your original payment account based on your bank timeline. You can view your order and credit note details anytime using the Track Order button below.
```

### Sample Values for Meta Review

| Variable | Field | Sample Value |
| :--- | :--- | :--- |
| `{{1}}` | Customer Name | `Nandha Goban Kannan` |
| `{{2}}` | Order Number | `NC-ORD-1052` |
| `{{3}}` | Order Summary (single line) | `1. [NC-SAR-101] Royal Plum Kanjivaram Silk Saree × 1 — ₹12,760` |
| `{{4}}` | Items Subtotal | `₹12,760` |
| `{{5}}` | Delivery State | `Tamil Nadu` |
| `{{6}}` | Delivery Charge | `₹40` |
| `{{7}}` | Total Amount | `₹12,800` |
| `{{8}}` | Refund Amount | `₹2,000` |
| `{{9}}` | Remaining Order Value | `₹10,800` |
| `{{10}}` | Reason | `Customer requested partial return` |
| `{{11}}` | Reference & Timeline | `Razorpay \| Ref: rfnd_Q1a2B3c4D5 \| 5-7 business days` |
| Button `{{1}}` | Order Number | `NC-ORD-1052` |

---

## 6. Authentication OTP — `neydhal_login_otp`

- **Name:** `neydhal_login_otp`
- **Category:** `Authentication`
- **Language:** `English (US)` (`en_US`)
- **Code delivery setup:** One-time password with **Copy Code** button
- **Body (Meta preset):**
  ```text
  {{1}} is your verification code. For your security, do not share this code.
  ```
- **Expiration warning:** Enable (`5 minutes`)
- **Sample `{{1}}`:** `482910`

---

## Meta Submission & Go-Live Checklist

1. Create all **5 Utility templates** (`neydhal_order_confirmed`, `neydhal_order_dispatched`, `neydhal_order_cancelled`, `neydhal_order_refund_initiated`, `neydhal_order_partial_refund`) plus `neydhal_login_otp` using **English (US)** (`en_US`).
2. Add the **Dynamic URL button** (`Track Order` → `https://www.neydhalclothing.in/my-orders.html?order={{1}}`) on all 5 order templates—if omitted, Meta rejects sends with error `132000`.
3. Paste the exact sample values from each table above when submitting for review.
4. Keep the webhook URL at `https://www.neydhalclothing.in/api/whatsapp/webhook` and subscribe to **`messages`**.
5. Ensure `WHATSAPP_ACCESS_TOKEN`, `WHATSAPP_PHONE_NUMBER_ID`, and `WHATSAPP_VERIFY_TOKEN` are set in Vercel Production env vars.
6. Run the updated `supabase/schema.sql` (`public.whatsapp_otps` and `whatsapp_*` columns on `public.orders`).

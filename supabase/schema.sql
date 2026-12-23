-- ============================================================================
-- Neydhal Clothing — Complete Supabase PostgreSQL Schema, RLS & Seed Script
-- Run this entire script in your Supabase Dashboard -> SQL Editor
-- ============================================================================

-- 1. CATEGORIES
create table if not exists public.categories (
  id text primary key,
  type text not null check (type in ('saree', 'blouse')),
  name text not null,
  image_url text not null default '',
  sort_order integer not null default 0,
  created_at timestamptz not null default now(),
  constraint categories_type_name_key unique (type, name)
);

create index if not exists idx_categories_type_sort on public.categories (type, sort_order, name);

-- 1B. GST CATEGORIES (Tax Rules for Sarees, Zari & Blouses)
create table if not exists public.gst_categories (
  id text primary key,
  name text not null,
  rule_type text not null check (rule_type in ('fixed', 'threshold')),
  hsn_code text not null default '',
  fixed_rate numeric(5,2) null,
  threshold_amount integer not null default 2500 check (threshold_amount >= 0),
  low_rate numeric(5,2) not null default 5,
  high_rate numeric(5,2) not null default 18,
  sort_order integer not null default 0,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

-- 2. PRODUCTS
create table if not exists public.products (
  id text primary key,
  sku text not null unique,
  category text not null check (category in ('saree', 'blouse')),
  subcategory text not null,
  title text not null,
  fabric text not null default 'Pure Handloom Silk',
  description text not null default '',
  price integer not null default 0 check (price >= 0),
  discount_price integer null check (discount_price is null or discount_price >= 0),
  discount_percent integer not null default 0 check (discount_percent >= 0 and discount_percent < 100),
  cost_price numeric(10,2) null check (cost_price is null or cost_price >= 0),
  cost_gst_mode text not null default 'inclusive' check (cost_gst_mode in ('inclusive', 'exclusive')),
  stock_quantity integer not null default 0 check (stock_quantity >= 0),
  sizes jsonb not null default '["Standard"]'::jsonb,
  size_stock jsonb not null default '{"Standard": 0}'::jsonb,
  size_prices jsonb not null default '{}'::jsonb,
  image_url text not null default '',
  images jsonb not null default '[]'::jsonb,
  color_variants jsonb not null default '[]'::jsonb,
  offer_zone boolean not null default false,
  saree_length text not null default '',
  with_blouse boolean not null default true,
  gst_category_id text not null default '',
  hsn_code text not null default '',
  out_of_stock boolean not null default false,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

create index if not exists idx_products_category_sub on public.products (category, subcategory);
create index if not exists idx_products_sku on public.products (sku);
alter table public.products add column if not exists images jsonb not null default '[]'::jsonb;
alter table public.products add column if not exists color_variants jsonb not null default '[]'::jsonb;
alter table public.products add column if not exists offer_zone boolean not null default false;
alter table public.products add column if not exists saree_length text not null default '';
alter table public.products add column if not exists with_blouse boolean not null default true;
alter table public.products add column if not exists gst_category_id text not null default '';
alter table public.products add column if not exists hsn_code text not null default '';
alter table public.products add column if not exists cost_price numeric(10,2) null;
alter table public.products add column if not exists cost_gst_mode text not null default 'inclusive';

-- 2B. PRODUCT_IMAGES (Normalized Multiple Image URLs per Product — Cloudflare R2 URLs)
create table if not exists public.product_images (
  id text primary key,
  product_id text not null references public.products(id) on delete cascade,
  image_url text not null,
  sort_order integer not null default 0,
  is_primary boolean not null default false,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  constraint product_images_product_url_key unique (product_id, image_url)
);

create index if not exists idx_product_images_product_sort
  on public.product_images (product_id, sort_order, created_at);

-- 3. ORDERS
create table if not exists public.orders (
  id text primary key,
  order_number text not null unique,
  customer_id text not null default '',
  customer_name text not null,
  customer_email text not null default '',
  customer_phone text not null,
  customer_phone_wa text not null,
  door_number text not null default '',
  street_name text not null default '',
  town_village text not null default '',
  city_name text not null default '',
  delivery_state text not null default '',
  pincode text not null default '',
  delivery_notes text not null default '',
  delivery_address text not null default '',
  items jsonb not null default '[]'::jsonb,
  total_units integer not null default 0,
  items_subtotal numeric(12,2) not null default 0,
  delivery_charge numeric(12,2) not null default 0,
  subtotal numeric(12,2) not null default 0,
  total_savings numeric(12,2) not null default 0,
  order_status text not null default 'New' check (order_status in ('New', 'Confirmed', 'Payment Sent', 'Paid', 'Dispatched', 'Cancelled', 'Refunded')),
  payment_status text not null default 'Pending' check (payment_status in ('Pending', 'Link Sent', 'Paid', 'Refunded')),
  payment_mode text not null default '',
  payment_utr text not null default '',
  payment_send_count integer not null default 0,
  last_payment_requested_at timestamptz null,
  paid_at timestamptz null,
  dispatch_details jsonb null,
  dispatched_at timestamptz null,
  cancellation_reason text not null default '',
  cancelled_at timestamptz null,
  refund_details jsonb null,
  refunded_at timestamptz null,
  razorpay_order_id text not null default '',
  razorpay_payment_id text not null default '',
  assigned_staff_id text not null default '',
  assigned_staff_username text not null default '',
  assigned_at timestamptz null,
  to_be_packed boolean not null default false,
  to_be_packed_at timestamptz null,
  packed_ready boolean not null default false,
  packed_ready_at timestamptz null,
  customer_gstin text not null default '',
  customer_business_name text not null default '',
  seller_state text not null default 'Tamil Nadu',
  taxable_subtotal numeric(12,2) not null default 0,
  cgst_total numeric(12,2) not null default 0,
  sgst_total numeric(12,2) not null default 0,
  igst_total numeric(12,2) not null default 0,
  total_gst numeric(12,2) not null default 0,
  gst_breakdown jsonb null,
  invoice_number text not null default '',
  credit_note_number text not null default '',
  credit_note_date timestamptz null,
  credit_note_reason text not null default '',
  credit_note_breakdown jsonb null,
  activity_log jsonb not null default '[]'::jsonb,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

create index if not exists idx_orders_created_at on public.orders (created_at desc);
create index if not exists idx_orders_status on public.orders (order_status);

alter table public.orders add column if not exists customer_id text not null default '';
alter table public.orders add column if not exists customer_email text not null default '';
alter table public.orders add column if not exists refund_details jsonb null;
alter table public.orders add column if not exists refunded_at timestamptz null;
alter table public.orders add column if not exists razorpay_order_id text not null default '';
alter table public.orders add column if not exists razorpay_payment_id text not null default '';
alter table public.orders add column if not exists assigned_staff_id text not null default '';
alter table public.orders add column if not exists assigned_staff_username text not null default '';
alter table public.orders add column if not exists assigned_at timestamptz null;
alter table public.orders add column if not exists to_be_packed boolean not null default false;
alter table public.orders add column if not exists to_be_packed_at timestamptz null;
alter table public.orders add column if not exists packed_ready boolean not null default false;
alter table public.orders add column if not exists packed_ready_at timestamptz null;
alter table public.orders add column if not exists customer_gstin text not null default '';
alter table public.orders add column if not exists customer_business_name text not null default '';
alter table public.orders add column if not exists seller_state text not null default 'Tamil Nadu';
alter table public.orders add column if not exists taxable_subtotal numeric(12,2) not null default 0;
alter table public.orders add column if not exists cgst_total numeric(12,2) not null default 0;
alter table public.orders add column if not exists sgst_total numeric(12,2) not null default 0;
alter table public.orders add column if not exists igst_total numeric(12,2) not null default 0;
alter table public.orders add column if not exists total_gst numeric(12,2) not null default 0;
alter table public.orders add column if not exists gst_breakdown jsonb null;
alter table public.orders add column if not exists invoice_number text not null default '';
alter table public.orders add column if not exists credit_note_number text not null default '';
alter table public.orders add column if not exists credit_note_date timestamptz null;
alter table public.orders add column if not exists credit_note_reason text not null default '';
alter table public.orders add column if not exists credit_note_breakdown jsonb null;
alter table public.orders add column if not exists whatsapp_message_id text not null default '';
alter table public.orders add column if not exists whatsapp_delivery_status text not null default '';
alter table public.orders add column if not exists whatsapp_delivery_error text not null default '';
alter table public.orders add column if not exists whatsapp_delivery_updated_at timestamptz null;
alter table public.orders alter column items_subtotal type numeric(12,2) using items_subtotal::numeric(12,2);
alter table public.orders alter column delivery_charge type numeric(12,2) using delivery_charge::numeric(12,2);
alter table public.orders alter column subtotal type numeric(12,2) using subtotal::numeric(12,2);
alter table public.orders alter column total_savings type numeric(12,2) using total_savings::numeric(12,2);

create index if not exists idx_orders_customer_id
  on public.orders (customer_id) where customer_id <> '';
create index if not exists idx_orders_lower_customer_email
  on public.orders (lower(customer_email)) where customer_email <> '';
create index if not exists idx_orders_customer_phone_wa
  on public.orders (customer_phone_wa) where customer_phone_wa <> '';
create index if not exists idx_orders_razorpay_order_id
  on public.orders (razorpay_order_id) where razorpay_order_id <> '';
create index if not exists idx_orders_assigned_staff_id
  on public.orders (assigned_staff_id) where assigned_staff_id <> '';
create index if not exists idx_orders_whatsapp_message_id
  on public.orders (whatsapp_message_id) where whatsapp_message_id <> '';
create index if not exists idx_orders_dispatch_awb
  on public.orders ((dispatch_details->>'awbNumber'))
  where dispatch_details is not null and coalesce(dispatch_details->>'awbNumber', '') <> '';

alter table public.orders drop constraint if exists orders_order_status_check;
alter table public.orders add constraint orders_order_status_check
  check (order_status in ('New', 'Confirmed', 'Payment Sent', 'Paid', 'Dispatched', 'Cancelled', 'Refunded'));
alter table public.orders drop constraint if exists orders_payment_status_check;
alter table public.orders add constraint orders_payment_status_check
  check (payment_status in ('Pending', 'Link Sent', 'Paid', 'Refunded'));

-- 4. NOTICES (Running Notice Board)
create table if not exists public.notices (
  id text primary key,
  message text not null,
  sort_order integer not null default 0,
  is_active boolean not null default true,
  created_at timestamptz not null default now()
);

create index if not exists idx_notices_sort on public.notices (sort_order, created_at);

-- 5. COURIERS
create table if not exists public.couriers (
  id text primary key,
  name text not null,
  tracking_url_template text not null default '',
  address text not null default '',
  customer_care_phone text not null default '',
  support_email text not null default '',
  sac_code text not null default '996812',
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

alter table public.couriers
  add column if not exists support_email text not null default '';
alter table public.couriers
  add column if not exists sac_code text not null default '996812';

-- 6. STORE SETTINGS (Singleton Configuration Row)
create table if not exists public.store_settings (
  id text primary key default 'default',
  whatsapp_number text not null default '919876543210',
  payee_name text not null default '',
  upi_id text not null default '',
  upi_details text not null default '',
  delivery_default_price integer not null default 0 check (delivery_default_price >= 0),
  delivery_state_prices jsonb not null default '{}'::jsonb,
  social_links jsonb not null default '{}'::jsonb,
  youtube_shorts jsonb not null default '[]'::jsonb,
  home_banners jsonb not null default '[]'::jsonb,
  staff_permissions jsonb not null default '{}'::jsonb,
  order_deletion_locked boolean not null default true,
  reset_passcode_hash text null,
  reset_passcode_salt text null,
  reset_passcode_updated_at timestamptz null,
  updated_at timestamptz not null default now()
);

alter table public.store_settings
  add column if not exists social_links jsonb not null default '{}'::jsonb;
alter table public.store_settings
  add column if not exists youtube_shorts jsonb not null default '[]'::jsonb;
alter table public.store_settings
  add column if not exists home_banners jsonb not null default '[]'::jsonb;
alter table public.store_settings
  add column if not exists staff_permissions jsonb not null default '{}'::jsonb;

-- 7. ADMIN USERS (Server-Verified Scrypt Credentials + Google OAuth Ledger)
create table if not exists public.admin_users (
  id text primary key,
  username text not null unique,
  password_hash text not null,
  salt text not null,
  google_email text not null default '',
  google_sub text not null default '',
  is_permanent boolean not null default false,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

alter table public.admin_users add column if not exists google_email text not null default '';
alter table public.admin_users add column if not exists google_sub text not null default '';
alter table public.admin_users add column if not exists is_permanent boolean not null default false;

create unique index if not exists idx_admin_users_lower_username on public.admin_users (lower(username));
create index if not exists idx_admin_users_lower_google_email on public.admin_users (lower(google_email)) where google_email <> '';
create index if not exists idx_admin_users_google_sub on public.admin_users (google_sub) where google_sub <> '';

-- 7B. STAFF USERS (Ledger-Managed Staff Credentials + Google OAuth)
create table if not exists public.staff_users (
  id text primary key,
  username text not null unique,
  full_name text not null default '',
  password_hash text not null,
  salt text not null,
  google_email text not null default '',
  google_sub text not null default '',
  is_active boolean not null default true,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

alter table public.staff_users add column if not exists full_name text not null default '';
alter table public.staff_users add column if not exists google_email text not null default '';
alter table public.staff_users add column if not exists google_sub text not null default '';
alter table public.staff_users add column if not exists is_active boolean not null default true;

create unique index if not exists idx_staff_users_lower_username on public.staff_users (lower(username));
create index if not exists idx_staff_users_lower_google_email on public.staff_users (lower(google_email)) where google_email <> '';
create index if not exists idx_staff_users_google_sub on public.staff_users (google_sub) where google_sub <> '';

-- 7C. CUSTOMER USERS (Registered Storefront Customers + Google OAuth)
create table if not exists public.customer_users (
  id text primary key,
  full_name text not null,
  email text not null default '',
  whatsapp_number text not null,
  upi_number text not null default '',
  use_both_for_checkout boolean not null default true,
  password_hash text not null default '',
  salt text not null default '',
  recovery_pin_hash text not null default '',
  recovery_pin_salt text not null default '',
  google_sub text not null default '',
  google_email text not null default '',
  avatar_url text not null default '',
  saved_addresses jsonb not null default '[]'::jsonb,
  bag_items jsonb not null default '[]'::jsonb,
  session_version integer not null default 1,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

alter table public.customer_users add column if not exists email text not null default '';
alter table public.customer_users add column if not exists upi_number text not null default '';
alter table public.customer_users add column if not exists use_both_for_checkout boolean not null default true;
alter table public.customer_users add column if not exists recovery_pin_hash text not null default '';
alter table public.customer_users add column if not exists recovery_pin_salt text not null default '';
alter table public.customer_users add column if not exists google_sub text not null default '';
alter table public.customer_users add column if not exists google_email text not null default '';
alter table public.customer_users add column if not exists avatar_url text not null default '';
alter table public.customer_users add column if not exists saved_addresses jsonb not null default '[]'::jsonb;
alter table public.customer_users add column if not exists bag_items jsonb not null default '[]'::jsonb;
alter table public.customer_users add column if not exists session_version integer not null default 1;

create unique index if not exists idx_customer_users_whatsapp on public.customer_users (whatsapp_number);
create index if not exists idx_customer_users_lower_email on public.customer_users (lower(email)) where email <> '';
create index if not exists idx_customer_users_lower_google_email on public.customer_users (lower(google_email)) where google_email <> '';
create index if not exists idx_customer_users_google_sub on public.customer_users (google_sub) where google_sub <> '';
create unique index if not exists idx_customer_users_unique_google_sub on public.customer_users (google_sub) where google_sub <> '';

-- 7D. CUSTOMER SESSIONS (Active Sessions & Refresh Tokens)
create table if not exists public.customer_sessions (
  id text primary key,
  customer_id text not null references public.customer_users(id) on delete cascade,
  session_token_hash text not null unique,
  refresh_token_hash text not null default '',
  user_agent text not null default '',
  expires_at timestamptz not null,
  created_at timestamptz not null default now()
);

create index if not exists idx_customer_sessions_customer_id on public.customer_sessions (customer_id);
create index if not exists idx_customer_sessions_expires_at on public.customer_sessions (expires_at);

-- 8. ADMIN NOTIFICATIONS
create table if not exists public.admin_notifications (
  id text primary key,
  order_id text null,
  category text not null default 'order',
  severity text not null default 'primary',
  badge text not null default 'Notification',
  title text not null,
  message text not null default '',
  is_read boolean not null default false,
  created_at timestamptz not null default now()
);

create index if not exists idx_admin_notifications_created on public.admin_notifications (created_at desc);

-- 9. ADMIN PUSH SUBSCRIPTIONS (Web Push API)
create table if not exists public.admin_push_subscriptions (
  id text primary key,
  endpoint text not null unique,
  p256dh text not null,
  auth text not null,
  admin_username text not null default '',
  user_agent text not null default '',
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

create index if not exists idx_admin_push_subscriptions_updated on public.admin_push_subscriptions (updated_at desc);

-- 10. CUSTOMER NOTIFICATIONS (New Stock, Restock, Notice Board)
create table if not exists public.customer_notifications (
  id text primary key,
  category text not null check (category in ('new_stock', 'restock', 'out_of_stock', 'notice')),
  title text not null,
  message text not null default '',
  product_id text null,
  product_sku text null,
  product_image text not null default '',
  target_url text not null default '/index.html',
  created_at timestamptz not null default now()
);

create index if not exists idx_customer_notifications_created on public.customer_notifications (created_at desc);

-- 11. CUSTOMER PUSH SUBSCRIPTIONS (Customer Web Push API)
create table if not exists public.customer_push_subscriptions (
  id text primary key,
  endpoint text not null unique,
  p256dh text not null,
  auth text not null,
  customer_id text not null default '',
  customer_phone text not null default '',
  user_agent text not null default '',
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

alter table public.customer_push_subscriptions
  add column if not exists customer_id text not null default '';
alter table public.customer_push_subscriptions
  add column if not exists customer_phone text not null default '';

create index if not exists idx_customer_push_subscriptions_updated on public.customer_push_subscriptions (updated_at desc);
create index if not exists idx_customer_push_subscriptions_customer_id on public.customer_push_subscriptions (customer_id);
create index if not exists idx_customer_push_subscriptions_customer_phone on public.customer_push_subscriptions (customer_phone);

-- 12. SHIPMENT TRACKING CACHE (ST Courier Server-Side Tracking)
create table if not exists public.shipment_tracking (
  awb text primary key,
  courier text not null default 'stcourier',
  heading_text text not null default '',
  current_status text not null default 'Unknown',
  current_location text not null default '',
  is_delivered boolean not null default false,
  timeline jsonb not null default '[]'::jsonb,
  checked_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

create index if not exists idx_shipment_tracking_active
  on public.shipment_tracking (is_delivered, checked_at)
  where is_delivered = false;

-- 13. PRODUCT REVIEWS (Customer Ratings & Reviews)
create table if not exists public.product_reviews (
  id text primary key,
  product_id text not null references public.products(id) on delete cascade,
  customer_id text not null default '',
  reviewer_name text not null,
  rating integer not null check (rating >= 1 and rating <= 5),
  title text not null default '',
  comment text not null,
  verified_purchase boolean not null default false,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

create index if not exists idx_product_reviews_product_created
  on public.product_reviews (product_id, created_at desc);

-- ============================================================================
-- UPDATED_AT TRIGGER HELPER
-- ============================================================================
create or replace function public.set_updated_at()
returns trigger
language plpgsql
as $$
begin
  new.updated_at = now();
  return new;
end;
$$;

drop trigger if exists trg_gst_categories_updated_at on public.gst_categories;
create trigger trg_gst_categories_updated_at
  before update on public.gst_categories
  for each row execute function public.set_updated_at();

drop trigger if exists trg_products_updated_at on public.products;
create trigger trg_products_updated_at
  before update on public.products
  for each row execute function public.set_updated_at();

drop trigger if exists trg_product_images_updated_at on public.product_images;
create trigger trg_product_images_updated_at
  before update on public.product_images
  for each row execute function public.set_updated_at();

drop trigger if exists trg_orders_updated_at on public.orders;
create trigger trg_orders_updated_at
  before update on public.orders
  for each row execute function public.set_updated_at();

drop trigger if exists trg_couriers_updated_at on public.couriers;
create trigger trg_couriers_updated_at
  before update on public.couriers
  for each row execute function public.set_updated_at();

drop trigger if exists trg_store_settings_updated_at on public.store_settings;
create trigger trg_store_settings_updated_at
  before update on public.store_settings
  for each row execute function public.set_updated_at();

drop trigger if exists trg_admin_users_updated_at on public.admin_users;
create trigger trg_admin_users_updated_at
  before update on public.admin_users
  for each row execute function public.set_updated_at();

drop trigger if exists trg_staff_users_updated_at on public.staff_users;
create trigger trg_staff_users_updated_at
  before update on public.staff_users
  for each row execute function public.set_updated_at();

drop trigger if exists trg_customer_users_updated_at on public.customer_users;
create trigger trg_customer_users_updated_at
  before update on public.customer_users
  for each row execute function public.set_updated_at();

drop trigger if exists trg_admin_push_subscriptions_updated_at on public.admin_push_subscriptions;
create trigger trg_admin_push_subscriptions_updated_at
  before update on public.admin_push_subscriptions
  for each row execute function public.set_updated_at();

drop trigger if exists trg_customer_push_subscriptions_updated_at on public.customer_push_subscriptions;
create trigger trg_customer_push_subscriptions_updated_at
  before update on public.customer_push_subscriptions
  for each row execute function public.set_updated_at();

drop trigger if exists trg_shipment_tracking_updated_at on public.shipment_tracking;
create trigger trg_shipment_tracking_updated_at
  before update on public.shipment_tracking
  for each row execute function public.set_updated_at();

drop trigger if exists trg_product_reviews_updated_at on public.product_reviews;
create trigger trg_product_reviews_updated_at
  before update on public.product_reviews
  for each row execute function public.set_updated_at();

-- ============================================================================
-- ROW LEVEL SECURITY (RLS) POLICIES
-- Note: Server API routes use SUPABASE_SERVICE_ROLE_KEY which safely bypasses
-- RLS, while direct browser access to orders/settings/admin_users is blocked.
-- ============================================================================
alter table public.categories enable row level security;
alter table public.gst_categories enable row level security;
alter table public.products enable row level security;
alter table public.product_images enable row level security;
alter table public.orders enable row level security;
alter table public.notices enable row level security;
alter table public.couriers enable row level security;
alter table public.store_settings enable row level security;
alter table public.admin_users enable row level security;
alter table public.staff_users enable row level security;
alter table public.customer_users enable row level security;
alter table public.customer_sessions enable row level security;
alter table public.admin_notifications enable row level security;
alter table public.admin_push_subscriptions enable row level security;
alter table public.customer_notifications enable row level security;
alter table public.customer_push_subscriptions enable row level security;
alter table public.shipment_tracking enable row level security;
alter table public.product_reviews enable row level security;

-- Public read-only access for catalog, notices & customer notifications (writes blocked for anon/authenticated)
drop policy if exists "Public read categories" on public.categories;
create policy "Public read categories"
  on public.categories for select
  to anon, authenticated
  using (true);

drop policy if exists "Public read gst categories" on public.gst_categories;
create policy "Public read gst categories"
  on public.gst_categories for select
  to anon, authenticated
  using (true);

drop policy if exists "Public read products" on public.products;
create policy "Public read products"
  on public.products for select
  to anon, authenticated
  using (true);

drop policy if exists "Public read product images" on public.product_images;
create policy "Public read product images"
  on public.product_images for select
  to anon, authenticated
  using (true);

drop policy if exists "Public read active notices" on public.notices;
create policy "Public read active notices"
  on public.notices for select
  to anon, authenticated
  using (is_active = true);

drop policy if exists "Public read customer notifications" on public.customer_notifications;
create policy "Public read customer notifications"
  on public.customer_notifications for select
  to anon, authenticated
  using (true);

drop policy if exists "Public read product reviews" on public.product_reviews;
create policy "Public read product reviews"
  on public.product_reviews for select
  to anon, authenticated
  using (true);

-- Explicitly no anon/authenticated policies on orders, couriers, store_settings,
-- admin_users, customer_users, customer_sessions, admin_notifications, or push subscriptions:
-- all writes go through the server proxy.

-- Ensure schema and table privileges are granted cleanly
grant usage on schema public to postgres, anon, authenticated, service_role;
grant all on all tables in schema public to service_role;
grant all on all sequences in schema public to service_role;
grant all on table
  public.categories,
  public.gst_categories,
  public.products,
  public.product_images,
  public.orders,
  public.notices,
  public.couriers,
  public.store_settings,
  public.admin_users,
  public.staff_users,
  public.customer_users,
  public.customer_sessions,
  public.admin_notifications,
  public.admin_push_subscriptions,
  public.customer_notifications,
  public.customer_push_subscriptions,
  public.shipment_tracking,
  public.product_reviews
  to service_role;
grant select on public.categories, public.gst_categories, public.products, public.product_images, public.notices, public.customer_notifications, public.product_reviews to anon, authenticated;
alter default privileges for role postgres in schema public grant all on tables to service_role;
alter default privileges for role postgres in schema public grant all on sequences to service_role;

-- ============================================================================
-- ATOMIC ACCOUNT REBINDING TRANSACTIONAL RPC
-- Preserves existing user_id anchor, maps orders & rebinds profile to new
-- Google account + mobile number, and permanently deletes old credentials,
-- old saved profile data, conflicting secondary rows, and all active sessions.
-- ============================================================================
drop function if exists public.rebind_customer_account(text, text, text, text, text, text, boolean, text);

create or replace function public.rebind_customer_account(
  p_google_sub text,
  p_google_email text,
  p_avatar_url text,
  p_whatsapp_number text,
  p_full_name text,
  p_upi_number text,
  p_use_both_for_checkout boolean default true,
  p_preferred_anchor_id text default '',
  p_recovery_pin_hash text default '',
  p_recovery_pin_salt text default ''
)
returns setof public.customer_users
language plpgsql
security definer
set search_path = public
as $$
declare
  v_clean_sub text := trim(coalesce(p_google_sub, ''));
  v_clean_email text := lower(trim(coalesce(p_google_email, '')));
  v_clean_wa text := trim(coalesce(p_whatsapp_number, ''));
  v_matched_ids text[] := '{}';
  v_delete_ids text[] := '{}';
  v_anchor_id text := null;
  v_google_id text := null;
  v_phone_id text := null;
begin
  if v_clean_sub = '' or v_clean_email = '' or v_clean_wa = '' then
    raise exception 'INVALID_REBIND_INPUT';
  end if;

  -- Lock all conflicting customer rows in deterministic order to avoid deadlocks
  select coalesce(array_agg(id order by created_at asc, id asc), '{}')
    into v_matched_ids
  from (
    select id, created_at
    from public.customer_users
    where (google_sub <> '' and google_sub = v_clean_sub)
       or whatsapp_number = v_clean_wa
       or (google_sub = '' and v_clean_email <> '' and (lower(google_email) = v_clean_email or lower(email) = v_clean_email))
    order by id asc
    for update
  ) locked;

  if coalesce(array_length(v_matched_ids, 1), 0) = 0 then
    raise exception 'NO_MATCHING_ACCOUNT_FOUND';
  end if;

  select id into v_google_id
  from public.customer_users
  where id = any(v_matched_ids)
    and ((google_sub <> '' and google_sub = v_clean_sub)
      or (google_sub = '' and v_clean_email <> '' and (lower(google_email) = v_clean_email or lower(email) = v_clean_email)))
  order by created_at asc, id asc
  limit 1;

  select id into v_phone_id
  from public.customer_users
  where id = any(v_matched_ids)
    and whatsapp_number = v_clean_wa
  order by created_at asc, id asc
  limit 1;

  if trim(coalesce(p_preferred_anchor_id, '')) <> ''
     and trim(p_preferred_anchor_id) = any(v_matched_ids) then
    v_anchor_id := trim(p_preferred_anchor_id);
  else
    v_anchor_id := coalesce(v_phone_id, v_google_id, v_matched_ids[1]);
  end if;

  select coalesce(array_agg(mid), '{}')
    into v_delete_ids
  from unnest(v_matched_ids) as mid
  where mid <> v_anchor_id;

  -- 1. Permanently delete all active sessions & refresh tokens across matched accounts
  if to_regclass('public.customer_sessions') is not null then
    delete from public.customer_sessions
    where customer_id = any(v_matched_ids);
  end if;

  -- 2. Re-point orders & product reviews from any secondary merged account to the surviving user_id anchor
  if coalesce(array_length(v_delete_ids, 1), 0) > 0 then
    update public.orders
    set
      customer_id = v_anchor_id,
      customer_email = v_clean_email,
      customer_phone = v_clean_wa,
      customer_phone_wa = case
        when length(v_clean_wa) = 10 then '91' || v_clean_wa
        else v_clean_wa
      end
    where customer_id = any(v_delete_ids);

    if to_regclass('public.product_reviews') is not null then
      update public.product_reviews
      set customer_id = v_anchor_id
      where customer_id = any(v_delete_ids);
    end if;

    -- 3. Delete secondary conflicting account rows BEFORE updating anchor so UNIQUE constraints never collide
    delete from public.customer_users
    where id = any(v_delete_ids);
  end if;

  -- Keep anchor account's orders mapped to the newly bound customer data
  update public.orders
  set
    customer_email = v_clean_email,
    customer_phone = v_clean_wa,
    customer_phone_wa = case
      when length(v_clean_wa) = 10 then '91' || v_clean_wa
      else v_clean_wa
    end
  where customer_id = v_anchor_id;

  -- 4. Update the existing user_id anchor & wipe old credentials, old saved addresses & old sessions
  return query
  update public.customer_users
  set
    full_name = trim(coalesce(p_full_name, '')),
    email = v_clean_email,
    whatsapp_number = v_clean_wa,
    upi_number = trim(coalesce(p_upi_number, '')),
    use_both_for_checkout = coalesce(p_use_both_for_checkout, true),
    password_hash = '',
    salt = '',
    recovery_pin_hash = trim(coalesce(p_recovery_pin_hash, '')),
    recovery_pin_salt = trim(coalesce(p_recovery_pin_salt, '')),
    google_sub = v_clean_sub,
    google_email = v_clean_email,
    avatar_url = trim(coalesce(p_avatar_url, '')),
    saved_addresses = '[]'::jsonb,
    session_version = coalesce(session_version, 1) + 1,
    updated_at = now()
  where id = v_anchor_id
  returning *;
end;
$$;

revoke all on function public.rebind_customer_account(text, text, text, text, text, text, boolean, text, text, text) from public;
grant execute on function public.rebind_customer_account(text, text, text, text, text, text, boolean, text, text, text) to service_role;

-- Backfill products.images and product_images from existing product rows (safe & idempotent)
update public.products
set images = jsonb_build_array(image_url)
where coalesce(jsonb_array_length(images), 0) = 0
  and trim(coalesce(image_url, '')) <> '';

insert into public.product_images (id, product_id, image_url, sort_order, is_primary)
select
  p.id || '-img-' || img.ord::text,
  p.id,
  trim(img.url),
  (img.ord - 1)::integer,
  (img.ord = 1)
from public.products p
cross join lateral jsonb_array_elements_text(
  case
    when coalesce(jsonb_array_length(p.images), 0) > 0 then p.images
    when trim(coalesce(p.image_url, '')) <> '' then jsonb_build_array(p.image_url)
    else '[]'::jsonb
  end
) with ordinality as img(url, ord)
where trim(coalesce(img.url, '')) <> ''
on conflict (product_id, image_url) do update
set
  sort_order = excluded.sort_order,
  is_primary = excluded.is_primary,
  updated_at = now();

-- ============================================================================
-- INITIAL SEED DATA (Idempotent: ON CONFLICT DO NOTHING)
-- ============================================================================

-- Seed Categories
insert into public.categories (id, type, name, image_url, sort_order) values
  ('cat-saree-kanjivaram', 'saree', 'Kanjivaram Silks', '/src/assets/images/saree_kanjivaram_plum_gold_1796205997384.jpg', 1),
  ('cat-saree-banarasi', 'saree', 'Banarasi Silks', '/src/assets/images/saree_banarasi_crimson_1796205997451.jpg', 2),
  ('cat-saree-organza', 'saree', 'Organza & Festive', '/src/assets/images/saree_pastel_organza_1796205997567.jpg', 3),
  ('cat-saree-paithani', 'saree', 'Paithani Heritage', '', 4),
  ('cat-blouse-bridal', 'blouse', 'Bridal & Maggam', '/src/assets/images/blouse_kanjivaram_burgundy_1796205349803.jpg', 1),
  ('cat-blouse-banarasi', 'blouse', 'Banarasi Brocade', '/src/assets/images/blouse_banarasi_emerald_1796205350580.jpg', 2),
  ('cat-blouse-chikankari', 'blouse', 'Chikankari & Threadwork', '/src/assets/images/blouse_ivory_chikankari_1796205352125.jpg', 3),
  ('cat-blouse-tussar', 'blouse', 'Tussar & Mirror Work', '/src/assets/images/blouse_mustard_tussar_1796205352383.jpg', 4),
  ('cat-blouse-velvet', 'blouse', 'Velvet & Partywear', '/src/assets/images/blouse_midnight_velvet_1796205352684.jpg', 5)
on conflict (type, name) do nothing;

-- Seed Products
insert into public.products (
  id, sku, category, subcategory, title, fabric, description,
  price, discount_price, discount_percent, stock_quantity,
  sizes, size_stock, size_prices, image_url, out_of_stock
) values
  (
    'saree-1', 'SAR001', 'saree', 'Kanjivaram Silks',
    'Royal Plum Kanjivaram Silk Saree', 'Pure Kanjivaram Silk · Zari Border',
    'Pure handwoven Kanjivaram silk saree with rich temple gold zari border and contrast woven pallu.',
    14500, 12760, 12, 6,
    '["Standard"]'::jsonb, '{"Standard": 6}'::jsonb, '{}'::jsonb,
    '/src/assets/images/saree_kanjivaram_plum_gold_1796205997384.jpg', false
  ),
  (
    'blouse-1', 'BLO001', 'blouse', 'Bridal & Maggam',
    'Kanjivaram Silk Embroidery Blouse', 'Kanjivaram Silk · Maggam Work',
    'Hand-embroidered bridal blouse crafted in pure Kanjivaram silk with intricate maggam detailing.',
    4950, 4200, 15, 8,
    '["S","M","L","XL"]'::jsonb, '{"S": 2, "M": 5, "L": 1, "XL": 0}'::jsonb, '{}'::jsonb,
    '/src/assets/images/blouse_kanjivaram_burgundy_1796205349803.jpg', false
  ),
  (
    'saree-2', 'SAR002', 'saree', 'Banarasi Silks',
    'Crimson Banarasi Katan Silk Saree', 'Banarasi Katan · Floral Jaal',
    'Classic crimson Banarasi Katan silk featuring fine floral jaal motifs woven in antique gold zari.',
    14500, null, 0, 3,
    '["Standard"]'::jsonb, '{"Standard": 3}'::jsonb, '{}'::jsonb,
    '/src/assets/images/saree_banarasi_crimson_1796205997451.jpg', false
  ),
  (
    'blouse-2', 'BLO002', 'blouse', 'Banarasi Brocade',
    'Emerald Banarasi Brocade Blouse', 'Banarasi Silk · Gold Butti',
    'Tailored emerald Banarasi brocade blouse finished with gold butti weaves and 2-inch seam allowance.',
    4200, 3570, 15, 10,
    '["S","M","L","XL","XXL"]'::jsonb, '{"S": 1, "M": 3, "L": 4, "XL": 2, "XXL": 0}'::jsonb, '{}'::jsonb,
    '/src/assets/images/blouse_banarasi_emerald_1796205350580.jpg', false
  ),
  (
    'saree-3', 'SAR003', 'saree', 'Organza & Festive',
    'Champagne Zari Organza Saree', 'Silk Organza · Pearl Border',
    'Feather-light champagne silk organza saree accented with delicate pearl edging and subtle zari.',
    9800, 8330, 15, 6,
    '["Standard"]'::jsonb, '{"Standard": 6}'::jsonb, '{}'::jsonb,
    '/src/assets/images/saree_pastel_organza_1796205997567.jpg', false
  ),
  (
    'blouse-3', 'BLO003', 'blouse', 'Chikankari & Threadwork',
    'Ivory Pearl Chikankari Blouse', 'Raw Silk · Lucknowi Threadwork',
    'Ivory raw silk blouse adorned with fine Lucknowi chikankari embroidery and subtle pearl highlights.',
    3450, null, 0, 5,
    '["S","M","L"]'::jsonb, '{"S": 2, "M": 0, "L": 3}'::jsonb, '{}'::jsonb,
    '/src/assets/images/blouse_ivory_chikankari_1796205352125.jpg', false
  ),
  (
    'blouse-4', 'BLO004', 'blouse', 'Tussar & Mirror Work',
    'Mustard Tussar Mirror-Work Blouse', 'Tussar Silk · Kutch Craft',
    'Festive mustard tussar silk blouse embellished with traditional Kutch mirror work.',
    3400, 2890, 15, 10,
    '["M","L","XL","XXL"]'::jsonb, '{"M": 4, "L": 2, "XL": 3, "XXL": 1}'::jsonb, '{}'::jsonb,
    '/src/assets/images/blouse_mustard_tussar_1796205352383.jpg', false
  ),
  (
    'saree-4', 'SAR004', 'saree', 'Paithani Heritage',
    'Handloom Paithani Lotus Silk Saree', 'Paithani Silk · Woven Pallu',
    'Heritage Paithani silk saree woven with traditional lotus motifs and rich zari pallu.',
    16200, null, 0, 0,
    '["Standard"]'::jsonb, '{"Standard": 0}'::jsonb, '{}'::jsonb,
    '', true
  ),
  (
    'blouse-5', 'BLO005', 'blouse', 'Velvet & Partywear',
    'Midnight Velvet Zardozi Blouse', 'Silk Velvet · Antique Zardozi',
    'Plush midnight silk velvet blouse detailed with hand-worked antique zardozi borders.',
    4800, null, 0, 0,
    '["S","M","L","XL"]'::jsonb, '{"S": 0, "M": 0, "L": 0, "XL": 0}'::jsonb, '{}'::jsonb,
    '/src/assets/images/blouse_midnight_velvet_1796205352684.jpg', true
  ),
  (
    'blouse-6', 'BLO006', 'blouse', 'Bridal & Maggam',
    'Rosewood Bridal Zari Atelier Blouse', 'Kanjivaram Silk · Bridal Edit',
    'Bespoke bridal atelier blouse in Kanjivaram silk with per-size tailored proportions.',
    6200, 4960, 20, 7,
    '["S","M","L","XL","XXL"]'::jsonb,
    '{"S": 1, "M": 2, "L": 2, "XL": 1, "XXL": 1}'::jsonb,
    '{"S": 5800, "M": 6200, "L": 6500, "XL": 6800, "XXL": 7100}'::jsonb,
    '/src/assets/images/hero_saree_blouse_atelier_1796205351330.jpg', false
  ),
  (
    'blouse-7', 'BLO007', 'blouse', 'Banarasi Brocade',
    'Temple Border Paithani Silk Blouse', 'Paithani Silk · Handloom Weave',
    'Handloom Paithani silk blouse styled with classic temple zari borders.',
    3950, null, 0, 8,
    '["S","M","L","XL"]'::jsonb, '{"S": 2, "M": 3, "L": 1, "XL": 2}'::jsonb, '{}'::jsonb,
    '', false
  ),
  (
    'blouse-8', 'BLO008', 'blouse', 'Velvet & Partywear',
    'Royal Plum Organza Sequined Blouse', 'Silk Organza · Tonal Sequins',
    'Sheer-sleeved royal plum silk organza blouse highlighted with tonal hand-sewn sequins.',
    2650, null, 0, 0,
    '["M","L","XL"]'::jsonb, '{"M": 0, "L": 0, "XL": 0}'::jsonb, '{}'::jsonb,
    '', true
  )
on conflict (id) do nothing;

-- Seed Notices
insert into public.notices (id, message, sort_order, is_active) values
  ('notice-1', 'Welcome to Neydhal Clothing: Explore Saree & Blouse Categories or search directly by SKU Code', 1, true),
  ('notice-2', 'Live Per-Size Stock & Size Pricing Updates on Every Blouse & Saree', 2, true),
  ('notice-3', '2-Inch Internal Seam Allowance on All Ready-to-Wear Blouses', 3, true),
  ('notice-4', 'Add multiple Sarees & Blouses to your Bag & Place Bulk Orders Easily', 4, true),
  ('notice-5', 'Pan-India Dispatch within 48 Hours', 5, true)
on conflict (id) do nothing;

-- Seed Default GST Categories
insert into public.gst_categories (
  id, name, rule_type, hsn_code, fixed_rate, threshold_amount, low_rate, high_rate, sort_order
) values
  ('gst-saree-5', 'Handloom & Silk Sarees (5% Fixed)', 'fixed', '5007', 5.00, 2500, 5.00, 5.00, 1),
  ('gst-zari-3', 'Pure Zari & Bullion Sarees (3% Fixed)', 'fixed', '5605', 3.00, 2500, 3.00, 3.00, 2),
  ('gst-apparel-threshold', 'Tailored Blouses & Apparel (5% <= Rs.2500 / 18% > Rs.2500)', 'threshold', '6206', null, 2500, 5.00, 18.00, 3)
on conflict (id) do nothing;

-- Backfill GST category defaults on existing products (safe & idempotent)
update public.products
set
  gst_category_id = case
    when id = 'saree-4' then 'gst-zari-3'
    when category = 'saree' then 'gst-saree-5'
    else 'gst-apparel-threshold'
  end,
  hsn_code = case
    when trim(coalesce(hsn_code, '')) <> '' then hsn_code
    when id = 'saree-4' then '5605'
    when category = 'saree' then '5007'
    else '6206'
  end
where trim(coalesce(gst_category_id, '')) = '';

-- Seed Default Store Settings
insert into public.store_settings (
  id, whatsapp_number, payee_name, upi_id, upi_details,
  delivery_default_price, delivery_state_prices, social_links, order_deletion_locked
) values (
  'default',
  '919876543210',
  '',
  '',
  '',
  0,
  '{}'::jsonb,
  '{}'::jsonb,
  true
)
on conflict (id) do nothing;

-- 11. PRIVATE R2 INVOICE ARCHIVE VAULT (Tax Invoices, Credit Notes & Cumulative GST Packs)
create table if not exists public.invoice_archives (
  id text primary key,
  order_id text not null default '',
  order_number text not null default '',
  invoice_number text not null default '',
  doc_type text not null,
  financial_year text not null default '',
  month_key text not null default '',
  r2_bucket text not null default 'neydhal-invoices',
  r2_key text not null,
  file_name text not null,
  content_type text not null default 'application/pdf',
  file_size_bytes integer not null default 0,
  sac_code text not null default '',
  total_amount numeric(12,2) not null default 0,
  total_gst numeric(12,2) not null default 0,
  metadata jsonb not null default '{}'::jsonb,
  archived_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

create index if not exists idx_invoice_archives_fy_month
  on public.invoice_archives (financial_year, month_key, archived_at desc);
create index if not exists idx_invoice_archives_order_id
  on public.invoice_archives (order_id) where order_id <> '';
create index if not exists idx_invoice_archives_doc_type
  on public.invoice_archives (doc_type, archived_at desc);

alter table public.invoice_archives drop constraint if exists invoice_archives_doc_type_check;
alter table public.invoice_archives add constraint invoice_archives_doc_type_check
  check (doc_type in ('tax_invoice', 'credit_note', 'cumulative_summary_pdf', 'cumulative_summary_csv', 'cumulative_register_pdf', 'cumulative_register_csv'));

drop trigger if exists trg_invoice_archives_updated_at on public.invoice_archives;
create trigger trg_invoice_archives_updated_at
  before update on public.invoice_archives
  for each row execute function public.set_updated_at();

alter table public.invoice_archives enable row level security;
grant all on table public.invoice_archives to service_role;

-- 12. MANUAL GST INVOICES (Admin-Entered B2C, B2B & Credit Note Records)
create table if not exists public.manual_gst_invoices (
  id text primary key,
  doc_type text not null check (doc_type in ('b2c', 'b2b', 'credit_note')),
  invoice_number text not null,
  invoice_date date not null default current_date,
  order_reference text not null default '',
  original_invoice_number text not null default '',
  original_invoice_date text not null default '',
  customer_name text not null default '',
  customer_business_name text not null default '',
  customer_gstin text not null default '',
  customer_phone text not null default '',
  customer_email text not null default '',
  delivery_state text not null default 'Tamil Nadu',
  grand_total numeric(12,2) not null default 0,
  total_gst numeric(12,2) not null default 0,
  payload jsonb not null default '{}'::jsonb,
  created_by text not null default '',
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

create index if not exists idx_manual_gst_invoices_created_at
  on public.manual_gst_invoices (created_at desc);
create index if not exists idx_manual_gst_invoices_doc_type
  on public.manual_gst_invoices (doc_type, created_at desc);
create index if not exists idx_manual_gst_invoices_invoice_number
  on public.manual_gst_invoices (invoice_number);

drop trigger if exists trg_manual_gst_invoices_updated_at on public.manual_gst_invoices;
create trigger trg_manual_gst_invoices_updated_at
  before update on public.manual_gst_invoices
  for each row execute function public.set_updated_at();

alter table public.manual_gst_invoices enable row level security;
grant all on table public.manual_gst_invoices to service_role;

-- 13. WHATSAPP OTP AUTHENTICATION RECORDS
create table if not exists public.whatsapp_otps (
  id text primary key,
  phone text not null,
  otp_hash text not null,
  otp_salt text not null,
  purpose text not null default 'login' check (purpose in ('login', 'recovery', 'link')),
  expires_at timestamptz not null,
  attempts integer not null default 0 check (attempts >= 0),
  used_at timestamptz null,
  request_ip text not null default '',
  created_at timestamptz not null default now()
);

create index if not exists idx_whatsapp_otps_phone_created
  on public.whatsapp_otps (phone, created_at desc);
create index if not exists idx_whatsapp_otps_expires_at
  on public.whatsapp_otps (expires_at);

alter table public.whatsapp_otps enable row level security;
grant all on table public.whatsapp_otps to service_role;

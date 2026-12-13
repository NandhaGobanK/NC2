-- Migration: Persist customer shopping bag items per customer account
alter table public.customer_users
  add column if not exists bag_items jsonb not null default '[]'::jsonb;

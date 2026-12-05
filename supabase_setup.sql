-- GameVault_PCc marketplace schema for Supabase
-- Run once in Supabase Dashboard > SQL Editor > New query.
-- This schema keeps authentication, seller approval, public listings and order records server-side.

create extension if not exists pgcrypto;

create table if not exists public.profiles (
  id uuid primary key references auth.users(id) on delete cascade,
  email text unique not null,
  display_name text not null default 'GameVault user',
  role text not null default 'buyer' check (role in ('buyer','seller','admin')),
  seller_status text not null default 'not_applied' check (seller_status in ('not_applied','pending','approved','rejected')),
  created_at timestamptz not null default now()
);

create table if not exists public.seller_applications (
  user_id uuid primary key references public.profiles(id) on delete cascade,
  email text not null,
  display_name text not null,
  status text not null default 'pending' check (status in ('pending','approved','rejected')),
  created_at timestamptz not null default now()
);

create table if not exists public.listings (
  id uuid primary key default gen_random_uuid(),
  seller_id uuid not null references public.profiles(id) on delete cascade,
  seller_name text not null default 'GameVault seller',
  title text not null check (char_length(title) between 3 and 90),
  category text not null check (category in ('PC Game Keys','Game Accounts','DLC & Add-ons','Gift Cards')),
  platform text not null,
  region text not null,
  price numeric(10,2) not null check (price >= 0.50),
  stock integer not null default 1 check (stock >= 0),
  description text not null check (char_length(description) between 5 and 1500),
  image_url text check (image_url is null or image_url like 'https://%'),
  delivery_method text not null,
  status text not null default 'pending' check (status in ('pending','approved','rejected','sold_out')),
  created_at timestamptz not null default now()
);

create table if not exists public.orders (
  id uuid primary key default gen_random_uuid(),
  buyer_id uuid not null references public.profiles(id),
  seller_id uuid not null references public.profiles(id),
  listing_id uuid not null references public.listings(id),
  product_title text not null,
  quantity integer not null default 1 check (quantity > 0),
  unit_price numeric(10,2) not null check (unit_price >= 0),
  total_amount numeric(10,2) not null check (total_amount >= 0),
  currency text not null default 'GBP',
  payment_method text not null default 'BINANCE_PAY',
  payment_status text not null default 'unpaid' check (payment_status in ('unpaid','submitted','paid','rejected','refunded')),
  payment_reference text,
  status text not null default 'awaiting_payment' check (status in ('awaiting_payment','paid','delivered','completed','cancelled','disputed')),
  created_at timestamptz not null default now()
);

-- Public helper: checks admin role without exposing profile rows to everyone.
create or replace function public.gamevault_is_admin()
returns boolean
language sql
stable
security definer
set search_path = public
as $$
  select exists (
    select 1 from public.profiles
    where id = auth.uid() and role = 'admin'
  );
$$;

-- Create a buyer profile automatically whenever a new Google/email-auth user is created.
create or replace function public.gamevault_new_auth_profile()
returns trigger
language plpgsql
security definer
set search_path = public
as $$
begin
  insert into public.profiles (id, email, display_name)
  values (
    new.id,
    new.email,
    coalesce(new.raw_user_meta_data->>'full_name', new.raw_user_meta_data->>'name', split_part(new.email, '@', 1))
  )
  on conflict (id) do nothing;
  return new;
end;
$$;

drop trigger if exists gamevault_auth_user_created on auth.users;
create trigger gamevault_auth_user_created
after insert on auth.users
for each row execute procedure public.gamevault_new_auth_profile();

-- Always derive the public seller display name from the authenticated seller profile.
create or replace function public.gamevault_set_listing_seller_name()
returns trigger
language plpgsql
security definer
set search_path = public
as $$
begin
  select display_name into new.seller_name
  from public.profiles
  where id = new.seller_id;
  return new;
end;
$$;

drop trigger if exists gamevault_listing_seller_name on public.listings;
create trigger gamevault_listing_seller_name
before insert on public.listings
for each row execute procedure public.gamevault_set_listing_seller_name();

-- Secure RPC: a signed-in buyer can apply to become a seller; role approval remains admin-only.
create or replace function public.submit_seller_application(p_display_name text)
returns void
language plpgsql
security definer
set search_path = public
as $$
declare
  v_email text;
  v_name text;
begin
  if auth.uid() is null then
    raise exception 'You must sign in first';
  end if;
  select email, display_name into v_email, v_name
    from public.profiles where id = auth.uid();
  if v_email is null then
    raise exception 'Account profile not found';
  end if;
  if exists (select 1 from public.profiles where id = auth.uid() and (role = 'admin' or seller_status = 'approved')) then
    raise exception 'This account is already approved';
  end if;
  update public.profiles set seller_status = 'pending' where id = auth.uid();
  insert into public.seller_applications (user_id, email, display_name, status)
  values (auth.uid(), v_email, coalesce(nullif(trim(p_display_name),''), v_name), 'pending')
  on conflict (user_id) do update
    set email = excluded.email, display_name = excluded.display_name, status = 'pending';
end;
$$;

-- Secure RPC: a buyer may submit only a reference for their own unpaid order.
create or replace function public.submit_binance_payment_reference(p_order_id uuid, p_reference text)
returns void
language plpgsql
security definer
set search_path = public
as $$
begin
  if auth.uid() is null then
    raise exception 'You must sign in first';
  end if;
  if p_reference is null or length(trim(p_reference)) < 4 or length(p_reference) > 120 then
    raise exception 'Enter a valid transaction reference';
  end if;
  update public.orders
     set payment_reference = trim(p_reference), payment_status = 'submitted'
   where id = p_order_id
     and buyer_id = auth.uid()
     and payment_status = 'unpaid';
  if not found then
    raise exception 'Order not found or payment reference already submitted';
  end if;
end;
$$;

alter table public.profiles enable row level security;
alter table public.seller_applications enable row level security;
alter table public.listings enable row level security;
alter table public.orders enable row level security;

-- Profiles: users can read their own profile; admins can read/update all profiles.
drop policy if exists "profile owner or admin reads profile" on public.profiles;
create policy "profile owner or admin reads profile" on public.profiles
for select to authenticated
using (id = auth.uid() or public.gamevault_is_admin());

drop policy if exists "admin updates profiles" on public.profiles;
create policy "admin updates profiles" on public.profiles
for update to authenticated
using (public.gamevault_is_admin())
with check (public.gamevault_is_admin());

-- Seller applications: each account can create/read its own request; only admins can approve/reject.
drop policy if exists "user creates own seller application" on public.seller_applications;
create policy "user creates own seller application" on public.seller_applications
for insert to authenticated
with check (user_id = auth.uid() and status = 'pending');

drop policy if exists "user reads own application or admin reads all" on public.seller_applications;
create policy "user reads own application or admin reads all" on public.seller_applications
for select to authenticated
using (user_id = auth.uid() or public.gamevault_is_admin());

drop policy if exists "user can resubmit own pending application" on public.seller_applications;
create policy "user can resubmit own pending application" on public.seller_applications
for update to authenticated
using (user_id = auth.uid() or public.gamevault_is_admin())
with check ((user_id = auth.uid() and status = 'pending') or public.gamevault_is_admin());

-- Listings: everyone may browse approved offers; sellers see their own pending offers; admins moderate.
drop policy if exists "public browse approved listings and owners see own" on public.listings;
create policy "public browse approved listings and owners see own" on public.listings
for select to anon, authenticated
using (status = 'approved' or seller_id = auth.uid() or public.gamevault_is_admin());

drop policy if exists "approved sellers create pending listings" on public.listings;
create policy "approved sellers create pending listings" on public.listings
for insert to authenticated
with check (
  seller_id = auth.uid()
  and status = 'pending'
  and exists (select 1 from public.profiles p where p.id = auth.uid() and p.seller_status = 'approved' and p.role = 'seller')
);

drop policy if exists "admins moderate listings" on public.listings;
create policy "admins moderate listings" on public.listings
for update to authenticated
using (public.gamevault_is_admin())
with check (public.gamevault_is_admin());

-- Orders: authenticated buyers may create orders only for approved listings at the listed price.
drop policy if exists "buyers create orders for approved listings" on public.orders;
create policy "buyers create orders for approved listings" on public.orders
for insert to authenticated
with check (
  buyer_id = auth.uid()
  and payment_method = 'BINANCE_PAY'
  and payment_status = 'unpaid'
  and status = 'awaiting_payment'
  and total_amount = unit_price * quantity
  and exists (
    select 1 from public.listings l
    where l.id = listing_id
      and l.status = 'approved'
      and l.seller_id = public.orders.seller_id
      and l.price = public.orders.unit_price
      and l.stock >= public.orders.quantity
  )
);

drop policy if exists "buyer seller or admin reads order" on public.orders;
create policy "buyer seller or admin reads order" on public.orders
for select to authenticated
using (buyer_id = auth.uid() or seller_id = auth.uid() or public.gamevault_is_admin());

drop policy if exists "admins update orders after verification" on public.orders;
create policy "admins update orders after verification" on public.orders
for update to authenticated
using (public.gamevault_is_admin())
with check (public.gamevault_is_admin());

-- Do not grant clients direct table access to mark payments as paid. The site uses the RPC above
-- to submit references. Only an admin can mark orders paid after checking the Binance receipt.

grant usage on schema public to anon, authenticated;
grant select on public.listings to anon, authenticated;
grant select, insert, update on public.profiles to authenticated;
grant select, insert, update on public.seller_applications to authenticated;
grant select, insert, update on public.listings to authenticated;
grant select, insert, update on public.orders to authenticated;
grant execute on function public.submit_binance_payment_reference(uuid, text) to authenticated;
grant execute on function public.submit_seller_application(text) to authenticated;
grant execute on function public.gamevault_is_admin() to anon, authenticated;

-- After your first real sign-in, promote YOUR account using SQL Editor (replace the email):
-- update public.profiles set role = 'admin' where email = 'YOUR_EMAIL@example.com';

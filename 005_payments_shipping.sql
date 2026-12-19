-- سوقنا | المرحلة السادسة: إدارة الدفع والشحن (دون بوابة دفع إلكترونية)
-- شغّل بعد schema.sql ثم 001 و002 و003 و004. اختبر أولاً على مشروع تجريبي.

alter table public.trade_deals
 add column if not exists payment_method text check (payment_method in ('cash_on_delivery','bank_transfer','manual_wallet')),
 add column if not exists payment_status text not null default 'unpaid' check (payment_status in ('unpaid','proof_submitted','under_review','paid','rejected')),
 add column if not exists agreed_amount numeric(14,2) check (agreed_amount is null or agreed_amount >= 0),
 add column if not exists currency text not null default 'USD' check (currency in ('USD','SYP','TRY','EUR')),
 add column if not exists shipping_method text,
 add column if not exists shipping_fee numeric(14,2) check (shipping_fee is null or shipping_fee >= 0),
 add column if not exists shipment_status text not null default 'not_arranged' check (shipment_status in ('not_arranged','arranged','picked_up','in_transit','delivered','returned')),
 add column if not exists tracking_number text,
 add column if not exists shipping_company text,
 add column if not exists shipping_note text;

create table if not exists public.deal_payment_records (
 id uuid primary key default gen_random_uuid(),
 deal_id uuid not null references public.trade_deals(id) on delete restrict,
 payer_id uuid not null references public.profiles(id) on delete restrict,
 method text not null check(method in ('cash_on_delivery','bank_transfer','manual_wallet')),
 amount numeric(14,2) not null check(amount > 0),
 currency text not null check(currency in ('USD','SYP','TRY','EUR')),
 reference_text text,
 receipt_path text,
 status text not null default 'pending' check(status in ('pending','approved','rejected')),
 admin_note text,
 reviewed_by uuid references public.profiles(id),
 reviewed_at timestamptz,
 created_at timestamptz not null default now()
);
create index if not exists deal_payment_records_deal_idx on public.deal_payment_records(deal_id,created_at desc);
alter table public.deal_payment_records enable row level security;
drop policy if exists "deal parties read payment records" on public.deal_payment_records;
create policy "deal parties read payment records" on public.deal_payment_records for select to authenticated
 using (exists(select 1 from public.trade_deals d where d.id=deal_id and (d.buyer_id=auth.uid() or d.supplier_id=auth.uid() or public.current_role()='admin')));
drop policy if exists "buyer submits payment record" on public.deal_payment_records;
create policy "buyer submits payment record" on public.deal_payment_records for insert to authenticated
 with check (payer_id=auth.uid() and exists(select 1 from public.trade_deals d where d.id=deal_id and d.buyer_id=auth.uid()) and status='pending');
grant select,insert on public.deal_payment_records to authenticated;

insert into storage.buckets(id,name,public,file_size_limit,allowed_mime_types)
values('payment-receipts','payment-receipts',false,5242880,array['application/pdf','image/jpeg','image/png','image/webp'])
on conflict(id) do update set public=false,file_size_limit=5242880,allowed_mime_types=excluded.allowed_mime_types;
drop policy if exists "buyer uploads own payment receipt" on storage.objects;
create policy "buyer uploads own payment receipt" on storage.objects for insert to authenticated
 with check(bucket_id='payment-receipts' and (storage.foldername(name))[1]=auth.uid()::text);
drop policy if exists "deal parties read payment receipts" on storage.objects;
create policy "deal parties read payment receipts" on storage.objects for select to authenticated
 using(bucket_id='payment-receipts' and ( (storage.foldername(name))[1]=auth.uid()::text or public.current_role()='admin' or exists(
  select 1 from public.deal_payment_records p join public.trade_deals d on d.id=p.deal_id
  where p.receipt_path=name and (d.buyer_id=auth.uid() or d.supplier_id=auth.uid())
 )));

-- اختيار وسيلة الدفع وتسجيل المبلغ يتم بواسطة المشتري في صفقته فقط.
create or replace function public.set_deal_payment_details(p_deal_id uuid,p_method text,p_amount numeric,p_currency text)
returns void language plpgsql security definer set search_path=public as $$
begin
 if auth.uid() is null then raise exception 'Authentication required'; end if;
 if p_method not in ('cash_on_delivery','bank_transfer','manual_wallet') then raise exception 'Invalid payment method'; end if;
 if p_currency not in ('USD','SYP','TRY','EUR') or p_amount <= 0 then raise exception 'Invalid amount or currency'; end if;
 update public.trade_deals set payment_method=p_method,agreed_amount=p_amount,currency=p_currency,updated_at=now()
 where id=p_deal_id and buyer_id=auth.uid() and payment_status in ('unpaid','rejected');
 if not found then raise exception 'Deal not found or payment already under review'; end if;
end; $$;
revoke all on function public.set_deal_payment_details(uuid,text,numeric,text) from public;
grant execute on function public.set_deal_payment_details(uuid,text,numeric,text) to authenticated;

create or replace function public.review_deal_payment(p_payment_id uuid,p_decision text,p_note text default null)
returns void language plpgsql security definer set search_path=public as $$
declare v_deal uuid;
begin
 if public.current_role()<>'admin' then raise exception 'Administrator access required'; end if;
 if p_decision not in ('approved','rejected') then raise exception 'Invalid decision'; end if;
 select deal_id into v_deal from public.deal_payment_records where id=p_payment_id and status='pending' for update;
 if v_deal is null then raise exception 'Pending payment record not found'; end if;
 update public.deal_payment_records set status=p_decision,admin_note=p_note,reviewed_by=auth.uid(),reviewed_at=now() where id=p_payment_id;
 update public.trade_deals set payment_status=case when p_decision='approved' then 'paid' else 'rejected' end,updated_at=now() where id=v_deal;
end; $$;
revoke all on function public.review_deal_payment(uuid,text,text) from public;
grant execute on function public.review_deal_payment(uuid,text,text) to authenticated;

-- المورد/الإدارة يحدّث بيانات الشحن، ولا يستطيع المشتري تزوير رقم التتبع.
create or replace function public.update_deal_shipping(p_deal_id uuid,p_status text,p_company text default null,p_tracking text default null,p_fee numeric default null,p_note text default null)
returns void language plpgsql security definer set search_path=public as $$
begin
 if auth.uid() is null or (auth.uid() not in (select supplier_id from public.trade_deals where id=p_deal_id) and public.current_role()<>'admin') then raise exception 'Supplier or administrator access required'; end if;
 if p_status not in ('not_arranged','arranged','picked_up','in_transit','delivered','returned') then raise exception 'Invalid shipment status'; end if;
 if p_fee is not null and p_fee<0 then raise exception 'Invalid shipping fee'; end if;
 update public.trade_deals set shipment_status=p_status,shipping_company=nullif(trim(p_company),''),tracking_number=nullif(trim(p_tracking),''),shipping_fee=p_fee,shipping_note=p_note,updated_at=now() where id=p_deal_id;
end; $$;
revoke all on function public.update_deal_shipping(uuid,text,text,text,numeric,text) from public;
grant execute on function public.update_deal_shipping(uuid,text,text,text,numeric,text) to authenticated;

create or replace function public.mark_deal_payment_submitted()
returns trigger language plpgsql security definer set search_path=public as $$
begin
 update public.trade_deals set payment_status='proof_submitted',updated_at=now() where id=new.deal_id;
 return new;
end; $$;
drop trigger if exists mark_payment_submitted on public.deal_payment_records;
create trigger mark_payment_submitted after insert on public.deal_payment_records
 for each row execute procedure public.mark_deal_payment_submitted();

-- سوقنا | المرحلة الرابعة: متابعة الصفقات التجارية
-- يشغّل بعد schema.sql و001 و002 و003.

create table if not exists public.trade_deals (
 id uuid primary key default gen_random_uuid(),
 quote_id uuid not null unique references public.quotes(id) on delete restrict,
 rfq_id uuid not null references public.rfqs(id) on delete restrict,
 buyer_id uuid not null references public.profiles(id) on delete restrict,
 supplier_id uuid not null references public.profiles(id) on delete restrict,
 status text not null default 'accepted' check(status in ('accepted','preparing','shipped','delivered','completed','cancelled')),
 buyer_note text,
 supplier_note text,
 created_at timestamptz not null default now(),
 updated_at timestamptz not null default now(),
 completed_at timestamptz
);
create index if not exists trade_deals_buyer_recent on public.trade_deals(buyer_id,updated_at desc);
create index if not exists trade_deals_supplier_recent on public.trade_deals(supplier_id,updated_at desc);
alter table public.trade_deals enable row level security;
drop policy if exists "deal parties read" on public.trade_deals;
create policy "deal parties read" on public.trade_deals for select to authenticated
 using(buyer_id=auth.uid() or supplier_id=auth.uid() or public.current_role()='admin');
grant select on public.trade_deals to authenticated;

-- إنشاء سجل الصفقة تلقائياً عند قبول عرض السعر.
create or replace function public.create_trade_deal_on_quote_accept()
returns trigger language plpgsql security definer set search_path=public as $$
declare v_buyer uuid;
begin
 if new.status='accepted' and old.status is distinct from new.status then
  select buyer_id into v_buyer from public.rfqs where id=new.rfq_id;
  insert into public.trade_deals(quote_id,rfq_id,buyer_id,supplier_id)
  values(new.id,new.rfq_id,v_buyer,new.supplier_id)
  on conflict(quote_id) do nothing;
 end if;
 return new;
end; $$;
drop trigger if exists create_deal_after_quote_accept on public.quotes;
create trigger create_deal_after_quote_accept after update of status on public.quotes
 for each row execute procedure public.create_trade_deal_on_quote_accept();

-- تحديث الحالة عبر إجراء مضبوط بدلاً من السماح بتعديل السجل مباشرة.
create or replace function public.update_trade_deal_status(p_deal_id uuid,p_status text,p_note text default null)
returns void language plpgsql security definer set search_path=public as $$
declare d public.trade_deals%rowtype;
begin
 select * into d from public.trade_deals where id=p_deal_id for update;
 if d.id is null then raise exception 'Deal not found'; end if;
 if auth.uid() not in (d.buyer_id,d.supplier_id) and public.current_role()<>'admin' then raise exception 'Not a deal participant'; end if;
 if p_status not in ('preparing','shipped','delivered','completed','cancelled') then raise exception 'Invalid deal status'; end if;
 if d.status in ('completed','cancelled') then raise exception 'Deal is already closed'; end if;
 if p_status='preparing' and auth.uid()<>d.supplier_id and public.current_role()<>'admin' then raise exception 'Only supplier can mark preparing'; end if;
 if p_status='shipped' and auth.uid()<>d.supplier_id and public.current_role()<>'admin' then raise exception 'Only supplier can mark shipped'; end if;
 if p_status='delivered' and auth.uid()<>d.buyer_id and public.current_role()<>'admin' then raise exception 'Only buyer can confirm delivery'; end if;
 if p_status='completed' and auth.uid()<>d.buyer_id and public.current_role()<>'admin' then raise exception 'Only buyer can complete deal'; end if;
 if p_status='cancelled' and public.current_role()<>'admin' then raise exception 'Contact platform support to cancel a deal'; end if;
 update public.trade_deals set status=p_status,
  supplier_note=case when auth.uid()=d.supplier_id then coalesce(p_note,supplier_note) else supplier_note end,
  buyer_note=case when auth.uid()=d.buyer_id then coalesce(p_note,buyer_note) else buyer_note end,
  updated_at=now(),completed_at=case when p_status='completed' then now() else completed_at end
 where id=p_deal_id;
end; $$;
revoke all on function public.update_trade_deal_status(uuid,text,text) from public;
grant execute on function public.update_trade_deal_status(uuid,text,text) to authenticated;

-- تفعيل بث الرسائل الجديدة عند توفر صلاحية Realtime على المشروع.
do $$ begin
 alter publication supabase_realtime add table public.messages;
exception when duplicate_object then null;
when undefined_object then raise notice 'supabase_realtime publication not found; enable Realtime manually if desired';
end $$;

-- مرفقات المحادثات: ملفات خاصة لا يمكن الوصول إليها إلا للمشاركين.
alter table public.messages add column if not exists attachment_path text;
alter table public.messages add column if not exists attachment_name text;
insert into storage.buckets(id,name,public,file_size_limit,allowed_mime_types)
values('message-attachments','message-attachments',false,10485760,array['application/pdf','image/jpeg','image/png','image/webp'])
on conflict(id) do update set public=false,file_size_limit=10485760,allowed_mime_types=excluded.allowed_mime_types;
drop policy if exists "conversation participants upload attachments" on storage.objects;
create policy "conversation participants upload attachments" on storage.objects for insert to authenticated
 with check(bucket_id='message-attachments' and exists(select 1 from public.conversations c where c.id=(storage.foldername(name))[1]::uuid and (c.buyer_id=auth.uid() or c.supplier_id=auth.uid())));
drop policy if exists "conversation participants read attachments" on storage.objects;
create policy "conversation participants read attachments" on storage.objects for select to authenticated
 using(bucket_id='message-attachments' and exists(select 1 from public.conversations c where c.id=(storage.foldername(name))[1]::uuid and (c.buyer_id=auth.uid() or c.supplier_id=auth.uid() or public.current_role()='admin')));

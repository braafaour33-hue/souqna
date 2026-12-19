-- سوقنا | ترقية السوق السوري - إضافة آمنة فوق المخطط الأساسي
-- نفّذ هذا الملف بعد schema.sql في Supabase SQL Editor.
-- لا يحذف بيانات أو جداول موجودة.

alter table public.profiles
  add column if not exists governorate text,
  add column if not exists city text,
  add column if not exists business_type text,
  add column if not exists commercial_register text,
  add column if not exists verification_status text not null default 'unverified'
    check (verification_status in ('unverified','pending','verified','rejected'));

alter table public.rfqs
  add column if not exists destination_governorate text,
  add column if not exists destination_city text;

-- حالة العرض: pending / accepted / rejected / withdrawn
alter table public.quotes
  add column if not exists status text not null default 'pending'
    check (status in ('pending','accepted','rejected','withdrawn')),
  add column if not exists updated_at timestamptz not null default now();

create index if not exists profiles_governorate_idx on public.profiles(governorate);
create index if not exists products_status_created_idx on public.products(status, created_at desc);
create index if not exists rfqs_status_created_idx on public.rfqs(status, created_at desc);
create index if not exists quotes_rfq_status_idx on public.quotes(rfq_id, status);

-- إعادة بناء العرض العام لإظهار المحافظة والمدينة واسم المورد دون كشف البريد أو الهاتف.
create or replace view public.public_products with (security_invoker=false) as
 select p.id,p.title,p.description,p.indicative_price,p.currency,p.country_of_origin,
        p.created_at,c.name_ar as category_name,
        (select pi.storage_path from public.product_images pi
         where pi.product_id=p.id order by pi.sort_order,pi.id limit 1) as image_path,
        pr.governorate as supplier_governorate, pr.city as supplier_city,
        pr.company_name as supplier_company
 from public.products p
 left join public.categories c on c.id=p.category_id
 left join public.profiles pr on pr.id=p.supplier_id
 where p.status='published';

grant select on public.public_products to anon, authenticated;

create or replace view public.public_rfqs with (security_invoker=true) as
 select id,title,details,quantity,unit,destination_country,status,created_at,destination_governorate,destination_city
 from public.rfqs where status='open';
grant select on public.public_rfqs to anon, authenticated;


-- لا يمكن قبول العرض إلا من صاحب طلب الشراء، وبشكل ذري يمنع قبول أكثر من عرض.
create or replace function public.accept_quote(p_quote_id uuid)
returns void
language plpgsql
security definer
set search_path = public
as $$
declare
  v_buyer uuid;
  v_rfq uuid;
  v_status public.rfq_status;
begin
  select r.buyer_id, r.id, r.status
    into v_buyer, v_rfq, v_status
  from public.quotes q
  join public.rfqs r on r.id=q.rfq_id
  where q.id=p_quote_id
  for update of r;

  if v_rfq is null then raise exception 'Quote or purchase request not found'; end if;
  if auth.uid() is null or auth.uid() <> v_buyer then raise exception 'Only the buyer can accept this quote'; end if;
  if v_status <> 'open' then raise exception 'This purchase request is no longer open'; end if;

  update public.quotes
     set status = case when id=p_quote_id then 'accepted' else 'rejected' end,
         updated_at=now()
   where rfq_id=v_rfq and status='pending';

  update public.rfqs set status='closed' where id=v_rfq;
end;
$$;
revoke all on function public.accept_quote(uuid) from public;
grant execute on function public.accept_quote(uuid) to authenticated;

-- منع المورد من تغيير حالة عرضه بنفسه، باستثناء دالة قبول العرض أعلاه.
create or replace function public.guard_quote_status_change()
returns trigger
language plpgsql
set search_path=public
as $$
begin
  if new.status is distinct from old.status
     and public.current_role() <> 'admin'
     and current_user <> 'postgres' then
    raise exception 'Quote status can only be changed by the buyer or an administrator';
  end if;
  new.updated_at=now();
  return new;
end;
$$;
drop trigger if exists protect_quote_status on public.quotes;
create trigger protect_quote_status before update on public.quotes
for each row execute procedure public.guard_quote_status_change();

-- بيانات الموقع في الملفات التجارية عامة فقط عبر أعمدة محددة في العرض العام.
-- بيانات الهاتف والسجل التجاري لا تُعرض للعامة.

-- لا يستطيع صاحب الشركة اعتماد نفسه عبر تعديل ملفه الشخصي.
create or replace function public.guard_company_verification_change()
returns trigger
language plpgsql
set search_path=public
as $$
begin
  if new.verification_status is distinct from old.verification_status
     and public.current_role() <> 'admin' then
    raise exception 'Only platform administrators can change verification status';
  end if;
  return new;
end;
$$;
drop trigger if exists protect_company_verification on public.profiles;
create trigger protect_company_verification before update on public.profiles
for each row execute procedure public.guard_company_verification_change();

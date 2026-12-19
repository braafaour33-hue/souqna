-- سوقنا | توثيق الشركات والملفات التجارية
-- شغّل بعد schema.sql و001_syria_trade_upgrade.sql و002_messaging.sql.
-- المستندات في bucket خاص ولا تُعرض للعامة.

alter table public.profiles
  add column if not exists website text,
  add column if not exists address text,
  add column if not exists verification_status text not null default 'unverified'
    check (verification_status in ('unverified','pending','verified','rejected'));

create table if not exists public.verification_requests (
 id uuid primary key default gen_random_uuid(),
 company_id uuid not null references public.profiles(id) on delete cascade,
 status text not null default 'pending' check(status in ('pending','approved','rejected')),
 applicant_note text,
 admin_note text,
 reviewed_by uuid references public.profiles(id),
 reviewed_at timestamptz,
 created_at timestamptz not null default now(),
 updated_at timestamptz not null default now()
);
create table if not exists public.verification_documents (
 id uuid primary key default gen_random_uuid(),
 request_id uuid not null references public.verification_requests(id) on delete cascade,
 company_id uuid not null references public.profiles(id) on delete cascade,
 document_type text not null check(document_type in ('commercial_register','tax_document','identity','other')),
 file_name text not null,
 storage_path text not null unique,
 mime_type text not null check(mime_type in ('application/pdf','image/jpeg','image/png','image/webp')),
 file_size bigint not null check(file_size > 0 and file_size <= 5242880),
 created_at timestamptz not null default now()
);
create index if not exists verification_requests_status_idx on public.verification_requests(status,created_at desc);
create index if not exists verification_documents_company_idx on public.verification_documents(company_id);

alter table public.verification_requests enable row level security;
alter table public.verification_documents enable row level security;

drop policy if exists "company reads own verification requests" on public.verification_requests;
create policy "company reads own verification requests" on public.verification_requests
 for select to authenticated using(company_id=auth.uid() or public.current_role()='admin');
drop policy if exists "company creates own verification request" on public.verification_requests;
create policy "company creates own verification request" on public.verification_requests
 for insert to authenticated with check(company_id=auth.uid() and status='pending');
drop policy if exists "company updates own pending request note" on public.verification_requests;
create policy "company updates own pending request note" on public.verification_requests
 for update to authenticated using(company_id=auth.uid() and status='pending')
 with check(company_id=auth.uid() and status='pending');
drop policy if exists "admin reviews verification requests" on public.verification_requests;
create policy "admin reviews verification requests" on public.verification_requests
 for update to authenticated using(public.current_role()='admin') with check(public.current_role()='admin');

drop policy if exists "company reads own verification documents" on public.verification_documents;
create policy "company reads own verification documents" on public.verification_documents
 for select to authenticated using(company_id=auth.uid() or public.current_role()='admin');
drop policy if exists "company adds own verification documents" on public.verification_documents;
create policy "company adds own verification documents" on public.verification_documents
 for insert to authenticated with check(company_id=auth.uid() and exists(
  select 1 from public.verification_requests r where r.id=request_id and r.company_id=auth.uid() and r.status='pending'));
drop policy if exists "admin deletes verification documents" on public.verification_documents;
create policy "admin deletes verification documents" on public.verification_documents
 for delete to authenticated using(public.current_role()='admin');

-- لا يستطيع صاحب الحساب تعديل حالة التوثيق من ملفه الشخصي.
create or replace function public.guard_company_verification_status()
returns trigger language plpgsql set search_path=public as $$
begin
 if new.verification_status is distinct from old.verification_status and public.current_role() <> 'admin' then
  raise exception 'Only platform administrators can change verification status';
 end if;
 return new;
end; $$;
drop trigger if exists protect_company_verification_status on public.profiles;
create trigger protect_company_verification_status before update on public.profiles
 for each row execute procedure public.guard_company_verification_status();

-- عند إنشاء الطلب، حدّث الحالة آلياً دون السماح للمستخدم بتعديلها بنفسه.
create or replace function public.mark_company_verification_pending()
returns trigger language plpgsql security definer set search_path=public as $$
begin
 update public.profiles set verification_status='pending' where id=new.company_id and verification_status <> 'verified';
 return new;
end; $$;
drop trigger if exists set_company_verification_pending on public.verification_requests;
create trigger set_company_verification_pending after insert on public.verification_requests
 for each row execute procedure public.mark_company_verification_pending();

-- دالة إدارية ذرية لقبول/رفض الطلب وتحديث حالة الشركة معاً.
create or replace function public.review_company_verification(p_request_id uuid,p_decision text,p_note text default null)
returns void language plpgsql security definer set search_path=public as $$
declare v_company uuid;
begin
 if public.current_role() <> 'admin' then raise exception 'Administrator access required'; end if;
 if p_decision not in ('approved','rejected') then raise exception 'Invalid decision'; end if;
 select company_id into v_company from public.verification_requests where id=p_request_id and status='pending' for update;
 if v_company is null then raise exception 'Pending request not found'; end if;
 update public.verification_requests set status=p_decision,admin_note=p_note,reviewed_by=auth.uid(),reviewed_at=now(),updated_at=now() where id=p_request_id;
 update public.profiles set verification_status=case when p_decision='approved' then 'verified' else 'rejected' end where id=v_company;
end; $$;
revoke all on function public.review_company_verification(uuid,text,text) from public;
grant execute on function public.review_company_verification(uuid,text,text) to authenticated;

-- تخزين خاص: لا توجد قراءة عامة ولا روابط عامة للوثائق.
insert into storage.buckets(id,name,public,file_size_limit,allowed_mime_types)
values('company-verification','company-verification',false,5242880,array['application/pdf','image/jpeg','image/png','image/webp'])
on conflict(id) do update set public=false,file_size_limit=5242880,allowed_mime_types=excluded.allowed_mime_types;
drop policy if exists "company uploads own verification files" on storage.objects;
create policy "company uploads own verification files" on storage.objects for insert to authenticated
 with check(bucket_id='company-verification' and (storage.foldername(name))[1]=auth.uid()::text and public.current_role() in ('buyer','supplier'));
drop policy if exists "company reads own verification files" on storage.objects;
create policy "company reads own verification files" on storage.objects for select to authenticated
 using(bucket_id='company-verification' and ((storage.foldername(name))[1]=auth.uid()::text or public.current_role()='admin'));
drop policy if exists "company deletes own verification files" on storage.objects;
create policy "company deletes own verification files" on storage.objects for delete to authenticated
 using(bucket_id='company-verification' and ((storage.foldername(name))[1]=auth.uid()::text or public.current_role()='admin'));

grant select,insert,update on public.verification_requests to authenticated;
grant select,insert,delete on public.verification_documents to authenticated;

-- دليل شركات عام ببيانات مختارة فقط، دون هاتف أو بريد أو رقم سجل أو مستندات.
create or replace view public.public_companies with (security_invoker=false) as
 select id,company_name,country,governorate,city,business_type,business_description,website,verification_status,created_at
 from public.profiles where nullif(trim(company_name),'') is not null;
grant select on public.public_companies to anon,authenticated;

-- تحديث حارس الإصدار السابق للسماح فقط بالتحديثات الداخلية الموثوقة من دوال SECURITY DEFINER.
create or replace function public.guard_company_verification_change()
returns trigger language plpgsql set search_path=public as $$
begin
 if new.verification_status is distinct from old.verification_status
    and public.current_role() <> 'admin' and current_user <> 'postgres' then
  raise exception 'Only platform administrators can change verification status';
 end if;
 return new;
end; $$;

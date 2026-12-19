-- Public company directory table keeps private profile fields out of public API views.
create table if not exists public.public_supplier_directory(
 id uuid primary key references public.profiles(id) on delete cascade,
 company_name text not null, country text, governorate text, city text,
 business_type text, business_description text, website text,
 verification_status text not null, created_at timestamptz not null
);
alter table public.public_supplier_directory enable row level security;
drop policy if exists "public supplier directory read" on public.public_supplier_directory;
create policy "public supplier directory read" on public.public_supplier_directory for select to anon,authenticated using(true);
grant select on public.public_supplier_directory to anon,authenticated;
create or replace function public.sync_public_supplier_directory() returns trigger
language plpgsql security definer set search_path=public as $$
begin
 if nullif(trim(new.company_name),'') is not null then
  insert into public.public_supplier_directory(id,company_name,country,governorate,city,business_type,business_description,website,verification_status,created_at)
  values(new.id,new.company_name,new.country,new.governorate,new.city,new.business_type,new.business_description,new.website,new.verification_status,new.created_at)
  on conflict(id) do update set company_name=excluded.company_name,country=excluded.country,governorate=excluded.governorate,city=excluded.city,business_type=excluded.business_type,business_description=excluded.business_description,website=excluded.website,verification_status=excluded.verification_status;
 else delete from public.public_supplier_directory where id=new.id;
 end if; return new;
end; $$;
drop trigger if exists sync_public_supplier_directory_after_profile on public.profiles;
create trigger sync_public_supplier_directory_after_profile after insert or update of company_name,country,governorate,city,business_type,business_description,website,verification_status on public.profiles for each row execute function public.sync_public_supplier_directory();
insert into public.public_supplier_directory(id,company_name,country,governorate,city,business_type,business_description,website,verification_status,created_at)
select id,company_name,country,governorate,city,business_type,business_description,website,verification_status,created_at from public.profiles where nullif(trim(company_name),'') is not null
on conflict(id) do update set company_name=excluded.company_name,country=excluded.country,governorate=excluded.governorate,city=excluded.city,business_type=excluded.business_type,business_description=excluded.business_description,website=excluded.website,verification_status=excluded.verification_status;
create or replace view public.public_companies with (security_invoker=true) as
select id,company_name,country,governorate,city,business_type,business_description,website,verification_status,created_at from public.public_supplier_directory;
grant select on public.public_companies to anon,authenticated;
create or replace view public.public_products with (security_invoker=true) as
select p.id,p.title,p.description,p.indicative_price,p.currency,p.country_of_origin,p.created_at,c.name_ar as category_name,
(select pi.storage_path from public.product_images pi where pi.product_id=p.id order by pi.sort_order,pi.id limit 1) as image_path,
d.governorate as supplier_governorate,d.city as supplier_city,d.company_name as supplier_company
from public.products p left join public.categories c on c.id=p.category_id
left join public.public_supplier_directory d on d.id=p.supplier_id where p.status='published';
grant select on public.public_products to anon,authenticated;
revoke all on function public.sync_public_supplier_directory() from public,anon,authenticated;

-- سوقنا | المرحلة السابعة: تقوية الصلاحيات وتجهيز ما قبل الإطلاق
-- شغّل بعد schema.sql ثم 001 إلى 005. اختبر على مشروع تجريبي أولاً.

-- منع تعديل الحقول الحساسة من خلال REST حتى لو كانت RLS تسمح بتحديث الصف.
revoke update on public.profiles from authenticated;
grant update (full_name, company_name, country, phone, business_description,
  website, address, governorate, city, business_type) on public.profiles to authenticated;
revoke update on public.products from authenticated;
grant update (category_id, title, description, min_order_quantity, unit,
  indicative_price, currency, country_of_origin) on public.products to authenticated;
revoke update on public.rfqs from authenticated;
grant update (title, details, quantity, unit, destination_country,
  destination_governorate, destination_city) on public.rfqs to authenticated;
revoke update on public.quotes from authenticated;
grant update (price, currency, lead_time_days, message) on public.quotes to authenticated;

-- حماية ملكية السجلات ومنع نقلها إلى حساب آخر.
create or replace function public.prevent_trade_identity_tampering()
returns trigger language plpgsql set search_path=public as $$
begin
 if tg_table_name='profiles' and new.id is distinct from old.id then raise exception 'Profile identity is immutable'; end if;
 if tg_table_name='products' and new.supplier_id is distinct from old.supplier_id then raise exception 'Product owner is immutable'; end if;
 if tg_table_name='rfqs' and new.buyer_id is distinct from old.buyer_id then raise exception 'RFQ owner is immutable'; end if;
 if tg_table_name='quotes' and (new.supplier_id is distinct from old.supplier_id or new.rfq_id is distinct from old.rfq_id) then raise exception 'Quote ownership is immutable'; end if;
 return new;
end; $$;
drop trigger if exists protect_profile_identity on public.profiles;
create trigger protect_profile_identity before update on public.profiles for each row execute function public.prevent_trade_identity_tampering();
drop trigger if exists protect_product_identity on public.products;
create trigger protect_product_identity before update on public.products for each row execute function public.prevent_trade_identity_tampering();
drop trigger if exists protect_rfq_identity on public.rfqs;
create trigger protect_rfq_identity before update on public.rfqs for each row execute function public.prevent_trade_identity_tampering();
drop trigger if exists protect_quote_identity on public.quotes;
create trigger protect_quote_identity before update on public.quotes for each row execute function public.prevent_trade_identity_tampering();

-- لا يقبل إثبات دفع بمبلغ أو عملة أو وسيلة مختلفة عن بيانات الصفقة المسجلة.
create or replace function public.validate_deal_payment_record()
returns trigger language plpgsql security definer set search_path=public as $$
declare d public.trade_deals%rowtype;
begin
 select * into d from public.trade_deals where id=new.deal_id for update;
 if d.id is null or d.buyer_id<>auth.uid() or new.payer_id<>auth.uid() then raise exception 'Only the deal buyer can submit payment'; end if;
 if d.payment_method='cash_on_delivery' then raise exception 'Cash on delivery does not use payment proof submission'; end if;
 if d.payment_method is distinct from new.method or d.agreed_amount is distinct from new.amount or d.currency is distinct from new.currency then raise exception 'Payment details must match the agreed deal amount'; end if;
 if new.status<>'pending' or new.reviewed_by is not null or new.reviewed_at is not null or new.admin_note is not null then raise exception 'Payment review fields are server controlled'; end if;
 if d.payment_status not in ('unpaid','rejected') then raise exception 'Payment is already submitted or settled'; end if;
 return new;
end; $$;
drop trigger if exists validate_payment_record_before_insert on public.deal_payment_records;
create trigger validate_payment_record_before_insert before insert on public.deal_payment_records for each row execute function public.validate_deal_payment_record();

-- تحديث حالة الدفع من سجل الإثبات فقط، ومنع المستخدمين من تعديل سجلات الدفع مباشرة.
revoke update,delete on public.deal_payment_records from authenticated;
grant select,insert on public.deal_payment_records to authenticated;
create index if not exists deal_payment_records_status_recent on public.deal_payment_records(status,created_at desc);
create unique index if not exists one_pending_payment_per_deal on public.deal_payment_records(deal_id) where status='pending';

-- حصر تحديث الصفقة مباشرة: القراءة فقط عبر REST، والتغييرات عبر RPCs المحكومة.
revoke insert,update,delete on public.trade_deals from authenticated;
grant select on public.trade_deals to authenticated;

-- سياسة التخزين: مسار الإيصال يجب أن يبدأ بمعرّف صاحبه، مع بقاء bucket خاص.
update storage.buckets set public=false,file_size_limit=5242880,
 allowed_mime_types=array['application/pdf','image/jpeg','image/png','image/webp']
 where id='payment-receipts';

-- إرشاد تدقيقي: لا تنشئ حساب admin من واجهة التسجيل. تعيين المدير الأول يدوي من SQL موثوق.

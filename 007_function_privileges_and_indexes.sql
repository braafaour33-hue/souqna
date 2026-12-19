-- Souqna security and performance hardening
revoke all on function public.handle_new_user() from public, anon, authenticated;
revoke all on function public.create_trade_deal_on_quote_accept() from public, anon, authenticated;
revoke all on function public.mark_company_verification_pending() from public, anon, authenticated;
revoke all on function public.mark_deal_payment_submitted() from public, anon, authenticated;
revoke all on function public.touch_conversation_message() from public, anon, authenticated;
revoke all on function public.validate_deal_payment_record() from public, anon, authenticated;
revoke all on function public.current_role() from public, anon;
grant execute on function public.current_role() to authenticated;
revoke all on function public.rls_auto_enable() from public, anon, authenticated;
create index if not exists products_supplier_id_idx on public.products(supplier_id);
create index if not exists products_category_id_idx on public.products(category_id);
create index if not exists product_images_product_id_idx on public.product_images(product_id);
create index if not exists rfqs_buyer_id_idx on public.rfqs(buyer_id);
create index if not exists quotes_supplier_id_idx on public.quotes(supplier_id);
create index if not exists verification_documents_request_id_idx on public.verification_documents(request_id);
create index if not exists conversations_quote_id_idx on public.conversations(quote_id);
create index if not exists messages_sender_id_idx on public.messages(sender_id);

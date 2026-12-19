-- سوقنا: نظام المحادثات التجارية بين المشتري والمورد
create table if not exists public.conversations (
 id uuid primary key default gen_random_uuid(),
 quote_id uuid not null unique references public.quotes(id) on delete cascade,
 rfq_id uuid not null references public.rfqs(id) on delete cascade,
 buyer_id uuid not null references public.profiles(id) on delete cascade,
 supplier_id uuid not null references public.profiles(id) on delete cascade,
 created_at timestamptz not null default now(),
 last_message_at timestamptz not null default now()
);
create table if not exists public.messages (
 id uuid primary key default gen_random_uuid(),
 conversation_id uuid not null references public.conversations(id) on delete cascade,
 sender_id uuid not null references public.profiles(id) on delete cascade,
 body text not null check (char_length(trim(body)) between 1 and 4000),
 created_at timestamptz not null default now(),
 read_at timestamptz
);
create index if not exists conversations_buyer_recent on public.conversations(buyer_id,last_message_at desc);
create index if not exists conversations_supplier_recent on public.conversations(supplier_id,last_message_at desc);
create index if not exists messages_conversation_recent on public.messages(conversation_id,created_at);
alter table public.conversations enable row level security;
alter table public.messages enable row level security;
drop policy if exists "conversation participants read" on public.conversations;
create policy "conversation participants read" on public.conversations for select to authenticated
 using (buyer_id=auth.uid() or supplier_id=auth.uid() or public.current_role()='admin');
drop policy if exists "quote parties create conversation" on public.conversations;
create policy "quote parties create conversation" on public.conversations for insert to authenticated
 with check (
  (buyer_id=auth.uid() or supplier_id=auth.uid()) and
  exists(select 1 from public.quotes q join public.rfqs r on r.id=q.rfq_id
   where q.id=conversations.quote_id and q.rfq_id=conversations.rfq_id and r.buyer_id=conversations.buyer_id and q.supplier_id=conversations.supplier_id)
 );
drop policy if exists "conversation participants read messages" on public.messages;
create policy "conversation participants read messages" on public.messages for select to authenticated
 using (exists(select 1 from public.conversations c where c.id=conversation_id and (c.buyer_id=auth.uid() or c.supplier_id=auth.uid() or public.current_role()='admin')));
drop policy if exists "participants send messages" on public.messages;
create policy "participants send messages" on public.messages for insert to authenticated
 with check (sender_id=auth.uid() and exists(select 1 from public.conversations c where c.id=conversation_id and (c.buyer_id=auth.uid() or c.supplier_id=auth.uid())));
drop policy if exists "participants mark messages read" on public.messages;
create policy "participants mark messages read" on public.messages for update to authenticated
 using (exists(select 1 from public.conversations c where c.id=conversation_id and (c.buyer_id=auth.uid() or c.supplier_id=auth.uid())))
 with check (exists(select 1 from public.conversations c where c.id=conversation_id and (c.buyer_id=auth.uid() or c.supplier_id=auth.uid())));
grant select,insert on public.conversations to authenticated;
grant select,insert,update on public.messages to authenticated;
-- Trigger updates conversation activity when a message is sent.
create or replace function public.touch_conversation_message() returns trigger language plpgsql security definer set search_path=public as $$
begin update public.conversations set last_message_at=new.created_at where id=new.conversation_id; return new; end; $$;
drop trigger if exists touch_conversation_on_message on public.messages;
create trigger touch_conversation_on_message after insert on public.messages for each row execute procedure public.touch_conversation_message();

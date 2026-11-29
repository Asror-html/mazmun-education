-- Run once in Supabase -> SQL Editor (after admin.sql: it needs public.is_admin()).
-- Safe to run again.

create table if not exists public.questions (
  id uuid primary key default gen_random_uuid(),
  teacher_id uuid not null default auth.uid() references auth.users(id) on delete cascade,
  subject text not null,
  book_id text,            -- set only for questions added inside a book with a ready-made pack
  game text not null check (game in ('quizbattle','wheel','memory','tfrush','timeline')),
  data jsonb not null check (jsonb_typeof(data) = 'object' and pg_column_size(data) < 20000),
  created_at timestamptz not null default now()
);
create index if not exists questions_teacher_idx on public.questions (teacher_id, created_at);

-- Only approved teachers (and the admin) may add or change questions.
create or replace function public.is_approved()
returns boolean language sql security definer stable set search_path = public as $$
  select exists (select 1 from public.profiles where id = auth.uid() and (approved or role = 'admin'));
$$;

alter table public.questions enable row level security;

drop policy if exists "Read own questions" on public.questions;
create policy "Read own questions" on public.questions for select
  using (teacher_id = auth.uid() or public.is_admin());
drop policy if exists "Add own questions" on public.questions;
create policy "Add own questions" on public.questions for insert
  with check (teacher_id = auth.uid() and public.is_approved());
drop policy if exists "Change own questions" on public.questions;
create policy "Change own questions" on public.questions for update
  using (teacher_id = auth.uid() or public.is_admin())
  with check ((teacher_id = auth.uid() and public.is_approved()) or public.is_admin());
drop policy if exists "Delete own questions" on public.questions;
create policy "Delete own questions" on public.questions for delete
  using (teacher_id = auth.uid() or public.is_admin());

revoke all on public.questions from anon;
grant select, insert, update, delete on public.questions to authenticated;

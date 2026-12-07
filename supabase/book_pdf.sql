-- Run once in Supabase -> SQL Editor (after admin.sql and questions.sql: needs is_admin() and is_approved()).
-- Safe to run again. Lets teachers attach a PDF to a book (private storage, 20 MB max).

-- Same helper as in questions.sql (created here too so this file runs on its own; needs profiles.approved from admin.sql).
create or replace function public.is_approved()
returns boolean language sql security definer stable set search_path = public as $$
  select exists (select 1 from public.profiles where id = auth.uid() and (approved or role = 'admin'));
$$;

alter table public.books add column if not exists pdf_path text;

-- A teacher may update their own books (e.g. to attach a PDF). The admin policy already exists.
drop policy if exists "Own update books" on public.books;
create policy "Own update books" on public.books for update
  using (teacher_id = auth.uid()) with check (teacher_id = auth.uid());

-- Private bucket: only PDFs, up to 20 MB.
insert into storage.buckets (id, name, public, file_size_limit, allowed_mime_types)
values ('book-pdfs', 'book-pdfs', false, 20971520, array['application/pdf'])
on conflict (id) do update
  set public = false, file_size_limit = 20971520, allowed_mime_types = array['application/pdf'];

-- Files live under "<teacher uid>/<file>.pdf". Teachers see and manage only their own folder; the admin sees all.
drop policy if exists "PDF upload own" on storage.objects;
create policy "PDF upload own" on storage.objects for insert to authenticated
  with check (bucket_id = 'book-pdfs' and (storage.foldername(name))[1] = auth.uid()::text and public.is_approved());

drop policy if exists "PDF read own" on storage.objects;
create policy "PDF read own" on storage.objects for select to authenticated
  using (bucket_id = 'book-pdfs' and ((storage.foldername(name))[1] = auth.uid()::text or public.is_admin()));

drop policy if exists "PDF delete own" on storage.objects;
create policy "PDF delete own" on storage.objects for delete to authenticated
  using (bucket_id = 'book-pdfs' and ((storage.foldername(name))[1] = auth.uid()::text or public.is_admin()));

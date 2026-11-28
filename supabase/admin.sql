-- Run once in Supabase -> SQL Editor.
-- Prerequisite: public.profiles already exists (id, email, role, created_at).

-- 0. Table privileges (newer Supabase projects do not grant these automatically).
grant usage on schema public to authenticated;
grant select, insert, update on public.profiles to authenticated;
grant select, insert, update, delete on public.books to authenticated;
grant usage, select on all sequences in schema public to authenticated;

-- 1. Approval flag. Existing users are approved; new sign-ups wait for the admin.
alter table public.profiles add column if not exists approved boolean not null default false;
update public.profiles set approved = true where approved = false and created_at < now();

-- 2. Backfill profiles for users who registered before profiles existed.
insert into public.profiles (id, email, role, approved)
select id, email, 'teacher', true from auth.users
on conflict (id) do nothing;

-- 3. Helper used by policies (security definer avoids recursive RLS).
create or replace function public.is_admin()
returns boolean language sql security definer stable set search_path = public as $$
  select exists (select 1 from public.profiles where id = auth.uid() and role = 'admin');
$$;

-- 4. SECURITY FIX: users must not be able to create their own profile as admin/approved.
drop policy if exists "Insert own profile" on public.profiles;
create policy "Insert own profile" on public.profiles for insert
  with check (auth.uid() = id and role = 'teacher' and approved = false);

-- 5. Create a profile automatically for every new sign-up (pending approval).
create or replace function public.handle_new_user()
returns trigger language plpgsql security definer set search_path = public as $$
begin
  insert into public.profiles (id, email, role, approved)
  values (new.id, new.email, 'teacher', false)
  on conflict (id) do nothing;
  return new;
end;
$$;
drop trigger if exists on_auth_user_created on auth.users;
create trigger on_auth_user_created after insert on auth.users
  for each row execute function public.handle_new_user();

-- 6. Admin policies.
drop policy if exists "Admin read profiles" on public.profiles;
create policy "Admin read profiles" on public.profiles for select using (public.is_admin());
drop policy if exists "Admin update profiles" on public.profiles;
create policy "Admin update profiles" on public.profiles for update using (public.is_admin()) with check (public.is_admin());

drop policy if exists "Admin read books" on public.books;
create policy "Admin read books" on public.books for select using (public.is_admin());
drop policy if exists "Admin update books" on public.books;
create policy "Admin update books" on public.books for update using (public.is_admin()) with check (public.is_admin());
drop policy if exists "Admin delete books" on public.books;
create policy "Admin delete books" on public.books for delete using (public.is_admin());

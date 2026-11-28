-- Run once in Supabase -> SQL Editor (after admin.sql: it needs public.is_admin()).

create table if not exists public.students (
  id uuid primary key default gen_random_uuid(),
  school_year text not null default '2026/2027',
  class_name text not null,
  full_name text not null,
  birth_date date,
  gender text check (gender in ('M','F')),
  start_date date,
  leave_type text,
  end_date date,
  created_at timestamptz not null default now(),
  unique (school_year, class_name, full_name, birth_date)
);

alter table public.students enable row level security;

-- Personal data of children: only the administrator can read or change it.
drop policy if exists "Admin all students" on public.students;
create policy "Admin all students" on public.students
  for all using (public.is_admin()) with check (public.is_admin());

revoke all on public.students from anon;
grant select, insert, update, delete on public.students to authenticated;

-- Add private recurring meeting spaces with numbered action items and comments.
-- Run once in Supabase SQL Editor.

create table if not exists public.meetings (
  id uuid primary key default gen_random_uuid(),
  name text not null,
  recurrence text not null default 'weekly'
    check (recurrence in ('weekly','biweekly','monthly','quarterly','custom')),
  next_meeting_at timestamptz,
  description text not null default '',
  created_by uuid not null references public.profiles(id) on delete restrict,
  created_at timestamptz not null default now(),
  next_item_number integer not null default 1 check (next_item_number > 0)
);

create table if not exists public.meeting_members (
  meeting_id uuid not null references public.meetings(id) on delete cascade,
  user_id uuid not null references public.profiles(id) on delete restrict,
  added_by uuid not null references public.profiles(id) on delete restrict,
  added_at timestamptz not null default now(),
  primary key (meeting_id, user_id)
);

create table if not exists public.meeting_items (
  id uuid primary key default gen_random_uuid(),
  meeting_id uuid not null references public.meetings(id) on delete cascade,
  item_number integer not null,
  title text not null,
  description text not null default '',
  assigned_to uuid references public.profiles(id) on delete set null,
  due_date date,
  status text not null default 'pending' check (status in ('pending','in_progress','completed')),
  created_by uuid not null references public.profiles(id) on delete restrict,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  completed_at timestamptz,
  unique (meeting_id, item_number)
);

create table if not exists public.meeting_comments (
  id uuid primary key default gen_random_uuid(),
  item_id uuid not null references public.meeting_items(id) on delete cascade,
  actor_id uuid not null references public.profiles(id) on delete restrict,
  body text not null check (length(trim(body)) > 0),
  created_at timestamptz not null default now()
);

create index if not exists meeting_members_user_idx on public.meeting_members(user_id, meeting_id);
create index if not exists meeting_items_meeting_status_idx on public.meeting_items(meeting_id, status, item_number);
create index if not exists meeting_comments_item_created_idx on public.meeting_comments(item_id, created_at);

create or replace function public.can_access_meeting(target_meeting uuid)
returns boolean language sql stable security definer set search_path = '' as $$
  select public.is_portal_admin() or exists (
    select 1 from public.meeting_members mm
    join public.profiles p on p.id=mm.user_id
    where mm.meeting_id=target_meeting and mm.user_id=(select auth.uid()) and p.is_active
  );
$$;

create or replace function public.is_meeting_participant(target_meeting uuid, target_user uuid)
returns boolean language sql stable security definer set search_path = '' as $$
  select exists (
    select 1 from public.meeting_members mm
    join public.profiles p on p.id=mm.user_id
    where mm.meeting_id=target_meeting and mm.user_id=target_user and p.is_active
  );
$$;

create or replace function public.can_access_meeting_item(target_item uuid)
returns boolean language sql stable security definer set search_path = '' as $$
  select exists (
    select 1 from public.meeting_items mi
    where mi.id=target_item and public.can_access_meeting(mi.meeting_id)
  );
$$;

revoke all on function public.can_access_meeting(uuid) from public, anon;
revoke all on function public.is_meeting_participant(uuid, uuid) from public, anon;
revoke all on function public.can_access_meeting_item(uuid) from public, anon;
grant execute on function public.can_access_meeting(uuid) to authenticated;
grant execute on function public.is_meeting_participant(uuid, uuid) to authenticated;
grant execute on function public.can_access_meeting_item(uuid) to authenticated;

create or replace function public.assign_meeting_item_number()
returns trigger language plpgsql security definer set search_path = '' as $$
declare assigned_number integer;
begin
  update public.meetings
    set next_item_number=next_item_number+1
    where id=new.meeting_id
    returning next_item_number-1 into assigned_number;
  if assigned_number is null then raise exception 'Meeting not found.'; end if;
  new.item_number := assigned_number;
  return new;
end;
$$;
drop trigger if exists assign_meeting_item_number_trigger on public.meeting_items;
create trigger assign_meeting_item_number_trigger
  before insert on public.meeting_items
  for each row execute procedure public.assign_meeting_item_number();

create or replace function public.protect_meeting_item_updates()
returns trigger language plpgsql set search_path = '' as $$
begin
  if new.meeting_id is distinct from old.meeting_id
    or new.item_number is distinct from old.item_number
    or new.created_by is distinct from old.created_by
    or new.created_at is distinct from old.created_at then
    raise exception 'Meeting, item number, creator, and creation time cannot be changed.';
  end if;
  new.updated_at := now();
  if new.status='completed' and old.status is distinct from 'completed' then
    new.completed_at := now();
  elsif new.status<>'completed' and old.status='completed' then
    new.completed_at := null;
  end if;
  return new;
end;
$$;
drop trigger if exists protect_meeting_item_updates_trigger on public.meeting_items;
create trigger protect_meeting_item_updates_trigger
  before update on public.meeting_items
  for each row execute procedure public.protect_meeting_item_updates();

alter table public.meetings enable row level security;
alter table public.meeting_members enable row level security;
alter table public.meeting_items enable row level security;
alter table public.meeting_comments enable row level security;

drop policy if exists "meetings read by admin or participant" on public.meetings;
create policy "meetings read by admin or participant" on public.meetings
  for select to authenticated using (public.can_access_meeting(id));
drop policy if exists "meetings create by super admin" on public.meetings;
create policy "meetings create by super admin" on public.meetings
  for insert to authenticated with check (public.is_portal_admin() and created_by=(select auth.uid()));
drop policy if exists "meetings update by super admin" on public.meetings;
create policy "meetings update by super admin" on public.meetings
  for update to authenticated using (public.is_portal_admin()) with check (public.is_portal_admin());
drop policy if exists "meetings delete by super admin" on public.meetings;
create policy "meetings delete by super admin" on public.meetings
  for delete to authenticated using (public.is_portal_admin());

drop policy if exists "meeting members read by participant" on public.meeting_members;
create policy "meeting members read by participant" on public.meeting_members
  for select to authenticated using (public.can_access_meeting(meeting_id));
drop policy if exists "meeting members manage by super admin" on public.meeting_members;
create policy "meeting members manage by super admin" on public.meeting_members
  for all to authenticated using (public.is_portal_admin()) with check (public.is_portal_admin());

drop policy if exists "meeting items read by participant" on public.meeting_items;
create policy "meeting items read by participant" on public.meeting_items
  for select to authenticated using (public.can_access_meeting(meeting_id));
drop policy if exists "meeting items create by participant" on public.meeting_items;
create policy "meeting items create by participant" on public.meeting_items
  for insert to authenticated with check (
    created_by=(select auth.uid()) and public.can_access_meeting(meeting_id)
    and (assigned_to is null or public.is_meeting_participant(meeting_id, assigned_to))
  );
drop policy if exists "meeting items update by participant" on public.meeting_items;
create policy "meeting items update by participant" on public.meeting_items
  for update to authenticated using (public.can_access_meeting(meeting_id))
  with check (
    public.can_access_meeting(meeting_id)
    and (assigned_to is null or public.is_meeting_participant(meeting_id, assigned_to))
  );
drop policy if exists "meeting items delete by creator or super admin" on public.meeting_items;
create policy "meeting items delete by creator or super admin" on public.meeting_items
  for delete to authenticated using (
    public.can_access_meeting(meeting_id)
    and (public.is_portal_admin() or created_by=(select auth.uid()))
  );

drop policy if exists "meeting comments read by participant" on public.meeting_comments;
create policy "meeting comments read by participant" on public.meeting_comments
  for select to authenticated using (public.can_access_meeting_item(item_id));
drop policy if exists "meeting comments add by participant" on public.meeting_comments;
create policy "meeting comments add by participant" on public.meeting_comments
  for insert to authenticated with check (
    actor_id=(select auth.uid()) and public.can_access_meeting_item(item_id)
  );

revoke all on public.meetings, public.meeting_members, public.meeting_items, public.meeting_comments from anon;
grant select, insert, update, delete on public.meetings, public.meeting_members, public.meeting_items to authenticated;
grant select, insert on public.meeting_comments to authenticated;

-- Add projects, task links, personal task-list settings, and the portal inbox.

create table if not exists public.projects (
  id uuid primary key default gen_random_uuid(),
  name text not null unique,
  description text not null default '',
  is_active boolean not null default true,
  created_by uuid not null references public.profiles(id) on delete restrict,
  created_at timestamptz not null default now()
);

alter table public.tasks add column if not exists project_id uuid;
alter table public.tasks add column if not exists meeting_id uuid;

do $$ begin
  if not exists (select 1 from pg_constraint where conname='tasks_project_id_fkey') then
    alter table public.tasks add constraint tasks_project_id_fkey
      foreign key (project_id) references public.projects(id) on delete set null;
  end if;
  if not exists (select 1 from pg_constraint where conname='tasks_meeting_id_fkey') then
    alter table public.tasks add constraint tasks_meeting_id_fkey
      foreign key (meeting_id) references public.meetings(id) on delete set null;
  end if;
  if not exists (select 1 from pg_constraint where conname='tasks_one_context_check') then
    alter table public.tasks add constraint tasks_one_context_check
      check (project_id is null or meeting_id is null);
  end if;
end $$;

create index if not exists tasks_project_id_idx on public.tasks(project_id);
create index if not exists tasks_meeting_id_idx on public.tasks(meeting_id);

alter table public.projects enable row level security;
drop policy if exists "projects read authenticated" on public.projects;
create policy "projects read authenticated" on public.projects
  for select to authenticated using (exists (
    select 1 from public.profiles p where p.id=(select auth.uid()) and p.is_active
  ));
drop policy if exists "projects manage super admin" on public.projects;
create policy "projects manage super admin" on public.projects
  for all to authenticated using (public.is_portal_admin()) with check (public.is_portal_admin());
grant select, insert, update on public.projects to authenticated;

-- Each person keeps their own task columns and filters across devices.
create table if not exists public.portal_user_preferences (
  user_id uuid primary key references public.profiles(id) on delete cascade,
  task_columns jsonb not null default '["title","related","assignee","due","status","priority","comments"]'::jsonb,
  task_filters jsonb not null default '{}'::jsonb,
  updated_at timestamptz not null default now()
);
alter table public.portal_user_preferences enable row level security;
drop policy if exists "preferences self access" on public.portal_user_preferences;
create policy "preferences self access" on public.portal_user_preferences
  for all to authenticated using (user_id=(select auth.uid()))
  with check (user_id=(select auth.uid()));
grant select, insert, update on public.portal_user_preferences to authenticated;

-- Inbox entries are retained even if a task is later removed.
create table if not exists public.task_notifications (
  id uuid primary key default gen_random_uuid(),
  recipient_id uuid not null references public.profiles(id) on delete cascade,
  task_id uuid references public.tasks(id) on delete set null,
  title text not null,
  message text not null default '',
  event_type text not null check (event_type in ('task_created','task_updated','comment')),
  created_at timestamptz not null default now(),
  read_at timestamptz
);
create index if not exists task_notifications_recipient_created_idx
  on public.task_notifications(recipient_id, created_at desc);
alter table public.task_notifications enable row level security;
drop policy if exists "notifications read self" on public.task_notifications;
create policy "notifications read self" on public.task_notifications
  for select to authenticated using (recipient_id=(select auth.uid()));
drop policy if exists "notifications mark read self" on public.task_notifications;
create policy "notifications mark read self" on public.task_notifications
  for update to authenticated using (recipient_id=(select auth.uid()))
  with check (recipient_id=(select auth.uid()));
revoke all on public.task_notifications from anon, authenticated;
grant select on public.task_notifications to authenticated;
grant update (read_at) on public.task_notifications to authenticated;

create or replace function public.create_task_notifications()
returns trigger language plpgsql security definer set search_path = '' as $$
declare
  recipient uuid;
  event_label text;
  event_message text;
begin
  if tg_op='INSERT' then
    event_label := 'task_created';
    event_message := 'A task was assigned to you.';
  else
    if new.title is not distinct from old.title
      and new.description is not distinct from old.description
      and new.assigned_to is not distinct from old.assigned_to
      and new.due_date is not distinct from old.due_date
      and new.status is not distinct from old.status
      and new.priority is not distinct from old.priority
      and new.project_id is not distinct from old.project_id
      and new.meeting_id is not distinct from old.meeting_id then
      return new;
    end if;
    event_label := 'task_updated';
    event_message := 'A task assigned to you was updated.';
  end if;

  for recipient in
    select distinct candidate
    from unnest(array[new.assigned_to,new.created_by]) as candidate
    where candidate is not null and candidate is distinct from auth.uid()
  loop
    insert into public.task_notifications(recipient_id,task_id,title,message,event_type)
    values (recipient,new.id,new.title,event_message,event_label);
  end loop;
  return new;
end;
$$;
revoke all on function public.create_task_notifications() from public, anon, authenticated;

create or replace function public.create_comment_notifications()
returns trigger language plpgsql security definer set search_path = '' as $$
declare
  task_row public.tasks%rowtype;
  recipient uuid;
begin
  if new.event_type <> 'comment' then return new; end if;
  select * into task_row from public.tasks where id=new.task_id;
  if not found then return new; end if;
  for recipient in
    select distinct candidate
    from unnest(array[task_row.assigned_to,task_row.created_by]) as candidate
    where candidate is not null and candidate is distinct from new.actor_id
  loop
    insert into public.task_notifications(recipient_id,task_id,title,message,event_type)
    values (recipient,task_row.id,task_row.title,'A new comment was added to this task.','comment');
  end loop;
  return new;
end;
$$;
revoke all on function public.create_comment_notifications() from public, anon, authenticated;

drop trigger if exists task_notifications_after_insert_or_update on public.tasks;
create trigger task_notifications_after_insert_or_update
  after insert or update on public.tasks
  for each row execute procedure public.create_task_notifications();
drop trigger if exists task_notifications_after_comment on public.task_events;
create trigger task_notifications_after_comment
  after insert on public.task_events
  for each row execute procedure public.create_comment_notifications();

-- Allow supervisors to change task links while protecting them from staff edits.
create or replace function public.protect_task_updates()
returns trigger language plpgsql security definer set search_path = '' as $$
declare
  can_manage boolean := public.is_portal_admin() or exists (
    select 1 from public.profiles me join public.profiles a on a.id=new.assigned_to
    where me.id=(select auth.uid()) and me.role='supervisor'
      and me.department_id is not null and me.department_id=a.department_id
  );
begin
  if not public.is_portal_admin() then
    if new.created_by is distinct from old.created_by or new.created_at is distinct from old.created_at then
      raise exception 'Task creator and creation time cannot be changed.';
    end if;
    if not can_manage and (
      new.assigned_to is distinct from old.assigned_to
      or new.title is distinct from old.title
      or new.description is distinct from old.description
      or new.due_date is distinct from old.due_date
      or new.priority is distinct from old.priority
      or new.project_id is distinct from old.project_id
      or new.meeting_id is distinct from old.meeting_id
    ) then
      raise exception 'Staff can only update task status.';
    end if;
    if can_manage and not exists (
      select 1 from public.profiles a where a.id=new.assigned_to and public.is_department_supervisor(a.department_id)
    ) then
      raise exception 'Supervisors can only assign tasks within their department.';
    end if;
  end if;
  new.updated_at := now();
  if new.status='completed' and old.status is distinct from 'completed' then new.completed_at:=now();
  elsif new.status<>'completed' and old.status='completed' then new.completed_at:=null;
  end if;
  return new;
end;
$$;
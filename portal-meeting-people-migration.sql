-- Let meeting participants see the names of other active participants without
-- exposing profile details outside the meeting.
create or replace function public.get_meeting_people(target_meeting uuid)
returns table (user_id uuid, display_name text)
language sql stable security definer set search_path = '' as $$
  select p.id, p.display_name
  from public.meeting_members mm
  join public.profiles p on p.id=mm.user_id
  where mm.meeting_id=target_meeting
    and p.is_active
    and public.can_access_meeting(target_meeting)
  order by p.display_name;
$$;
revoke all on function public.get_meeting_people(uuid) from public, anon;
grant execute on function public.get_meeting_people(uuid) to authenticated;

-- Encrypted Gemini Browser profile storage.
-- The server encrypts each Playwright storageState before writing this table.
create table if not exists public.gemini_browser_profiles (
  user_id uuid primary key references auth.users(id) on delete cascade,
  encrypted_state text not null,
  updated_at timestamptz not null default now()
);

alter table public.gemini_browser_profiles enable row level security;

-- Browser profile data is accessed only by the server with the Supabase service-role key.
-- Do not add anon/authenticated policies for this table.
revoke all on table public.gemini_browser_profiles from anon, authenticated;
grant all on table public.gemini_browser_profiles to service_role;

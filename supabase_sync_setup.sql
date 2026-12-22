-- OLD LEGEND: shared cloud state for staff
-- Run after supabase_security_hardening.sql.
BEGIN;

CREATE TABLE IF NOT EXISTS public.app_state (
  id smallint PRIMARY KEY DEFAULT 1 CHECK (id = 1),
  payload jsonb NOT NULL DEFAULT '{}'::jsonb,
  updated_at timestamptz NOT NULL DEFAULT now(),
  updated_by uuid REFERENCES auth.users(id)
);

ALTER TABLE public.app_state ENABLE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS "Staff read shared app state" ON public.app_state;
DROP POLICY IF EXISTS "Staff insert shared app state" ON public.app_state;
DROP POLICY IF EXISTS "Staff update shared app state" ON public.app_state;

CREATE POLICY "Staff read shared app state"
ON public.app_state FOR SELECT
USING (public.is_staff());

CREATE POLICY "Staff insert shared app state"
ON public.app_state FOR INSERT
WITH CHECK (public.is_staff() AND updated_by = auth.uid());

CREATE POLICY "Staff update shared app state"
ON public.app_state FOR UPDATE
USING (public.is_staff())
WITH CHECK (public.is_staff() AND updated_by = auth.uid());

GRANT SELECT, INSERT, UPDATE ON public.app_state TO authenticated;

COMMIT;

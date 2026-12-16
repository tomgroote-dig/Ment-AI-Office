-- 0002 Kantoor: auditlog (hash-keten), werkopdrachten, kantoorgebeurtenissen en de gespiegelde gebeurtenissen
-- van de taakmotor in het Menté Dashboard.
--
-- Gezaghebbende bronnen (zie docs/ARCHITECTUUR.md):
--   * taken, mandaten, uitvoeringen en externe wijzigingen: ALLEEN het Menté Dashboard (Task_Engine + Policy_Engine).
--     dashboard_events is een alleen-lezen kopie daarvan, uitsluitend gevuld via de ondertekende Office-API.
--   * werkopdrachten (interne planning, briefings, rapportverzoeken): het AI Office. Een werkopdracht heeft nooit
--     een extern effect; de kolom external_effect staat vast op false.

CREATE TABLE audit_log (                         -- append-only hash-keten
  seq        bigint PRIMARY KEY,
  ts         timestamptz NOT NULL,
  actor      text NOT NULL,
  action     text NOT NULL,
  subject    text,
  details    text NOT NULL DEFAULT '{}',         -- exacte JSON-tekst (jsonb zou de sleutelvolgorde wijzigen en de keten breken)
  prev_hash  text NOT NULL,
  hash       text NOT NULL
);
CREATE OR REPLACE FUNCTION office_append_only() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN RAISE EXCEPTION '% is append-only', TG_TABLE_NAME; END $$;
CREATE TRIGGER audit_log_no_change BEFORE UPDATE OR DELETE ON audit_log FOR EACH ROW EXECUTE FUNCTION office_append_only();
CREATE TRIGGER audit_log_no_truncate BEFORE TRUNCATE ON audit_log FOR EACH STATEMENT EXECUTE FUNCTION office_append_only();

CREATE TABLE work_items (
  id              uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  title           text NOT NULL CHECK (length(title) BETWEEN 3 AND 160),
  description     text NOT NULL DEFAULT '' CHECK (length(description) <= 4000),
  employee_id     text NOT NULL,                 -- medewerker uit het register van het dashboard
  department      text NOT NULL,
  status          text NOT NULL DEFAULT 'nieuw'
                  CHECK (status IN ('nieuw', 'ingepland', 'in_behandeling', 'ter_beoordeling', 'afgerond', 'geannuleerd')),
  priority        text NOT NULL DEFAULT 'normaal' CHECK (priority IN ('laag', 'normaal', 'hoog')),
  due_on          date,
  external_effect boolean NOT NULL DEFAULT false CHECK (external_effect = false),
  created_by      uuid NOT NULL REFERENCES users(id),
  created_at      timestamptz NOT NULL DEFAULT now(),
  updated_at      timestamptz NOT NULL DEFAULT now(),
  version         integer NOT NULL DEFAULT 1
);
CREATE INDEX work_items_open ON work_items (employee_id, status) WHERE status NOT IN ('afgerond', 'geannuleerd');

-- Alles wat in het kantoor zichtbaar beweegt, komt uit deze tabel. Geen gebeurtenis = geen animatie.
CREATE TABLE office_events (
  id           bigserial PRIMARY KEY,
  ts           timestamptz NOT NULL DEFAULT now(),
  source       text NOT NULL CHECK (source IN ('office', 'dashboard')),
  type         text NOT NULL,
  employee_id  text,
  work_item_id uuid REFERENCES work_items(id),
  dashboard_seq bigint,
  details      jsonb NOT NULL DEFAULT '{}'
);
CREATE INDEX office_events_recent ON office_events (id DESC);
CREATE TRIGGER office_events_no_change BEFORE UPDATE OR DELETE ON office_events FOR EACH ROW EXECUTE FUNCTION office_append_only();

CREATE TABLE dashboard_events (                  -- alleen-lezen kopie van GET /mente-office/v1/events
  seq       bigint PRIMARY KEY,                  -- volgnummer uit het auditlog van het dashboard
  ts        timestamptz,                         -- tijdstip volgens het dashboard (kan ontbreken bij oude regels)
  type      text NOT NULL,
  task_id   text,
  details   jsonb NOT NULL DEFAULT '{}',
  received_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE sync_state (
  name        text PRIMARY KEY,
  cursor      bigint NOT NULL DEFAULT 0,
  last_ok_at  timestamptz,
  last_error  text,
  last_error_at timestamptz,
  details     jsonb NOT NULL DEFAULT '{}'
);

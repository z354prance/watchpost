-- Scheduled collection: run passive lookups for a case once at a set time,
-- or daily / weekly at a set time in the team time zone. Each run is an
-- ordinary lookup record tagged with the schedule that started it.

CREATE TABLE collection_schedules (
    id           bigserial PRIMARY KEY,
    case_id      bigint NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
    target       text NOT NULL,
    kinds        text NOT NULL,                       -- comma-separated: dns,rdap,network,reputation
    frequency    text NOT NULL CHECK (frequency IN ('once','daily','weekly')),
    time_of_day  text NOT NULL,                       -- HH:MM in the team time zone
    weekday      integer,                             -- 0=Sunday .. 6, weekly only
    next_run_at  timestamptz,
    active       boolean NOT NULL DEFAULT true,
    last_run_at  timestamptz,
    last_status  text NOT NULL DEFAULT '',
    run_count    integer NOT NULL DEFAULT 0,
    created_by   bigint REFERENCES users(id) ON DELETE SET NULL,
    created_at   timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX collection_schedules_due ON collection_schedules(next_run_at) WHERE active;

ALTER TABLE lookups ADD COLUMN schedule_id bigint REFERENCES collection_schedules(id) ON DELETE SET NULL;

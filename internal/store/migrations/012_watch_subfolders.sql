-- A watched folder can include the folders inside it.
ALTER TABLE mail_watches ADD COLUMN include_subfolders boolean NOT NULL DEFAULT false;

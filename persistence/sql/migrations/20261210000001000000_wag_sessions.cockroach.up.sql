ALTER TABLE hydra_oauth2_access ALTER COLUMN client_id DROP NOT NULL;
ALTER TABLE hydra_oauth2_access ADD COLUMN wip_id uuid NULL, ADD COLUMN wip_generation bigint NULL;

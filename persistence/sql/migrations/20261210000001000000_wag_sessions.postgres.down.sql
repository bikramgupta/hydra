ALTER TABLE hydra_oauth2_access
    DROP COLUMN wip_generation,
    DROP COLUMN wip_id,
    ALTER COLUMN client_id SET NOT NULL;

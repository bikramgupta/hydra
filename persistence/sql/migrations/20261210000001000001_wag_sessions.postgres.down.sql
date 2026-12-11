DROP TABLE hydra_wag_replay;
DROP INDEX hydra_oauth2_access_wip_id_idx;
ALTER TABLE hydra_oauth2_access
    DROP CONSTRAINT hydra_oauth2_access_owner_chk,
    DROP CONSTRAINT hydra_oauth2_access_wip_id_fk;

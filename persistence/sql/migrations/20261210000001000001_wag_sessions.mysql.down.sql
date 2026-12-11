DROP TABLE hydra_wag_replay;
ALTER TABLE hydra_oauth2_access
    DROP CHECK hydra_oauth2_access_owner_chk,
    DROP FOREIGN KEY hydra_oauth2_access_wip_id_fk,
    DROP FOREIGN KEY hydra_oauth2_access_nid_fk_idx;
DROP INDEX hydra_oauth2_access_wip_id_idx ON hydra_oauth2_access;
ALTER TABLE hydra_oauth2_access
    ADD CONSTRAINT hydra_oauth2_access_nid_fk_idx FOREIGN KEY (nid) REFERENCES networks (id) ON DELETE CASCADE ON UPDATE RESTRICT;

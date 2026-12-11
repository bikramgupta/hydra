ALTER TABLE hydra_oauth2_access DROP FOREIGN KEY hydra_oauth2_access_client_id_fk;
ALTER TABLE hydra_oauth2_access
    DROP COLUMN wip_generation,
    DROP COLUMN wip_id,
    MODIFY COLUMN client_id varchar(255) NOT NULL DEFAULT '',
    ADD CONSTRAINT hydra_oauth2_access_client_id_fk FOREIGN KEY (client_id, nid) REFERENCES hydra_client (id, nid) ON DELETE CASCADE;

ALTER TABLE hydra_oauth2_access DROP FOREIGN KEY hydra_oauth2_access_client_id_fk;
ALTER TABLE hydra_oauth2_access
    MODIFY COLUMN client_id varchar(255) DEFAULT NULL,
    ADD COLUMN wip_id char(36) DEFAULT NULL,
    ADD COLUMN wip_generation bigint DEFAULT NULL,
    ADD CONSTRAINT hydra_oauth2_access_client_id_fk FOREIGN KEY (client_id, nid) REFERENCES hydra_client (id, nid) ON DELETE CASCADE;

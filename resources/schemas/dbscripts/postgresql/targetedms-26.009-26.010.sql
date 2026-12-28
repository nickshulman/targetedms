/*
 * Copyright (c) 2026 LabKey Corporation
 *
 * Licensed under the Apache License, Version 2.0: http://www.apache.org/licenses/LICENSE-2.0
 */

-- Skyline audit log anchors (21 CFR Part 11). Each time Skyline saves a document bound to a folder, it records the
-- hashes of the new audit log entries here. These rows are the authoritative record that a document's audit log
-- had reached a given state, so they are add-only: unlike AuditLogEntry they are never deleted with runs.

CREATE TABLE targetedms.AuditLogAnchor
(
    RowId                SERIAL,
    Container            ENTITYID NOT NULL,
    DocumentGUID         ENTITYID NOT NULL,
    -- Hash the first entry of this anchor chains from; NULL when it starts the document's log
    ParentEntryHash      VARCHAR(100),
    HeadEntryHash        VARCHAR(100) NOT NULL,
    RootHash             VARCHAR(100) NOT NULL,
    DocumentHash         VARCHAR(100) NOT NULL,
    -- NULL when the document has no .skyd (no results)
    SkydHash             VARCHAR(100),
    FormatVersion        VARCHAR(100) NOT NULL,
    SkylineVersion       VARCHAR(100) NOT NULL,
    ClientUserName       VARCHAR(100) NOT NULL,
    ClientTime           TIMESTAMP NOT NULL,
    ClientTimeZoneOffset INT NOT NULL,
    -- Server-side time and the authenticated LabKey user: the trusted who/when for Part 11
    Created              TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CreatedBy            USERID NOT NULL,

    CONSTRAINT PK_AuditLogAnchor PRIMARY KEY (RowId),
    CONSTRAINT FK_AuditLogAnchor_Container FOREIGN KEY (Container) REFERENCES core.Containers (EntityId)
);

CREATE INDEX IX_AuditLogAnchor_DocumentGUID ON targetedms.AuditLogAnchor (DocumentGUID);
CREATE INDEX IX_AuditLogAnchor_Container ON targetedms.AuditLogAnchor (Container);

CREATE TABLE targetedms.AuditLogAnchorEntry
(
    RowId           SERIAL,
    AnchorId        INT NOT NULL,
    -- Position within the anchor, 0 = oldest
    OrderNumber     INT NOT NULL,
    -- Copied from the anchor so an entry hash is unique per document
    DocumentGUID    ENTITYID NOT NULL,
    EntryHash       VARCHAR(100) NOT NULL,
    ParentEntryHash VARCHAR(100),

    CONSTRAINT PK_AuditLogAnchorEntry PRIMARY KEY (RowId),
    CONSTRAINT FK_AuditLogAnchorEntry_Anchor FOREIGN KEY (AnchorId) REFERENCES targetedms.AuditLogAnchor (RowId)
);

CREATE UNIQUE INDEX UQ_AuditLogAnchorEntry_Document ON targetedms.AuditLogAnchorEntry (DocumentGUID, EntryHash);
CREATE UNIQUE INDEX UQ_AuditLogAnchorEntry_Order ON targetedms.AuditLogAnchorEntry (AnchorId, OrderNumber);

-- Refuse UPDATE, DELETE and TRUNCATE. A purge that is genuinely intended (records past their retention period,
-- test cleanup) must first run SET LOCAL targetedms.allow_anchor_purge = 'true' in its transaction. A database
-- superuser can still disable the triggers; restricting that is part of an on-prem site's validation.
CREATE FUNCTION targetedms.prevent_anchor_change() RETURNS TRIGGER AS $$
BEGIN
    IF TG_OP = 'DELETE' AND current_setting('targetedms.allow_anchor_purge', true) = 'true' THEN
        RETURN OLD;
    END IF;
    IF TG_OP = 'TRUNCATE' AND current_setting('targetedms.allow_anchor_purge', true) = 'true' THEN
        RETURN NULL;
    END IF;
    RAISE EXCEPTION 'targetedms.% is add-only; % is not allowed', TG_TABLE_NAME, TG_OP;
END;
$$ LANGUAGE plpgsql;

CREATE TRIGGER TR_AuditLogAnchor_AddOnly BEFORE UPDATE OR DELETE ON targetedms.AuditLogAnchor
    FOR EACH ROW EXECUTE FUNCTION targetedms.prevent_anchor_change();
CREATE TRIGGER TR_AuditLogAnchor_NoTruncate BEFORE TRUNCATE ON targetedms.AuditLogAnchor
    FOR EACH STATEMENT EXECUTE FUNCTION targetedms.prevent_anchor_change();
CREATE TRIGGER TR_AuditLogAnchorEntry_AddOnly BEFORE UPDATE OR DELETE ON targetedms.AuditLogAnchorEntry
    FOR EACH ROW EXECUTE FUNCTION targetedms.prevent_anchor_change();
CREATE TRIGGER TR_AuditLogAnchorEntry_NoTruncate BEFORE TRUNCATE ON targetedms.AuditLogAnchorEntry
    FOR EACH STATEMENT EXECUTE FUNCTION targetedms.prevent_anchor_change();

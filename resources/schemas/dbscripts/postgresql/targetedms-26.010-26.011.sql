/*
 * Copyright (c) 2026 LabKey Corporation
 *
 * Licensed under the Apache License, Version 2.0: http://www.apache.org/licenses/LICENSE-2.0
 */

-- 21 CFR Part 11 electronic signatures on a recorded Skyline document state (an AuditLogAnchor). Each records the
-- signer, the signer's printed name at the time of signing, the meaning of the signature and the server time
-- (Part 11 sections 11.50 and 11.70). Add-only, like the anchors.

CREATE TABLE targetedms.AuditLogAnchorSignature
(
    RowId             SERIAL,
    AnchorId          INT NOT NULL,
    Meaning           VARCHAR(50) NOT NULL,
    SignerDisplayName VARCHAR(255) NOT NULL,
    Created           TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CreatedBy         USERID NOT NULL,

    CONSTRAINT PK_AuditLogAnchorSignature PRIMARY KEY (RowId),
    CONSTRAINT FK_AuditLogAnchorSignature_Anchor FOREIGN KEY (AnchorId) REFERENCES targetedms.AuditLogAnchor (RowId)
);

-- A signer gives a given meaning to a document state once
CREATE UNIQUE INDEX UQ_AuditLogAnchorSignature ON targetedms.AuditLogAnchorSignature (AnchorId, CreatedBy, Meaning);

CREATE TRIGGER TR_AuditLogAnchorSignature_AddOnly BEFORE UPDATE OR DELETE ON targetedms.AuditLogAnchorSignature
    FOR EACH ROW EXECUTE FUNCTION targetedms.prevent_anchor_change();
CREATE TRIGGER TR_AuditLogAnchorSignature_NoTruncate BEFORE TRUNCATE ON targetedms.AuditLogAnchorSignature
    FOR EACH STATEMENT EXECUTE FUNCTION targetedms.prevent_anchor_change();

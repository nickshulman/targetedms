/*
 * Copyright (c) 2026 LabKey Corporation
 *
 * Licensed under the Apache License, Version 2.0: http://www.apache.org/licenses/LICENSE-2.0
 */

-- The files that a change to a Skyline document used, which the audit log lists since format 26.13. The path is the one
-- on the user's computer. The contents, if Skyline kept them, are in the uploaded .sky.zip under StoredName.
CREATE TABLE targetedms.AuditLogEntryFile
(
    FileId      SERIAL,
    EntryId     INT NOT NULL,
    OrderNumber INT NOT NULL,
    FilePath    TEXT NOT NULL,
    StoredName  TEXT,
    FileSize    BIGINT,
    -- Base64, as in the audit log. NULL if Skyline did not calculate it
    Sha256      VARCHAR(100),

    CONSTRAINT PK_AuditLogEntryFile PRIMARY KEY (FileId),
    CONSTRAINT FK_AuditLogEntryFile_Entry FOREIGN KEY (EntryId) REFERENCES targetedms.AuditLogEntry (EntryId)
);

CREATE UNIQUE INDEX UQ_AuditLogEntryFile_Order ON targetedms.AuditLogEntryFile (EntryId, OrderNumber);

/*
 * Copyright (c) 2026 LabKey Corporation
 *
 * Licensed under the Apache License, Version 2.0: http://www.apache.org/licenses/LICENSE-2.0
 */

-- The folder that a file is in, for the files in a folder that a mass spectrometer wrote. Their FilePath is relative to the
-- folder. They have the OrderNumbers after the folder's.
ALTER TABLE targetedms.AuditLogEntryFile ADD COLUMN FolderFileId INT;
ALTER TABLE targetedms.AuditLogEntryFile ADD CONSTRAINT FK_AuditLogEntryFile_Folder FOREIGN KEY (FolderFileId) REFERENCES targetedms.AuditLogEntryFile (FileId);
CREATE INDEX IX_AuditLogEntryFile_FolderFileId ON targetedms.AuditLogEntryFile (FolderFileId);

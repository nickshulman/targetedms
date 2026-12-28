/*
 * Copyright (c) 2026 LabKey Corporation
 *
 * Licensed under the Apache License, Version 2.0: http://www.apache.org/licenses/LICENSE-2.0
 */

-- Messages have no type since Skyline audit log format 26.12, which holds their text instead.
ALTER TABLE targetedms.AuditLogMessage ALTER COLUMN MessageType DROP NOT NULL;

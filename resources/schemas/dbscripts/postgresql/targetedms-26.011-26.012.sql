/*
 * Copyright (c) 2026 LabKey Corporation
 *
 * Licensed under the Apache License, Version 2.0: http://www.apache.org/licenses/LICENSE-2.0
 */

-- Marks the audit log entries that started or stopped recording a Skyline document in a Panorama folder, as Skyline
-- reports them, so a recorded state that includes changes saved while the document was not recorded can be shown.
-- 'started' or 'stopped'; NULL for every other entry.
ALTER TABLE targetedms.AuditLogAnchorEntry ADD COLUMN RecordingChange VARCHAR(20);

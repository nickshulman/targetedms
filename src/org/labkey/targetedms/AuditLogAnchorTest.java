/*
 * Copyright (c) 2026 LabKey Corporation
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package org.labkey.targetedms;

import org.junit.After;
import org.junit.Assert;
import org.junit.Before;
import org.junit.Test;
import org.labkey.api.data.Container;
import org.labkey.api.data.ContainerManager;
import org.labkey.api.data.DbScope;
import org.labkey.api.data.SQLFragment;
import org.labkey.api.data.SimpleFilter;
import org.labkey.api.data.SqlExecutor;
import org.labkey.api.data.Table;
import org.labkey.api.data.TableSelector;
import org.labkey.api.query.FieldKey;
import org.labkey.api.util.GUID;
import org.labkey.api.util.JunitUtil;
import org.labkey.api.util.TestContext;
import org.springframework.dao.DataAccessException;

import java.util.Date;
import java.util.HashMap;
import java.util.Map;

/**
 * The audit log anchor tables are the Part 11 record that a document's audit log reached a given state, so the
 * database must refuse to change or remove their rows except through an explicit purge.
 */
public class AuditLogAnchorTest extends Assert
{
    private static final GUID DOC_GUID = new GUID("3b6f0d2e-8a41-4c7e-b5d9-1f2a3c4e5d6f");
    private Container _container;

    @Before
    public void setUp()
    {
        _container = ContainerManager.ensureContainer(JunitUtil.getTestContainer(), "TargetedMSAuditLogAnchor", TestContext.get().getUser());
        purge();
    }

    @After
    public void tearDown()
    {
        purge();
    }

    @Test
    public void anchorRowsCannotBeUpdated()
    {
        int anchorId = insertAnchor();
        assertRefused(new SQLFragment("UPDATE ").append(TargetedMSManager.getTableInfoSkylineAuditLogAnchor())
                .append(" SET HeadEntryHash = ? WHERE RowId = ?").addAll("forged", anchorId));
        assertRefused(new SQLFragment("UPDATE ").append(TargetedMSManager.getTableInfoSkylineAuditLogAnchorEntry())
                .append(" SET EntryHash = ? WHERE AnchorId = ?").addAll("forged", anchorId));
    }

    @Test
    public void anchorRowsCannotBeDeleted()
    {
        int anchorId = insertAnchor();
        assertRefused(new SQLFragment("DELETE FROM ").append(TargetedMSManager.getTableInfoSkylineAuditLogAnchorEntry())
                .append(" WHERE AnchorId = ?").add(anchorId));
        assertRefused(new SQLFragment("TRUNCATE ").append(TargetedMSManager.getTableInfoSkylineAuditLogAnchorEntry()));
        assertEquals(1, countEntries());
    }

    @Test
    public void explicitPurgeDeletesAnchorRows()
    {
        insertAnchor();
        purge();
        assertEquals(0, countEntries());
    }

    private int insertAnchor()
    {
        Map<String, Object> anchor = new HashMap<>();
        anchor.put("Container", _container.getId());
        anchor.put("DocumentGUID", DOC_GUID.toString());
        anchor.put("HeadEntryHash", "head");
        anchor.put("RootHash", "root");
        anchor.put("DocumentHash", "doc");
        anchor.put("FormatVersion", "26.1");
        anchor.put("SkylineVersion", "26.1.0");
        anchor.put("ClientUserName", "DOMAIN\\user");
        anchor.put("ClientTime", new Date());
        anchor.put("ClientTimeZoneOffset", 0);
        anchor = Table.insert(TestContext.get().getUser(), TargetedMSManager.getTableInfoSkylineAuditLogAnchor(), anchor);
        int anchorId = ((Number) anchor.get("RowId")).intValue();

        Map<String, Object> entry = new HashMap<>();
        entry.put("AnchorId", anchorId);
        entry.put("OrderNumber", 0);
        entry.put("DocumentGUID", DOC_GUID.toString());
        entry.put("EntryHash", "head");
        Table.insert(null, TargetedMSManager.getTableInfoSkylineAuditLogAnchorEntry(), entry);
        return anchorId;
    }

    private long countEntries()
    {
        return new TableSelector(TargetedMSManager.getTableInfoSkylineAuditLogAnchorEntry(),
                new SimpleFilter(FieldKey.fromParts("DocumentGUID"), DOC_GUID.toString()), null).getRowCount();
    }

    private static void assertRefused(SQLFragment sql)
    {
        try
        {
            new SqlExecutor(TargetedMSManager.getSchema()).execute(sql);
            fail("Expected the add-only trigger to refuse: " + sql.getRawSQL());
        }
        catch (DataAccessException e)
        {
            assertTrue(e.getMessage(), e.getMessage().contains("add-only"));
        }
    }

    private void purge()
    {
        DbScope scope = TargetedMSManager.getSchema().getScope();
        try (DbScope.Transaction transaction = scope.ensureTransaction())
        {
            SqlExecutor executor = new SqlExecutor(scope);
            executor.execute("SET LOCAL targetedms.allow_anchor_purge = 'true'");
            executor.execute(new SQLFragment("DELETE FROM ").append(TargetedMSManager.getTableInfoSkylineAuditLogAnchorEntry())
                    .append(" WHERE DocumentGUID = ?").add(DOC_GUID.toString()));
            executor.execute(new SQLFragment("DELETE FROM ").append(TargetedMSManager.getTableInfoSkylineAuditLogAnchor())
                    .append(" WHERE DocumentGUID = ?").add(DOC_GUID.toString()));
            transaction.commit();
        }
    }
}

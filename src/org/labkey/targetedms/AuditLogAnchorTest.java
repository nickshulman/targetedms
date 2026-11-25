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
import org.labkey.api.data.TableSelector;
import org.labkey.api.module.ModuleLoader;
import org.labkey.api.query.FieldKey;
import org.labkey.api.security.User;
import org.labkey.api.util.GUID;
import org.labkey.api.util.JunitUtil;
import org.labkey.api.util.TestContext;
import org.labkey.api.view.BadRequestException;
import org.labkey.targetedms.AuditLogAnchorManager.AnchorReceipt;
import org.labkey.targetedms.AuditLogAnchorManager.AnchorRequest;
import org.labkey.targetedms.AuditLogAnchorManager.Entry;
import org.labkey.targetedms.AuditLogAnchorManager.RecordingChange;
import org.labkey.targetedms.AuditLogAnchorManager.Signature;
import org.labkey.targetedms.AuditLogAnchorManager.SignatureMeaning;
import org.labkey.targetedms.parser.skyaudit.SkylineAuditLogSecurityManager.INTEGRITY_LEVEL;
import org.springframework.dao.DataAccessException;

import java.util.ArrayList;
import java.util.Date;
import java.util.List;
import java.util.Map;

/**
 * The audit log anchor tables are the Part 11 record that a document's audit log reached a given state. The database
 * must refuse to change or remove their rows except through an explicit purge, and {@link AuditLogAnchorManager}
 * must only record anchors that attach to the chain the server already holds.
 */
public class AuditLogAnchorTest extends Assert
{
    private static final GUID DOC_GUID = new GUID("3b6f0d2e-8a41-4c7e-b5d9-1f2a3c4e5d6f");
    private Container _container;
    private Container _otherContainer;
    private User _user;

    @Before
    public void setUp()
    {
        _user = TestContext.get().getUser();
        _container = ContainerManager.ensureContainer(JunitUtil.getTestContainer(), "TargetedMSAuditLogAnchor", _user);
        _otherContainer = ContainerManager.ensureContainer(JunitUtil.getTestContainer(), "TargetedMSAuditLogAnchor2", _user);
        setIntegrityLevel(_container, INTEGRITY_LEVEL.PART11);
        setIntegrityLevel(_otherContainer, INTEGRITY_LEVEL.PART11);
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
        int anchorId = anchor("A").anchor().anchorId();
        assertRefusedByDatabase(new SQLFragment("UPDATE ").append(TargetedMSManager.getTableInfoSkylineAuditLogAnchor())
                .append(" SET HeadEntryHash = ? WHERE RowId = ?").addAll("forged", anchorId));
        assertRefusedByDatabase(new SQLFragment("UPDATE ").append(TargetedMSManager.getTableInfoSkylineAuditLogAnchorEntry())
                .append(" SET EntryHash = ? WHERE AnchorId = ?").addAll("forged", anchorId));
    }

    @Test
    public void anchorRowsCannotBeDeleted()
    {
        int anchorId = anchor("A").anchor().anchorId();
        assertRefusedByDatabase(new SQLFragment("DELETE FROM ").append(TargetedMSManager.getTableInfoSkylineAuditLogAnchorEntry())
                .append(" WHERE AnchorId = ?").add(anchorId));
        assertRefusedByDatabase(new SQLFragment("TRUNCATE ").append(TargetedMSManager.getTableInfoSkylineAuditLogAnchorEntry()));
        assertEquals(1, countEntries());
    }

    @Test
    public void explicitPurgeDeletesAnchorRows()
    {
        anchor("A");
        purge();
        assertEquals(0, countEntries());
    }

    @Test
    public void folderWithAnchorsCannotBeDeleted()
    {
        Container folder = ContainerManager.ensureContainer(JunitUtil.getTestContainer(), "TargetedMSAuditLogAnchorDelete", _user);
        setIntegrityLevel(folder, INTEGRITY_LEVEL.PART11);
        AuditLogAnchorManager.anchor(folder, _user, request(chain("A")));

        BadRequestException e = assertThrows(BadRequestException.class, () -> ContainerManager.delete(folder, _user));
        assertTrue(e.getMessage(), e.getMessage().contains("21 CFR Part 11"));
        assertNotNull(ContainerManager.getForId(folder.getId()));

        purge();
        assertTrue(ContainerManager.delete(folder, _user));
    }

    @Test
    public void firstAnchorRecordsChain()
    {
        AnchorReceipt receipt = anchor("A", "B");
        assertFalse(receipt.alreadyAnchored());
        assertEquals("B", receipt.anchor().headEntryHash());
        assertEquals(_user.getUserId(), receipt.anchor().createdBy());
        assertEquals(2, countEntries());
    }

    @Test
    public void repeatedAnchorReturnsOriginalReceipt()
    {
        AnchorReceipt first = anchor("A", "B");
        AnchorReceipt retry = anchor("A", "B");
        assertTrue(retry.alreadyAnchored());
        assertEquals(first.anchor().anchorId(), retry.anchor().anchorId());
        assertEquals(first.anchor().created(), retry.anchor().created());
        assertEquals(2, countEntries());
    }

    @Test
    public void anchorRecordsOnlyUnrecordedEntries()
    {
        anchor("A", "B");
        AnchorReceipt receipt = anchor("A", "B", "C", "D");
        assertFalse(receipt.alreadyAnchored());
        assertEquals("D", receipt.anchor().headEntryHash());
        assertEquals(4, countEntries());
    }

    @Test
    public void anchorBranchesFromEarlierRecordedEntry()
    {
        // Undo followed by a different change branches the log from an earlier entry
        anchor("A", "B");
        anchor("A", "D");
        assertEquals(3, countEntries());
    }

    @Test
    public void chainMustStartAtBeginningOfLog()
    {
        assertRefused(() -> AuditLogAnchorManager.anchor(_container, _user,
                request(List.of(new Entry("A", "X"), new Entry("B", "A")))));
    }

    @Test
    public void restartingRecordedLogIsRefused()
    {
        anchor("A");
        assertRefused(() -> anchor("Z"));
    }

    @Test
    public void unlinkedEntriesAreRefused()
    {
        assertRefused(() -> AuditLogAnchorManager.anchor(_container, _user,
                request(List.of(new Entry("A", null), new Entry("B", "X")))));
    }

    @Test
    public void recordedEntryWithDifferentParentIsRefused()
    {
        // B was recorded after A; a chain that puts B after C contradicts the record
        anchor("A", "B");
        assertRefused(() -> anchor("A", "C", "B"));
    }

    @Test
    public void documentInAnotherFolderIsRefused()
    {
        anchor("A");
        assertRefused(() -> AuditLogAnchorManager.anchor(_otherContainer, _user, request(chain("A", "B"))));
    }

    @Test
    public void folderWithoutPart11IsRefused()
    {
        setIntegrityLevel(_container, INTEGRITY_LEVEL.HASH);
        assertRefused(() -> anchor("A"));
        assertEquals(0, countEntries());
    }

    @Test
    public void saveAfterUndoRecordsAnchorWithoutEntries()
    {
        anchor("A", "B");
        AnchorReceipt receipt = anchor("A");
        assertFalse(receipt.alreadyAnchored());
        assertEquals("A", receipt.anchor().headEntryHash());
        assertEquals(2, countEntries());
    }

    @Test
    public void saveAfterRedoRecordsAnchorAtRecordedEntry()
    {
        anchor("A", "B");
        anchor("A");
        AnchorReceipt receipt = anchor("A", "B");
        assertFalse(receipt.alreadyAnchored());
        assertEquals("B", receipt.anchor().headEntryHash());
        assertEquals(2, countEntries());
    }

    @Test
    public void repeatedSaveAfterUndoIsRetry()
    {
        anchor("A", "B");
        AnchorReceipt first = anchor("A");
        AnchorReceipt retry = anchor("A");
        assertTrue(retry.alreadyAnchored());
        assertEquals(first.anchor().anchorId(), retry.anchor().anchorId());
    }

    @Test
    public void emptyAuditLogIsRefused()
    {
        assertRefused(this::anchor);
    }

    @Test
    public void latestAnchorIsMostRecentSave()
    {
        assertNull(AuditLogAnchorManager.getLatestAnchor(_container, DOC_GUID));
        anchor("A", "B");
        anchor("A");
        AuditLogAnchorManager.Anchor latest = AuditLogAnchorManager.getLatestAnchor(_container, DOC_GUID);
        assertNotNull(latest);
        assertEquals("A", latest.headEntryHash());
        assertEquals("doc-A", latest.documentHash());
    }

    @Test
    public void recordingChangesAreKeptWithTheirAnchor()
    {
        // Recording starts with the binding entry; the stop and the restart arrive together with the first save after it
        AnchorReceipt first = AuditLogAnchorManager.anchor(_container, _user,
                request(List.of(new Entry("A", null, RecordingChange.started))));
        AnchorReceipt resumed = AuditLogAnchorManager.anchor(_container, _user, request(List.of(
                new Entry("A", null, RecordingChange.started),
                new Entry("B", "A", RecordingChange.stopped),
                new Entry("C", "B"),
                new Entry("D", "C", RecordingChange.started))));

        Map<Integer, List<RecordingChange>> changes = AuditLogAnchorManager.getRecordingChanges(_container, DOC_GUID);
        assertEquals(List.of(RecordingChange.started), changes.get(first.anchor().anchorId()));
        assertEquals(List.of(RecordingChange.stopped, RecordingChange.started), changes.get(resumed.anchor().anchorId()));
        assertTrue(AuditLogAnchorManager.getRecordingChanges(_otherContainer, DOC_GUID).isEmpty());
    }

    @Test
    public void latestAnchorIsNotVisibleFromAnotherFolder()
    {
        anchor("A");
        assertNull(AuditLogAnchorManager.getLatestAnchor(_otherContainer, DOC_GUID));
    }

    @Test
    public void signatureRecordsMeaningAndPrintedName()
    {
        int anchorId = anchor("A").anchor().anchorId();
        Signature signature = AuditLogAnchorManager.sign(_container, _user, anchorId, SignatureMeaning.Approved);
        assertEquals(SignatureMeaning.Approved, signature.meaning());
        assertEquals(_user.getUserId(), signature.signedBy());
        assertFalse(signature.signerDisplayName().isBlank());

        List<Signature> signatures = AuditLogAnchorManager.getSignatures(_container, DOC_GUID);
        assertEquals(1, signatures.size());
        assertEquals(anchorId, signatures.getFirst().anchorId());
    }

    @Test
    public void signerCanGiveEachMeaningOnce()
    {
        int anchorId = anchor("A").anchor().anchorId();
        AuditLogAnchorManager.sign(_container, _user, anchorId, SignatureMeaning.Reviewed);
        AuditLogAnchorManager.sign(_container, _user, anchorId, SignatureMeaning.Approved);
        assertRefused(() -> AuditLogAnchorManager.sign(_container, _user, anchorId, SignatureMeaning.Approved));
        assertEquals(2, AuditLogAnchorManager.getSignatures(_container, DOC_GUID).size());
    }

    @Test
    public void signingStateInAnotherFolderIsRefused()
    {
        int anchorId = anchor("A").anchor().anchorId();
        assertRefused(() -> AuditLogAnchorManager.sign(_otherContainer, _user, anchorId, SignatureMeaning.Approved));
    }

    @Test
    public void signatureRowsCannotBeChanged()
    {
        int anchorId = anchor("A").anchor().anchorId();
        int signatureId = AuditLogAnchorManager.sign(_container, _user, anchorId, SignatureMeaning.Approved).signatureId();
        assertRefusedByDatabase(new SQLFragment("UPDATE ").append(TargetedMSManager.getTableInfoSkylineAuditLogAnchorSignature())
                .append(" SET Meaning = ? WHERE RowId = ?").addAll(SignatureMeaning.Authored.name(), signatureId));
        assertRefusedByDatabase(new SQLFragment("DELETE FROM ").append(TargetedMSManager.getTableInfoSkylineAuditLogAnchorSignature())
                .append(" WHERE RowId = ?").add(signatureId));
    }

    private static void setIntegrityLevel(Container container, INTEGRITY_LEVEL level)
    {
        ModuleLoader.getInstance().getModule(TargetedMSModule.class).SKYLINE_AUDIT_LEVEL_PROPERTY
                .saveValue(null, container, Integer.toString(level.getValue()));
    }

    /** Anchors a save whose audit log is the given entry hashes, oldest first. */
    private AnchorReceipt anchor(String... entryHashes)
    {
        return AuditLogAnchorManager.anchor(_container, _user, request(chain(entryHashes)));
    }

    private static List<Entry> chain(String... entryHashes)
    {
        List<Entry> entries = new ArrayList<>();
        String parent = null;
        for (String hash : entryHashes)
        {
            entries.add(new Entry(hash, parent));
            parent = hash;
        }
        return entries;
    }

    /** The document hash follows the log head, as it would for a real save. */
    private static AnchorRequest request(List<Entry> entries)
    {
        String head = entries.isEmpty() ? null : entries.getLast().entryHash();
        return new AnchorRequest(DOC_GUID, entries, "root", "doc-" + head, null,
                "26.1", "26.1.0", "DOMAIN\\user", new Date(), 0);
    }

    private long countEntries()
    {
        return new TableSelector(TargetedMSManager.getTableInfoSkylineAuditLogAnchorEntry(),
                new SimpleFilter(FieldKey.fromParts("DocumentGUID"), DOC_GUID.toString()), null).getRowCount();
    }

    private static void assertRefused(Runnable action)
    {
        assertThrows(BadRequestException.class, action::run);
    }

    private static void assertRefusedByDatabase(SQLFragment sql)
    {
        DataAccessException e = assertThrows(DataAccessException.class,
                () -> new SqlExecutor(TargetedMSManager.getSchema()).execute(sql));
        assertTrue(e.getMessage(), e.getMessage().contains("add-only"));
    }

    private void purge()
    {
        DbScope scope = TargetedMSManager.getSchema().getScope();
        try (DbScope.Transaction transaction = scope.ensureTransaction())
        {
            SqlExecutor executor = new SqlExecutor(scope);
            executor.execute("SET LOCAL targetedms.allow_anchor_purge = 'true'");
            executor.execute(new SQLFragment("DELETE FROM ").append(TargetedMSManager.getTableInfoSkylineAuditLogAnchorSignature())
                    .append(" WHERE AnchorId IN (SELECT RowId FROM ").append(TargetedMSManager.getTableInfoSkylineAuditLogAnchor())
                    .append(" WHERE DocumentGUID = ?)").add(DOC_GUID.toString()));
            executor.execute(new SQLFragment("DELETE FROM ").append(TargetedMSManager.getTableInfoSkylineAuditLogAnchorEntry())
                    .append(" WHERE DocumentGUID = ?").add(DOC_GUID.toString()));
            executor.execute(new SQLFragment("DELETE FROM ").append(TargetedMSManager.getTableInfoSkylineAuditLogAnchor())
                    .append(" WHERE DocumentGUID = ?").add(DOC_GUID.toString()));
            transaction.commit();
        }
    }
}

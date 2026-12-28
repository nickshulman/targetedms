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

import org.apache.commons.lang3.StringUtils;
import org.jetbrains.annotations.NotNull;
import org.jetbrains.annotations.Nullable;
import org.labkey.api.data.Container;
import org.labkey.api.data.DbScope;
import org.labkey.api.data.SQLFragment;
import org.labkey.api.data.SimpleFilter;
import org.labkey.api.data.Sort;
import org.labkey.api.data.SqlExecutor;
import org.labkey.api.data.SqlSelector;
import org.labkey.api.data.Table;
import org.labkey.api.data.TableSelector;
import org.labkey.api.query.FieldKey;
import org.labkey.api.security.User;
import org.labkey.api.util.GUID;
import org.labkey.api.view.BadRequestException;
import org.labkey.targetedms.parser.skyaudit.AuditLogEntry;
import org.labkey.targetedms.parser.skyaudit.AuditLogEntryFile;
import org.labkey.targetedms.parser.skyaudit.SkylineAuditLogSecurityManager;

import java.util.ArrayList;
import java.util.Comparator;
import java.util.Date;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedList;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Records Skyline audit log anchors: the server's witness that a document's audit log reached a given state
 * (21 CFR Part 11). The anchor tables are add-only, so the chain rules are enforced here before anything is written.
 */
public class AuditLogAnchorManager
{
    private static final int MAX_HASH_LENGTH = 100;
    private static final int MAX_TEXT_LENGTH = 100;

    /**
     * An audit log entry that stopped or started recording the document in a Panorama folder. The entries between
     * a stop and the next start were made while no folder recorded the document's saves.
     */
    public enum RecordingChange
    {
        started, stopped
    }

    /** One audit log entry as Skyline sends it, with the recording change Skyline reports for it, if any. */
    public record Entry(@NotNull String entryHash, @Nullable String parentEntryHash, @Nullable RecordingChange recordingChange)
    {
        public Entry(@NotNull String entryHash, @Nullable String parentEntryHash)
        {
            this(entryHash, parentEntryHash, null);
        }
    }

    /**
     * One save of a document: its whole audit log, oldest entry first. The server records only the entries it does
     * not already hold, so a client keeps no record of what it has sent.
     */
    public record AnchorRequest(
            @NotNull GUID documentGUID,
            @NotNull List<Entry> entries,
            @NotNull String rootHash,
            @NotNull String documentHash,
            @Nullable String skydHash,
            @NotNull String formatVersion,
            @NotNull String skylineVersion,
            @NotNull String clientUserName,
            @NotNull Date clientTime,
            int clientTimeZoneOffset)
    {
        public @NotNull String headEntryHash()
        {
            return entries.getLast().entryHash();
        }
    }

    /** A recorded save: the audit log head and file hashes the server witnessed, and who sent them and when. */
    public record Anchor(int anchorId, @NotNull GUID documentGUID, @NotNull String headEntryHash,
                         @NotNull String documentHash, @Nullable String skydHash, int createdBy, @NotNull Date created) {}

    /**
     * What {@link #anchor} recorded. {@code alreadyAnchored} is true when the request repeated the document's latest
     * anchor (a client retry), in which case that anchor is returned and nothing is written.
     */
    public record AnchorReceipt(@NotNull Anchor anchor, boolean alreadyAnchored) {}

    public static @NotNull AnchorReceipt anchor(@NotNull Container container, @NotNull User user, @NotNull AnchorRequest request)
    {
        if (!isPart11Folder(container))
            throw new BadRequestException("This folder is not set up for 21 CFR Part 11 audit logs");
        validateRequest(request);

        DbScope scope = TargetedMSManager.getSchema().getScope();
        try (DbScope.Transaction transaction = scope.ensureTransaction())
        {
            // Serialize anchoring per document so the checks below and the inserts see a consistent chain
            new SqlExecutor(scope).execute(new SQLFragment("SELECT pg_advisory_xact_lock(hashtext(?))")
                    .add(request.documentGUID().toString()));

            AnchorReceipt receipt = recordAnchor(container, user, request);
            transaction.commit();
            return receipt;
        }
    }

    /** @return the document's most recent anchor in this folder, or null when it has none here. */
    public static @Nullable Anchor getLatestAnchor(@NotNull Container container, @NotNull GUID documentGUID)
    {
        TableSelector selector = new TableSelector(TargetedMSManager.getTableInfoSkylineAuditLogAnchor(),
                documentFilter(container, documentGUID), new Sort("-RowId"));
        selector.setMaxRows(1);
        Map<String, Object> row = selector.getMap();
        return row != null ? toAnchor(row) : null;
    }

    /** @return the document's anchors in this folder, newest first. */
    public static @NotNull List<Anchor> getAnchors(@NotNull Container container, @NotNull GUID documentGUID)
    {
        List<Anchor> anchors = new ArrayList<>();
        new TableSelector(TargetedMSManager.getTableInfoSkylineAuditLogAnchor(), documentFilter(container, documentGUID), new Sort("-RowId"))
                .forEachMap(row -> anchors.add(toAnchor(row)));
        return anchors;
    }

    /** @return the anchor, or null when it does not exist or is not in this folder. */
    public static @Nullable Anchor getAnchor(@NotNull Container container, int anchorId)
    {
        SimpleFilter filter = SimpleFilter.createContainerFilter(container);
        filter.addCondition(FieldKey.fromParts("RowId"), anchorId);
        Map<String, Object> row = new TableSelector(TargetedMSManager.getTableInfoSkylineAuditLogAnchor(), filter, null).getMap();
        return row != null ? toAnchor(row) : null;
    }

    private static SimpleFilter documentFilter(Container container, GUID documentGUID)
    {
        SimpleFilter filter = SimpleFilter.createContainerFilter(container);
        filter.addCondition(FieldKey.fromParts("DocumentGUID"), documentGUID.toString());
        return filter;
    }

    /** The meaning of an electronic signature (Part 11 section 11.50). */
    public enum SignatureMeaning
    {
        Authored, Reviewed, Approved
    }

    /** An electronic signature on a recorded document state, with the signer's printed name at the time of signing. */
    public record Signature(int signatureId, int anchorId, @NotNull SignatureMeaning meaning,
                            @NotNull String signerDisplayName, int signedBy, @NotNull Date signed) {}

    /**
     * Records an electronic signature. {@code signer} must be a user the caller has just re-authenticated for this
     * signature; this method does not authenticate.
     */
    public static @NotNull Signature sign(@NotNull Container container, @NotNull User signer, int anchorId, @NotNull SignatureMeaning meaning)
    {
        if (!isPart11Folder(container))
            throw new BadRequestException("This folder is not set up for 21 CFR Part 11 audit logs");
        if (getAnchor(container, anchorId) == null)
            throw new BadRequestException("No recorded document state " + anchorId + " in this folder");
        if (hasSigned(anchorId, signer, meaning))
            throw new BadRequestException("You have already signed this document state as " + meaning);

        Map<String, Object> row = new HashMap<>();
        row.put("AnchorId", anchorId);
        row.put("Meaning", meaning.name());
        row.put("SignerDisplayName", getPrintedName(signer));
        row = Table.insert(signer, TargetedMSManager.getTableInfoSkylineAuditLogAnchorSignature(), row);
        return toSignature(row);
    }

    /**
     * @return for each of the document's anchors in this folder that recorded a recording change, those changes in
     * the order of their entries.
     */
    public static @NotNull Map<Integer, List<RecordingChange>> getRecordingChanges(@NotNull Container container, @NotNull GUID documentGUID)
    {
        SQLFragment sql = new SQLFragment("SELECT e.AnchorId, e.RecordingChange FROM ")
                .append(TargetedMSManager.getTableInfoSkylineAuditLogAnchorEntry(), "e")
                .append(" JOIN ").append(TargetedMSManager.getTableInfoSkylineAuditLogAnchor(), "a")
                .append(" ON e.AnchorId = a.RowId WHERE a.Container = ? AND a.DocumentGUID = ? AND e.RecordingChange IS NOT NULL")
                .append(" ORDER BY e.AnchorId, e.OrderNumber")
                .addAll(container.getId(), documentGUID.toString());
        Map<Integer, List<RecordingChange>> changes = new HashMap<>();
        new SqlSelector(TargetedMSManager.getSchema(), sql).forEachMap(row ->
                changes.computeIfAbsent(((Number) row.get("AnchorId")).intValue(), id -> new ArrayList<>())
                        .add(RecordingChange.valueOf((String) row.get("RecordingChange"))));
        return changes;
    }

    /**
     * An audit log entry recorded by an anchor. What the entry says is known only if a version of the document that has
     * the entry was uploaded to this folder; otherwise {@code entryId} and what follows it is null.
     */
    public record RecordedEntry(int anchorId, @NotNull String entryHash, @Nullable String parentEntryHash,
                                @Nullable Integer entryId, @Nullable Date time, @Nullable String userName,
                                @Nullable String message, @Nullable String reason, @NotNull List<AuditLogEntryFile> files) {}

    /** @return the entries recorded by the document's anchors in this folder, oldest first. */
    public static @NotNull List<RecordedEntry> getRecordedEntries(@NotNull Container container, @NotNull GUID documentGUID)
    {
        // The audit logs of the versions in this folder, each from its last entry back to the first. Versions in other
        // folders are left out because the user might not be able to read them.
        SQLFragment sql = new SQLFragment("WITH RECURSIVE uploaded(EntryId, EntryHash, ParentEntryHash) AS (")
                .append("SELECT e.EntryId, e.EntryHash, e.ParentEntryHash FROM ")
                .append(TargetedMSManager.getTableInfoSkylineAuditLogEntry(), "e")
                .append(" JOIN ").append(TargetedMSManager.getTableInfoSkylineRunAuditLogEntry(), "re").append(" ON re.AuditLogEntryId = e.EntryId")
                .append(" JOIN ").append(TargetedMSManager.getTableInfoRuns(), "r").append(" ON r.Id = re.VersionId")
                .append(" WHERE e.DocumentGUID = ? AND r.Container = ? AND r.Deleted = ?")
                .add(documentGUID.toString()).add(container.getId()).add(false)
                .append(" UNION SELECT p.EntryId, p.EntryHash, p.ParentEntryHash FROM ")
                .append(TargetedMSManager.getTableInfoSkylineAuditLogEntry(), "p")
                .append(" JOIN uploaded u ON p.EntryHash = u.ParentEntryHash WHERE p.DocumentGUID = ?)")
                .add(documentGUID.toString())
                .append(" SELECT ae.AnchorId, ae.EntryHash, ae.ParentEntryHash, e.EntryId, e.CreateTimestamp, e.TimezoneOffset, e.UserName, m.EnText, e.Reason FROM ")
                .append(TargetedMSManager.getTableInfoSkylineAuditLogAnchorEntry(), "ae")
                .append(" JOIN ").append(TargetedMSManager.getTableInfoSkylineAuditLogAnchor(), "a").append(" ON ae.AnchorId = a.RowId")
                .append(" LEFT JOIN uploaded u ON u.EntryHash = ae.EntryHash")
                .append(" LEFT JOIN ").append(TargetedMSManager.getTableInfoSkylineAuditLogEntry(), "e").append(" ON e.EntryId = u.EntryId")
                .append(" LEFT JOIN ").append(TargetedMSManager.getTableInfoSkylineAuditLogMessage(), "m")
                .append(" ON m.EntryId = e.EntryId AND m.OrderNumber = 0")
                .append(" WHERE a.Container = ? AND a.DocumentGUID = ? ORDER BY ae.AnchorId, ae.OrderNumber")
                .add(container.getId()).add(documentGUID.toString());
        List<RecordedEntry> entries = new ArrayList<>();
        new SqlSelector(TargetedMSManager.getSchema(), sql).forEachMap(row -> {
            Integer entryId = row.get("EntryId") instanceof Number id ? id.intValue() : null;
            entries.add(new RecordedEntry(((Number) row.get("AnchorId")).intValue(), (String) row.get("EntryHash"),
                    (String) row.get("ParentEntryHash"), entryId, getEntryTime(row), (String) row.get("UserName"),
                    (String) row.get("EnText"), (String) row.get("Reason"),
                    entryId != null ? AuditLogEntryFile.getFiles(entryId) : List.of()));
        });
        return entries;
    }

    /** The entry table has the local time where the entry was made, stored as if it were UTC, and that place's offset. */
    private static @Nullable Date getEntryTime(Map<String, Object> row)
    {
        if (row.get("EntryId") == null)
            return null;
        AuditLogEntry entry = new AuditLogEntry();
        entry.setCreateTimestamp((Date) row.get("CreateTimestamp"));
        entry.setTimezoneOffset(((Number) row.get("TimezoneOffset")).intValue());
        return Date.from(entry.getOffsetCreateTimestamp().toInstant());
    }

    /**
     * @return the entries that lead to an anchor from the last anchor signed before it, or from the start of the audit
     * log if there is none, oldest first. Entries that were undone in between are left out.
     */
    public static @NotNull List<RecordedEntry> getEntriesToSign(@NotNull Anchor anchor, @NotNull List<Anchor> anchors,
                                                              @NotNull Set<Integer> signedAnchorIds, @NotNull List<RecordedEntry> entries)
    {
        Map<String, RecordedEntry> entriesByHash = new HashMap<>();
        entries.forEach(entry -> entriesByHash.put(entry.entryHash(), entry));
        Set<String> signedHashes = new HashSet<>();
        anchors.stream().filter(a -> a.anchorId() < anchor.anchorId() && signedAnchorIds.contains(a.anchorId()))
                .max(Comparator.comparingInt(Anchor::anchorId))
                .ifPresent(signed -> getChain(signed, entriesByHash).forEach(entry -> signedHashes.add(entry.entryHash())));
        return getChain(anchor, entriesByHash).stream().filter(entry -> !signedHashes.contains(entry.entryHash())).toList();
    }

    /** @return the entries from the start of the audit log to an anchor */
    private static List<RecordedEntry> getChain(Anchor anchor, Map<String, RecordedEntry> entriesByHash)
    {
        LinkedList<RecordedEntry> chain = new LinkedList<>();
        for (RecordedEntry entry = entriesByHash.get(anchor.headEntryHash()); entry != null; entry = entriesByHash.get(entry.parentEntryHash()))
            chain.addFirst(entry);
        return chain;
    }

    /** @return every signature on the document's anchors in this folder, oldest first. */
    public static @NotNull List<Signature> getSignatures(@NotNull Container container, @NotNull GUID documentGUID)
    {
        SQLFragment sql = new SQLFragment("SELECT s.* FROM ")
                .append(TargetedMSManager.getTableInfoSkylineAuditLogAnchorSignature(), "s")
                .append(" JOIN ").append(TargetedMSManager.getTableInfoSkylineAuditLogAnchor(), "a")
                .append(" ON s.AnchorId = a.RowId WHERE a.Container = ? AND a.DocumentGUID = ? ORDER BY s.RowId")
                .addAll(container.getId(), documentGUID.toString());
        List<Signature> signatures = new ArrayList<>();
        new SqlSelector(TargetedMSManager.getSchema(), sql).forEachMap(row -> signatures.add(toSignature(row)));
        return signatures;
    }

    private static boolean hasSigned(int anchorId, User signer, SignatureMeaning meaning)
    {
        SimpleFilter filter = new SimpleFilter(FieldKey.fromParts("AnchorId"), anchorId);
        filter.addCondition(FieldKey.fromParts("CreatedBy"), signer.getUserId());
        filter.addCondition(FieldKey.fromParts("Meaning"), meaning.name());
        return new TableSelector(TargetedMSManager.getTableInfoSkylineAuditLogAnchorSignature(), filter, null).exists();
    }

    /** Full name when the user has one, otherwise the display name, captured so a later rename does not change the record. */
    private static String getPrintedName(User user)
    {
        String fullName = StringUtils.trimToNull(user.getFullName());
        return fullName != null ? fullName : user.getFriendlyName();
    }

    private static Signature toSignature(Map<String, Object> row)
    {
        return new Signature(((Number) row.get("RowId")).intValue(), ((Number) row.get("AnchorId")).intValue(),
                SignatureMeaning.valueOf((String) row.get("Meaning")), (String) row.get("SignerDisplayName"),
                ((Number) row.get("CreatedBy")).intValue(), (Date) row.get("Created"));
    }

    public static boolean isPart11Folder(@NotNull Container container)
    {
        return new SkylineAuditLogSecurityManager(container, null).getIntegrityLevel() == SkylineAuditLogSecurityManager.INTEGRITY_LEVEL.PART11;
    }

    /**
     * Refuses to delete a folder that holds anchors. They are add-only records that reference the folder, so without
     * this the delete would fail deep in the database with an error that does not say why.
     */
    public static void checkFolderCanBeDeleted(@NotNull Container container)
    {
        if (new TableSelector(TargetedMSManager.getTableInfoSkylineAuditLogAnchor(), SimpleFilter.createContainerFilter(container), null).exists())
        {
            throw new BadRequestException("The folder " + container.getPath() + " cannot be deleted because it holds " +
                    "21 CFR Part 11 audit log records for Skyline documents, which must be kept.");
        }
    }

    private static void validateRequest(AnchorRequest request)
    {
        requireText("rootHash", request.rootHash(), MAX_HASH_LENGTH);
        requireText("documentHash", request.documentHash(), MAX_HASH_LENGTH);
        requireText("formatVersion", request.formatVersion(), MAX_TEXT_LENGTH);
        requireText("skylineVersion", request.skylineVersion(), MAX_TEXT_LENGTH);
        requireText("clientUserName", request.clientUserName(), MAX_TEXT_LENGTH);
        optionalText("skydHash", request.skydHash(), MAX_HASH_LENGTH);

        if (request.entries().isEmpty())
            throw new BadRequestException("No audit log entries to anchor");

        // The chain starts at the beginning of the log, and each entry follows the one before it
        String expectedParent = null;
        for (Entry entry : request.entries())
        {
            requireText("entryHash", entry.entryHash(), MAX_HASH_LENGTH);
            if (!StringUtils.equals(expectedParent, entry.parentEntryHash()))
                throw new BadRequestException("Audit log entry " + entry.entryHash() + " does not follow the entry before it");
            expectedParent = entry.entryHash();
        }
    }

    private static AnchorReceipt recordAnchor(Container container, User user, AnchorRequest request)
    {
        String documentGUID = request.documentGUID().toString();
        List<String> anchoredContainers = new SqlSelector(TargetedMSManager.getSchema(), new SQLFragment("SELECT DISTINCT Container FROM ")
                .append(TargetedMSManager.getTableInfoSkylineAuditLogAnchor())
                .append(" WHERE DocumentGUID = ?").add(documentGUID))
                .getArrayList(String.class);
        if (anchoredContainers.stream().anyMatch(id -> !container.getId().equals(id)))
            throw new BadRequestException("This Skyline document is already recorded in a different folder");

        // The entries the server already holds must be a leading part of the chain, recorded with the same parents
        Map<String, AnchoredEntry> existing = getAnchoredEntries(documentGUID, request.entries());
        int recordedCount = 0;
        while (recordedCount < request.entries().size() && existing.containsKey(request.entries().get(recordedCount).entryHash()))
        {
            Entry entry = request.entries().get(recordedCount);
            if (!StringUtils.equals(entry.parentEntryHash(), existing.get(entry.entryHash()).parentEntryHash()))
                throw new BadRequestException("Audit log entry " + entry.entryHash() + " was recorded with a different parent");
            recordedCount++;
        }
        if (existing.size() > recordedCount)
            throw new BadRequestException("This audit log contains recorded entries after entries that were never recorded");
        if (recordedCount == 0 && !anchoredContainers.isEmpty())
            throw new BadRequestException("This document's audit log is already recorded and cannot start over");

        List<Entry> newEntries = request.entries().subList(recordedCount, request.entries().size());
        if (newEntries.isEmpty())
        {
            // The head is an entry already recorded: a retry of the latest save, or a save whose log returned to
            // recorded entries (undo, or undo then redo), which records a new anchor without adding entries.
            Anchor latest = getLatestAnchor(container, request.documentGUID());
            if (latest != null && isSameSave(latest, request))
                return new AnchorReceipt(latest, true);
        }
        return new AnchorReceipt(insertAnchor(container, user, request, newEntries), false);
    }

    private static boolean isSameSave(Anchor anchor, AnchorRequest request)
    {
        return anchor.headEntryHash().equals(request.headEntryHash())
                && anchor.documentHash().equals(request.documentHash())
                && StringUtils.equals(anchor.skydHash(), request.skydHash());
    }

    private record AnchoredEntry(int anchorId, @Nullable String parentEntryHash) {}

    private static Map<String, AnchoredEntry> getAnchoredEntries(String documentGUID, List<Entry> entries)
    {
        Map<String, AnchoredEntry> result = new HashMap<>();
        if (entries.isEmpty())
            return result;

        SimpleFilter filter = new SimpleFilter(FieldKey.fromParts("DocumentGUID"), documentGUID);
        filter.addInClause(FieldKey.fromParts("EntryHash"), entries.stream().map(Entry::entryHash).toList());
        new TableSelector(TargetedMSManager.getTableInfoSkylineAuditLogAnchorEntry(),
                TargetedMSManager.getTableInfoSkylineAuditLogAnchorEntry().getColumns("EntryHash", "AnchorId", "ParentEntryHash"), filter, null)
                .forEachMap(row -> result.put((String) row.get("EntryHash"),
                        new AnchoredEntry(((Number) row.get("AnchorId")).intValue(), (String) row.get("ParentEntryHash"))));
        return result;
    }

    private static Anchor insertAnchor(Container container, User user, AnchorRequest request, List<Entry> newEntries)
    {
        Map<String, Object> anchor = new HashMap<>();
        anchor.put("Container", container.getId());
        anchor.put("DocumentGUID", request.documentGUID().toString());
        // The entry this save's new entries chain from; for a save that added none, the recorded entry it returned to
        anchor.put("ParentEntryHash", newEntries.isEmpty() ? request.headEntryHash() : newEntries.getFirst().parentEntryHash());
        anchor.put("HeadEntryHash", request.headEntryHash());
        anchor.put("RootHash", request.rootHash());
        anchor.put("DocumentHash", request.documentHash());
        anchor.put("SkydHash", request.skydHash());
        anchor.put("FormatVersion", request.formatVersion());
        anchor.put("SkylineVersion", request.skylineVersion());
        anchor.put("ClientUserName", request.clientUserName());
        anchor.put("ClientTime", request.clientTime());
        anchor.put("ClientTimeZoneOffset", request.clientTimeZoneOffset());
        anchor = Table.insert(user, TargetedMSManager.getTableInfoSkylineAuditLogAnchor(), anchor);
        int anchorId = ((Number) anchor.get("RowId")).intValue();

        int orderNumber = 0;
        for (Entry entry : newEntries)
        {
            Map<String, Object> row = new HashMap<>();
            row.put("AnchorId", anchorId);
            row.put("OrderNumber", orderNumber++);
            row.put("DocumentGUID", request.documentGUID().toString());
            row.put("EntryHash", entry.entryHash());
            row.put("ParentEntryHash", entry.parentEntryHash());
            row.put("RecordingChange", entry.recordingChange() != null ? entry.recordingChange().name() : null);
            Table.insert(null, TargetedMSManager.getTableInfoSkylineAuditLogAnchorEntry(), row);
        }
        return toAnchor(new TableSelector(TargetedMSManager.getTableInfoSkylineAuditLogAnchor()).getMap(anchorId));
    }

    private static Anchor toAnchor(Map<String, Object> row)
    {
        return new Anchor(((Number) row.get("RowId")).intValue(), new GUID((String) row.get("DocumentGUID")),
                (String) row.get("HeadEntryHash"), (String) row.get("DocumentHash"), (String) row.get("SkydHash"),
                ((Number) row.get("CreatedBy")).intValue(), (Date) row.get("Created"));
    }

    private static void requireText(String name, @Nullable String value, int maxLength)
    {
        if (StringUtils.isBlank(value))
            throw new BadRequestException(name + " is required");
        optionalText(name, value, maxLength);
    }

    private static void optionalText(String name, @Nullable String value, int maxLength)
    {
        if (value != null && value.length() > maxLength)
            throw new BadRequestException(name + " is longer than " + maxLength + " characters");
    }
}

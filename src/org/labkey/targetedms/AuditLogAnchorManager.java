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
import org.labkey.targetedms.parser.skyaudit.SkylineAuditLogSecurityManager;

import java.util.ArrayList;
import java.util.Date;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

/**
 * Records Skyline audit log anchors: the server's witness that a document's audit log reached a given state
 * (21 CFR Part 11). The anchor tables are add-only, so the chain rules are enforced here before anything is written.
 */
public class AuditLogAnchorManager
{
    private static final int MAX_HASH_LENGTH = 100;
    private static final int MAX_TEXT_LENGTH = 100;

    public record Entry(@NotNull String entryHash, @Nullable String parentEntryHash) {}

    /**
     * One save of a document: the audit log entries it added, oldest first. A save after an undo can add no
     * entries; its head is then {@code parentEntryHash}, an entry already recorded.
     */
    public record AnchorRequest(
            @NotNull GUID documentGUID,
            @Nullable String parentEntryHash,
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
        public @Nullable String headEntryHash()
        {
            return entries.isEmpty() ? parentEntryHash : entries.getLast().entryHash();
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

    private static void validateRequest(AnchorRequest request)
    {
        requireText("rootHash", request.rootHash(), MAX_HASH_LENGTH);
        requireText("documentHash", request.documentHash(), MAX_HASH_LENGTH);
        requireText("formatVersion", request.formatVersion(), MAX_TEXT_LENGTH);
        requireText("skylineVersion", request.skylineVersion(), MAX_TEXT_LENGTH);
        requireText("clientUserName", request.clientUserName(), MAX_TEXT_LENGTH);
        optionalText("parentEntryHash", request.parentEntryHash(), MAX_HASH_LENGTH);
        optionalText("skydHash", request.skydHash(), MAX_HASH_LENGTH);

        if (request.headEntryHash() == null)
            throw new BadRequestException("No audit log entries to anchor");

        // Each entry must chain from the one before it, the first from the anchor's parent
        String expectedParent = request.parentEntryHash();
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

        Map<String, AnchoredEntry> existing = getAnchoredEntries(documentGUID, request.entries());
        if (existing.size() == request.entries().size())
            return recordReturnToRecordedEntries(container, user, request, existing);
        if (!existing.isEmpty())
            throw new BadRequestException("Some of these audit log entries are already recorded and some are not; send only the new entries");

        if (anchoredContainers.isEmpty())
        {
            if (request.parentEntryHash() != null)
                throw new BadRequestException("The first anchor for a document must start at the beginning of its audit log");
        }
        else
        {
            if (request.parentEntryHash() == null)
                throw new BadRequestException("This document's audit log is already recorded and cannot start over");
            if (getAnchoredEntries(documentGUID, List.of(new Entry(request.parentEntryHash(), null))).isEmpty())
                throw new BadRequestException("Audit log entry " + request.parentEntryHash() + " has not been recorded for this document");
        }

        return new AnchorReceipt(insertAnchor(container, user, request, request.entries()), false);
    }

    /**
     * Every entry in the request is already recorded (or it has none): either a retry of the latest save, or a save
     * whose log head returned to recorded entries (undo, or undo then redo). The latter records a new anchor for the
     * save without adding entries.
     */
    private static AnchorReceipt recordReturnToRecordedEntries(Container container, User user, AnchorRequest request,
                                                               Map<String, AnchoredEntry> existing)
    {
        if (request.entries().isEmpty()
                && getAnchoredEntries(request.documentGUID().toString(), List.of(new Entry(request.headEntryHash(), null))).isEmpty())
            throw new BadRequestException("Audit log entry " + request.headEntryHash() + " has not been recorded for this document");

        for (Entry entry : request.entries())
        {
            if (!StringUtils.equals(entry.parentEntryHash(), existing.get(entry.entryHash()).parentEntryHash()))
                throw new BadRequestException("Audit log entry " + entry.entryHash() + " was recorded with a different parent");
        }
        Anchor latest = getLatestAnchor(container, request.documentGUID());
        if (latest != null && isSameSave(latest, request))
            return new AnchorReceipt(latest, true);
        return new AnchorReceipt(insertAnchor(container, user, request, List.of()), false);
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
        anchor.put("ParentEntryHash", request.parentEntryHash());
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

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
import org.labkey.api.data.SqlExecutor;
import org.labkey.api.data.SqlSelector;
import org.labkey.api.data.Table;
import org.labkey.api.data.TableSelector;
import org.labkey.api.query.FieldKey;
import org.labkey.api.security.User;
import org.labkey.api.util.GUID;
import org.labkey.api.view.BadRequestException;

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

    /** One save's worth of new audit log entries, oldest first. */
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
        public @NotNull String headEntryHash()
        {
            return entries.getLast().entryHash();
        }
    }

    /**
     * What the server recorded. {@code alreadyAnchored} is true when the request repeated an anchor the server
     * already held (a client retry), in which case the original anchor's details are returned.
     */
    public record AnchorReceipt(int anchorId, @NotNull GUID documentGUID, @NotNull String headEntryHash,
                                int createdBy, @NotNull Date created, boolean alreadyAnchored) {}

    public static @NotNull AnchorReceipt anchor(@NotNull Container container, @NotNull User user, @NotNull AnchorRequest request)
    {
        validateRequest(request);

        DbScope scope = TargetedMSManager.getSchema().getScope();
        try (DbScope.Transaction transaction = scope.ensureTransaction())
        {
            // Serialize anchoring per document so the checks below and the inserts see a consistent chain
            new SqlExecutor(scope).execute(new SQLFragment("SELECT pg_advisory_xact_lock(hashtext(?))")
                    .add(request.documentGUID().toString()));

            AnchorReceipt receipt = checkChain(container, request);
            if (receipt == null)
                receipt = insertAnchor(container, user, request);
            transaction.commit();
            return receipt;
        }
    }

    private static void validateRequest(AnchorRequest request)
    {
        if (request.entries().isEmpty())
            throw new BadRequestException("No audit log entries to anchor");

        requireText("rootHash", request.rootHash(), MAX_HASH_LENGTH);
        requireText("documentHash", request.documentHash(), MAX_HASH_LENGTH);
        requireText("formatVersion", request.formatVersion(), MAX_TEXT_LENGTH);
        requireText("skylineVersion", request.skylineVersion(), MAX_TEXT_LENGTH);
        requireText("clientUserName", request.clientUserName(), MAX_TEXT_LENGTH);
        optionalText("parentEntryHash", request.parentEntryHash(), MAX_HASH_LENGTH);
        optionalText("skydHash", request.skydHash(), MAX_HASH_LENGTH);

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

    /**
     * @return the existing receipt when the request repeats an anchor already recorded, null when it is new and may be
     * inserted. Throws when the request does not attach to the chain the server holds.
     */
    private static @Nullable AnchorReceipt checkChain(Container container, AnchorRequest request)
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
        {
            for (Entry entry : request.entries())
            {
                if (!StringUtils.equals(entry.parentEntryHash(), existing.get(entry.entryHash()).parentEntryHash()))
                    throw new BadRequestException("Audit log entry " + entry.entryHash() + " was recorded with a different parent");
            }
            return getReceipt(existing.get(request.headEntryHash()).anchorId(), true);
        }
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
        return null;
    }

    private record AnchoredEntry(int anchorId, @Nullable String parentEntryHash) {}

    private static Map<String, AnchoredEntry> getAnchoredEntries(String documentGUID, List<Entry> entries)
    {
        SimpleFilter filter = new SimpleFilter(FieldKey.fromParts("DocumentGUID"), documentGUID);
        filter.addInClause(FieldKey.fromParts("EntryHash"), entries.stream().map(Entry::entryHash).toList());
        Map<String, AnchoredEntry> result = new HashMap<>();
        new TableSelector(TargetedMSManager.getTableInfoSkylineAuditLogAnchorEntry(),
                TargetedMSManager.getTableInfoSkylineAuditLogAnchorEntry().getColumns("EntryHash", "AnchorId", "ParentEntryHash"), filter, null)
                .forEachMap(row -> result.put((String) row.get("EntryHash"),
                        new AnchoredEntry(((Number) row.get("AnchorId")).intValue(), (String) row.get("ParentEntryHash"))));
        return result;
    }

    private static AnchorReceipt insertAnchor(Container container, User user, AnchorRequest request)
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
        for (Entry entry : request.entries())
        {
            Map<String, Object> row = new HashMap<>();
            row.put("AnchorId", anchorId);
            row.put("OrderNumber", orderNumber++);
            row.put("DocumentGUID", request.documentGUID().toString());
            row.put("EntryHash", entry.entryHash());
            row.put("ParentEntryHash", entry.parentEntryHash());
            Table.insert(null, TargetedMSManager.getTableInfoSkylineAuditLogAnchorEntry(), row);
        }
        return getReceipt(anchorId, false);
    }

    private static AnchorReceipt getReceipt(int anchorId, boolean alreadyAnchored)
    {
        Map<String, Object> row = new TableSelector(TargetedMSManager.getTableInfoSkylineAuditLogAnchor()).getMap(anchorId);
        return new AnchorReceipt(anchorId, new GUID((String) row.get("DocumentGUID")), (String) row.get("HeadEntryHash"),
                ((Number) row.get("CreatedBy")).intValue(), (Date) row.get("Created"), alreadyAnchored);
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

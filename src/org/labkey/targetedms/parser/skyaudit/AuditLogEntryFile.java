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
package org.labkey.targetedms.parser.skyaudit;

import org.jetbrains.annotations.NotNull;
import org.jetbrains.annotations.Nullable;
import org.labkey.api.data.SimpleFilter;
import org.labkey.api.data.Sort;
import org.labkey.api.data.TableSelector;
import org.labkey.api.query.FieldKey;
import org.labkey.targetedms.TargetedMSManager;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.Base64;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;

/** A file that a change to a Skyline document used, from a "file" element of the audit log. */
public class AuditLogEntryFile
{
    private Integer _fileId;
    private Integer _entryId;
    private int _orderNumber;
    private String _filePath;
    private String _storedName;
    private Long _fileSize;
    private String _sha256;
    private Integer _folderFileId;
    private final List<AuditLogEntryFile> _containedFiles = new ArrayList<>();

    /** @return the files of an audit log entry, without the ones in a folder that is one of them. The caller must check that the user may see the entry. */
    public static @NotNull List<AuditLogEntryFile> getFiles(int entryId)
    {
        List<AuditLogEntryFile> files = new ArrayList<>();
        Map<Integer, AuditLogEntryFile> filesById = new HashMap<>();
        for (AuditLogEntryFile file : new TableSelector(TargetedMSManager.getTableInfoSkylineAuditLogEntryFile(),
                new SimpleFilter(FieldKey.fromParts("EntryId"), entryId), new Sort("OrderNumber")).getArrayList(AuditLogEntryFile.class))
        {
            // A folder comes before the files in it
            filesById.put(file.getFileId(), file);
            if (file.getFolderFileId() == null)
                files.add(file);
            else
                filesById.get(file.getFolderFileId())._containedFiles.add(file);
        }
        return files;
    }

    void addContainedFile(AuditLogEntryFile file)
    {
        _containedFiles.add(file);
    }

    /** @return the files in a folder that a mass spectrometer wrote. Their paths are relative to the folder. */
    public @NotNull List<AuditLogEntryFile> getContainedFiles()
    {
        return Collections.unmodifiableList(_containedFiles);
    }

    /**
     * Adds the name and value of each attribute that the file has, as Skyline does, with a null character after each
     * one. XML cannot hold that character, so moving text from one attribute to another always changes the hash.
     * The files in a folder have a "name" and not a "path", so the hash also shows which files are in a folder.
     */
    void updateDigest(MessageDigest digest)
    {
        updateDigest(digest, "path");
        _containedFiles.forEach(file -> file.updateDigest(digest, "name"));
    }

    private void updateDigest(MessageDigest digest, String pathAttribute)
    {
        updateDigest(digest, pathAttribute, _filePath);
        updateDigest(digest, "stored_name", _storedName);
        updateDigest(digest, "size", _fileSize);
        updateDigest(digest, "sha256", _sha256);
    }

    private static void updateDigest(MessageDigest digest, String attribute, @Nullable Object value)
    {
        if (value != null)
            digest.update((attribute + '\0' + value + '\0').getBytes(StandardCharsets.UTF_8));
    }

    /** @return the hash the way that sha256sum and Skyline show it */
    public @Nullable String getSha256Hex()
    {
        return _sha256 == null ? null : HexFormat.of().formatHex(Base64.getDecoder().decode(_sha256));
    }

    public Integer getFileId()
    {
        return _fileId;
    }

    public void setFileId(Integer fileId)
    {
        _fileId = fileId;
    }

    public Integer getEntryId()
    {
        return _entryId;
    }

    public void setEntryId(Integer entryId)
    {
        _entryId = entryId;
    }

    public int getOrderNumber()
    {
        return _orderNumber;
    }

    public void setOrderNumber(int orderNumber)
    {
        _orderNumber = orderNumber;
    }

    public String getFilePath()
    {
        return _filePath;
    }

    public void setFilePath(String filePath)
    {
        _filePath = filePath;
    }

    /** @return the name of the copy in the AuditLogFiles folder, or null if Skyline did not keep the contents */
    public @Nullable String getStoredName()
    {
        return _storedName;
    }

    public void setStoredName(String storedName)
    {
        _storedName = storedName;
    }

    public @Nullable Long getFileSize()
    {
        return _fileSize;
    }

    public void setFileSize(Long fileSize)
    {
        _fileSize = fileSize;
    }

    public @Nullable String getSha256()
    {
        return _sha256;
    }

    public void setSha256(String sha256)
    {
        _sha256 = sha256;
    }

    /** @return the id of the folder that this file is in, or null if the audit log entry itself lists this file */
    public @Nullable Integer getFolderFileId()
    {
        return _folderFileId;
    }

    public void setFolderFileId(Integer folderFileId)
    {
        _folderFileId = folderFileId;
    }
}

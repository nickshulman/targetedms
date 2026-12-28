/*
 * Copyright (c) 2019-2026 LabKey Corporation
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

import org.jetbrains.annotations.Nullable;
import org.labkey.api.data.Container;
import org.labkey.api.data.SQLFragment;
import org.labkey.api.data.SimpleFilter;
import org.labkey.api.data.SqlSelector;
import org.labkey.api.data.Table;
import org.labkey.api.data.TableSelector;
import org.labkey.api.query.FieldKey;
import org.labkey.api.security.User;
import org.labkey.api.util.GUID;
import org.labkey.targetedms.TargetedMSManager;

import java.math.BigDecimal;
import java.math.BigInteger;
import java.math.RoundingMode;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.LocalDateTime;
import java.time.OffsetDateTime;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.time.format.DateTimeParseException;
import java.util.Base64;
import java.util.Date;
import java.util.HashMap;
import java.util.LinkedList;
import java.util.List;
import java.util.Objects;
import java.util.Map;

public class AuditLogEntry
{
    private final BigDecimal _documentFormatVersion;
    private Integer _entryId;
    private Long _versionId;
    private LocalDateTime _createTimestamp;
    private int _timezoneOffsetMinutes;
    private String _userName;
    private String _formatVersion;
    private String _reason;
    private String _extraInfo;
    /** The extra info as it is in the .skyl file, which the hash was calculated from */
    private String _extraInfoText;
    private String _mode;
    private String _entryHash;
    private String _parentEntryHash;
    protected GUID _documentGUID;

    byte[] _calculatedHashBytes;

    private static final String MODE_SMALL_MOLECULES = "m";
    private static final String MODE_MIXED = "x";
    private static final BigDecimal SEQUENTIAL_LOG_HASH_MIN_VERSION = new BigDecimal("20.21");
    private static final BigDecimal SHA256_LOG_HASH_MIN_VERSION = new BigDecimal("26.12");

    public AuditLogEntry()
    {
        this(null);
    }

    public AuditLogEntry(BigDecimal documentFormatVersion)
    {
        _documentFormatVersion = documentFormatVersion;
    }

    /**
     * Container-scoped retrieve. Returns the entry only if it is in the audit log of a Skyline run in the supplied container,
     * preventing callers from reading audit detail for documents in folders the user can't access. Only the last entry of
     * a run's log is linked to the run, so look for a run from this entry on. Documents can share an audit history.
     */
    public static AuditLogEntry retrieve(int pEntryId, Container container)
    {
        SQLFragment sql = new SQLFragment("WITH RECURSIVE later(EntryId, EntryHash, DocumentGUID) AS (")
                .append("SELECT e.EntryId, e.EntryHash, e.DocumentGUID FROM ")
                .append(TargetedMSManager.getTableInfoSkylineAuditLogEntry(), "e")
                .append(" WHERE e.EntryId = ? UNION SELECT n.EntryId, n.EntryHash, n.DocumentGUID FROM ").add(pEntryId)
                .append(TargetedMSManager.getTableInfoSkylineAuditLogEntry(), "n")
                .append(" JOIN later l ON n.ParentEntryHash = l.EntryHash AND n.DocumentGUID = l.DocumentGUID)")
                .append(" SELECT r.Id FROM later JOIN ")
                .append(TargetedMSManager.getTableInfoSkylineRunAuditLogEntry(), "re").append(" ON re.AuditLogEntryId = later.EntryId JOIN ")
                .append(TargetedMSManager.getTableInfoRuns(), "r").append(" ON r.Id = re.VersionId WHERE r.Container = ? AND r.Deleted = ?")
                .add(container.getId()).add(false);
        if (!new SqlSelector(TargetedMSManager.getSchema(), sql).exists())
            return null;

        TableSelector sel = new TableSelector(TargetedMSManager.getTableInfoSkylineAuditLog(), new SimpleFilter(FieldKey.fromParts("EntryId"), pEntryId), null);
        return sel.getArrayList(AuditLogEntry.class).stream().findFirst().orElse(null);
    }

    public AuditLogTree getTreeEntry(){
        if(_entryId != null)
            return new AuditLogTree(_entryId, _documentGUID, _entryHash, _parentEntryHash, _versionId);
        else
            return null;
    }

    final protected List<AuditLogMessage> _allInfoMessage = new LinkedList<>();

    /** The files as they are in the .skyl file. Use {@link AuditLogEntryFile#getFiles} for an entry from the database. */
    final List<AuditLogEntryFile> _files = new LinkedList<>();

    public List<AuditLogMessage> getAllInfoMessage()
    {
        return _allInfoMessage;
    }

    public Integer getEntryId()
    {
        return _entryId;
    }

    public void setEntryId(Integer entryId)
    {
        _entryId = entryId;
    }

    /** RunId is a synonym for VersionId */
    public Long getRunId()
    {
        return getVersionId();
    }

    public void setRunId(Long runId)
    {
        setVersionId(runId);
    }

    public Long getVersionId()
    {
        return _versionId;
    }

    public void setVersionId(Long versionId)
    {
        _versionId = versionId;
    }

    public GUID getDocumentGUID()
    {
        return _documentGUID;
    }

    public void setDocumentGUID(GUID documentGUID)
    {
        _documentGUID = documentGUID;
    }

    //--------------------- Timestamp access methods -------------------
    //this method is used by the log parser to set the date fields using string from XML file
    public void parseCreateTimestamp(String createTimestampStr) throws DateTimeParseException
    {
        OffsetDateTime odt = OffsetDateTime.parse(createTimestampStr);
        _createTimestamp = odt.toLocalDateTime();
        _timezoneOffsetMinutes = odt.getOffset().getTotalSeconds()/60;
    }

    //accessor for the app to get full timestamp with timezone info
    public OffsetDateTime getOffsetCreateTimestamp(){
        return OffsetDateTime.of(_createTimestamp, ZoneOffset.ofTotalSeconds(_timezoneOffsetMinutes * 60));
    }

    //getters and setters for the persistence layer. These map to the database fields.
    //Note that it stores local time, not UTC
    public void setCreateTimestamp(Date ts){
        _createTimestamp = LocalDateTime.ofInstant(ts.toInstant(), ZoneId.of("UTC"));
    }

    public void setTimezoneOffset(int offsetMinutes){
        _timezoneOffsetMinutes = offsetMinutes;
    }

    public Date getCreateTimestamp()
    {
        return Date.from(_createTimestamp.toInstant(ZoneOffset.UTC));
    }

    //returns timezone offset in minutes
    public int getTimezoneOffset(){
        return _timezoneOffsetMinutes;
    }

    public byte[] getTimestampHashingBytes(){
        OffsetDateTime odt =getOffsetCreateTimestamp();

        //calculate windows file time in UTC
        long fileTime = (odt.atZoneSameInstant(ZoneId.of("UTC")).toEpochSecond() + 11644473600L);
        //convert to a byte array
        byte[] timeBytes = BigInteger.valueOf(fileTime).toByteArray();
        //since toByteArray() is big-endian we need to reverse and pad it to 8 bytes to match the client implementation
        byte[] bytesToHash = {0, 0, 0, 0, 0, 0, 0, 0};
        for(int i = 0; i < timeBytes.length; i++)
            bytesToHash[i] = timeBytes[timeBytes.length - 1 - i];
        return bytesToHash;
    }

    public byte[] getTimezoneHashingBytes()
    {
        // Hours with all their digits, such as "5.75" for Nepal
        BigDecimal hours = BigDecimal.valueOf(_timezoneOffsetMinutes).divide(BigDecimal.valueOf(60), 15, RoundingMode.HALF_UP);
        return hours.stripTrailingZeros().toPlainString().getBytes(StandardCharsets.UTF_8);
    }

    //--------------------------------------------------------------------------------


    public String getUserName()
    {
        return _userName;
    }

    public String getFormatVersion()
    {
        return _formatVersion;
    }

    public String getReason()
    {
        return _reason;
    }

    public String getExtraInfo()
    {
        return _extraInfo;
    }

    /** @return the hash from the .skyl XML file */
    public String getEntryHash()
    {
        return _entryHash;
    }

    public String getParentEntryHash()
    {
        return _parentEntryHash;
    }

    public byte[] getHashBytes() {return _calculatedHashBytes;}

    /** @return the Panorama-calculated hash based on the audit entry */
    public String getHashString()
    {
        return new String(Base64.getEncoder().encode(_calculatedHashBytes), StandardCharsets.US_ASCII);
    }

    /**
     * @return the algorithm that Skyline uses for all the hashes of an audit log of the given format, including the root hash
     */
    public static MessageDigest createDigest(BigDecimal documentFormatVersion)
    {
        try
        {
            return MessageDigest.getInstance(documentFormatVersion.compareTo(SHA256_LOG_HASH_MIN_VERSION) >= 0 ? "SHA-256" : "SHA1");
        }
        catch (NoSuchAlgorithmException e)
        {
            throw new IllegalStateException("Couldn't find hash algorithm", e);
        }
    }

    /**
     * Skyline hashes every entry again when it saves an audit log in a format with other hashes, so the entries of one
     * document have different hashes before and after it is saved by Skyline 26.12.
     * @return true if this is the same change to the document as another entry whose hash was calculated differently
     */
    public boolean isRehashOf(AuditLogEntry other)
    {
        return getOffsetCreateTimestamp().isEqual(other.getOffsetCreateTimestamp()) &&
                Objects.equals(_userName, other._userName) &&
                Objects.equals(_formatVersion, other._formatVersion) &&
                _entryHash != null && other._entryHash != null && _entryHash.length() != other._entryHash.length();
    }

    /***
     * Verifies if entry hash is correct
     * @return Returns true if hash of this entry matches with calculated hash
     */
    public boolean verifyHash()
    {
        String calculatedHash = this.calculateHash();
        return calculatedHash.equals(_entryHash);
    }

    /***
    Calculates entry hash based on the entry data
    */
    public String calculateHash()
    {
        var utf8 = StandardCharsets.UTF_8;
        if (_documentFormatVersion == null)
        {
            throw new IllegalStateException("Can't calculate the hash without knowing the document format version");
        }

        MessageDigest digest = createDigest(_documentFormatVersion);
        digest.update(_userName.getBytes(utf8));
        if (_mode != null)
            digest.update(getModeHashingBytes());
        if (_extraInfoText != null)
            digest.update(_extraInfoText.getBytes(utf8));

        // The reason for the entry is after the undo-redo and summary messages
        int messageCount = 0;
        for (AuditLogMessage msg : _allInfoMessage)
        {
            digest.update(msg.getHashBytes(utf8));
            if (++messageCount == 2 && _reason != null)
                digest.update(_reason.getBytes(utf8));
        }

        _files.forEach(file -> file.updateDigest(digest));

        digest.update(_formatVersion.getBytes(utf8));
        digest.update(getTimestampHashingBytes());
        digest.update(getTimezoneHashingBytes());

        if (_parentEntryHash != null && _documentFormatVersion.compareTo(SEQUENTIAL_LOG_HASH_MIN_VERSION) >= 0)
        {
            digest.update(Base64.getDecoder().decode(_parentEntryHash));
        }

        _calculatedHashBytes = digest.digest();

        return new String(Base64.getEncoder().encode(_calculatedHashBytes), StandardCharsets.US_ASCII);
    }

    /** Skyline hashes the number of the document type as a two-byte character, unless the document is proteomic */
    private byte[] getModeHashingBytes()
    {
        return switch (_mode)
        {
            case MODE_SMALL_MOLECULES -> new byte[]{1, 0};
            case MODE_MIXED -> new byte[]{2, 0};
            default -> new byte[0];
        };
    }

    /***
     * Checks if the entry hash can be calculated.
     * @return true if all messages of this entry have expanded English text
     */
    public boolean canBeHashed(){
        for(AuditLogMessage msg : _allInfoMessage){
            if(msg.getEnText() == null)
                return false;
        }
        return true;
    }
    /***
     * Saves this entry into the database
     * @return this object
     */
    public AuditLogEntry persist(User user){
        Table.insert(null, TargetedMSManager.getTableInfoSkylineAuditLogEntry(), this);

        // save run audit log junction table entry
        if (getVersionId() != null)
        {
            insertRunAuditLogEntry(user, getVersionId());
        }

        for(AuditLogMessage msg : _allInfoMessage)
        {
            msg.setEntryId(_entryId);
            Table.insert(user, TargetedMSManager.getTableInfoSkylineAuditLogMessage(), msg);
        }

        int orderNumber = 0;
        for (AuditLogEntryFile file : _files)
        {
            int fileId = insertFile(user, file, orderNumber++, null);
            for (AuditLogEntryFile containedFile : file.getContainedFiles())
                insertFile(user, containedFile, orderNumber++, fileId);
        }
        return this;
    }

    private int insertFile(User user, AuditLogEntryFile file, int orderNumber, @Nullable Integer folderFileId)
    {
        file.setEntryId(_entryId);
        file.setOrderNumber(orderNumber);
        file.setFolderFileId(folderFileId);
        return Table.insert(user, TargetedMSManager.getTableInfoSkylineAuditLogEntryFile(), file).getFileId();
    }

    /**
     * Updates entry's versionId field in the database. It is the only field that can change,
     * the rest of the entry is immutable.
     * @param VersionId run id.
     * @return this
     */
    public AuditLogEntry insertRunAuditLogEntry(User user, Long VersionId){
        setVersionId(VersionId);

        Map<String, Object> runAuditLogMap = new HashMap<>();
        runAuditLogMap.put("VersionId", getVersionId());
        runAuditLogMap.put("AuditLogEntryId", getEntryId());
        Table.insert(user, TargetedMSManager.getTableInfoSkylineRunAuditLogEntry(), runAuditLogMap);

        return this;
    }

    @Override
    public String toString()
    {
        StringBuilder result = new StringBuilder("AuditLogEntry{" +
                "_versionId=" + _versionId +
                ", _createTimestamp=" + _createTimestamp +
                ", _userName='" + _userName + '\'' +
                ", _formatVersion='" + _formatVersion + '\'' +
                ", _reason='" + _reason + '\'' +
                ", _extraInfo='" + _extraInfo + '\'' +
                ", _entryHash='" + _entryHash + '\'' +
                ", _parentEntryHash='" + _parentEntryHash + '\'' +
                ", _documentGUID=" + _documentGUID +
                ", _allInfoMessage=");
        for(AuditLogMessage msg : _allInfoMessage)
        {
            result.append("\n\t");
            result.append(msg.toString());
        }

        return result.toString();
    }

    public void setUserName(String userName)
    {
        _userName = userName;
    }

    public void setFormatVersion(String formatVersion)
    {
        _formatVersion = formatVersion;
    }

    public void setReason(String reason)
    {
        _reason = reason;
    }

    public void setExtraInfo(String extraInfo)
    {
        _extraInfo = extraInfo;
    }

    void setExtraInfoText(String extraInfoText)
    {
        _extraInfoText = extraInfoText;
    }

    /** The "mode" attribute, which is "m" for small molecules, "x" for mixed and otherwise "p" or null */
    void setMode(String mode)
    {
        _mode = mode;
    }

    boolean hasSmallMolecules()
    {
        return MODE_SMALL_MOLECULES.equals(_mode) || MODE_MIXED.equals(_mode);
    }

    public void setEntryHash(String entryHash)
    {
        _entryHash = entryHash;
    }

    public void setParentEntryHash(String parentEntryHash)
    {
        _parentEntryHash = parentEntryHash;
    }
}

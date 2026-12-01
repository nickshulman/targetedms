/*
 * Copyright (c) 2012-2026 LabKey Corporation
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
package org.labkey.targetedms.parser;

import org.apache.logging.log4j.Logger;
import org.labkey.api.exp.api.DataType;
import org.labkey.api.settings.OptionalFeatureService;
import org.labkey.api.util.FileUtil;
import org.labkey.targetedms.TargetedMSModule;
import org.labkey.targetedms.parser.proto.ChromatogramGroupDataOuterClass;
import org.labkey.targetedms.parser.skyd.ChromGroupHeaderInfo;
import org.labkey.targetedms.parser.skyd.ChromTransition;
import org.proteowizard.skyline.algorithms.SkylineAlgorithms;

import java.io.File;
import java.io.IOException;
import java.io.RandomAccessFile;
import java.nio.channels.FileChannel;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Objects;

/**
 * Reads the .skyd binary file format, for chromatogram data, with Skyline's own reader
 * ({@link SkylineAlgorithms}), which knows every version of the format.
 */
public class SkylineBinaryParser
{
    private final File _file;
    private final boolean _deleteFileOnClose;
    private final Logger _log;
    private FileChannel _channel;
    private RandomAccessFile _randomAccessFile;

    private ChromGroupHeaderInfo[] _chromatograms;
    private ChromTransition[] _transitions;
    /** From skyd format 17; before it, {@link #_legacyTextIds} */
    private List<ChromatogramGroupId> _chromatogramGroupIds;
    private List<SkylineAlgorithms.LegacyTextId> _legacyTextIds;

    /** The oldest .skyd format there is */
    private static final int FORMAT_VERSION_TWO = 2;

    public static final DataType DATA_TYPE = new DataType("skyd");

    private CachedFile[] _cacheFiles;

    public SkylineBinaryParser(File file, Logger log) throws IOException
    {
        _log = log;

        if (OptionalFeatureService.get().isFeatureEnabled(TargetedMSModule.USE_TEMP_DIR_FOR_SKYD_IMPORT))
        {
            _deleteFileOnClose = true;
            _file = FileUtil.createTempFile(file.getName(), ".skyd");
            _file.deleteOnExit();
            _log.info("Copying SKYD to temp directory for import purposes");
            FileUtil.copyFile(file, _file);
            _log.info("Copying complete");
        }
        else
        {
            _file = file;
            _deleteFileOnClose = false;
        }
    }

    public ChromGroupHeaderInfo[] getChromatograms()
    {
        return _chromatograms;
    }

    public void close()
    {
        if (_channel != null)
        {
            try { _channel.close(); } catch (IOException ignored) {}
        }
        if (_randomAccessFile != null)
        {
            try { _randomAccessFile.close(); } catch (IOException ignored) {}
        }

        // TODO: We need to call garbage collection here to free the skyd file for possible deletion. When mapping a file
        // using a FileChannel there is a known Java issue on Windows that prevents the mapped file from being deleted,
        // http://bugs.java.com/bugdatabase/view_bug.do?bug_id=4715154 and http://bugs.java.com/bugdatabase/view_bug.do?bug_id=4469299
        System.gc();

        if (_deleteFileOnClose && _file != null)
        {
            if (!_file.delete())
            {
                _log.warn("Failed to delete temp copy of SKYD file: {}", _file.getAbsolutePath());
            }
            else
            {
                _log.info("Deleted temp copy of SKYD file");
            }
        }
    }

    public void parse() throws IOException
    {
        _randomAccessFile = new RandomAccessFile(_file, "r");
        _channel = _randomAccessFile.getChannel();
        try (var reader = new SkylineAlgorithms.SkydReader(_channel))
        {
            var info = reader.getInfo();
            if (info.format_version < FORMAT_VERSION_TWO) {
                _log.warn("Version {} is not supported for .skyd files. The earliest supported version is {}. Skipping chromatogram import.", info.format_version, FORMAT_VERSION_TWO);
                return;
            }
            int newestReadable = SkylineAlgorithms.getNewestReadableSkydVersion();
            if (info.version_required > newestReadable) {
                _log.warn("Version {} is not supported for .skyd files. The newest supported version is {}. Skipping chromatogram import.", info.version_required, newestReadable);
                return;
            }

            _cacheFiles = Arrays.stream(reader.getFiles(info.file_count)).map(CachedFile::new).toArray(CachedFile[]::new);
            byte[] groupIdsProto = reader.getGroupIdsProto();
            if (groupIdsProto != null)
            {
                _chromatogramGroupIds = ChromatogramGroupId.fromProtos(
                        ChromatogramGroupDataOuterClass.ChromatogramGroupIdsProto.parseFrom(groupIdsProto));
            }
            else
            {
                _legacyTextIds = new ArrayList<>(info.legacy_text_id_count);
                for (int i = 0; i < info.legacy_text_id_count; i++)
                {
                    _legacyTextIds.add(reader.getLegacyTextId(i));
                }
            }
            _log.debug("Starting to load chromatogram headers");
            _chromatograms = new ChromGroupHeaderInfo[info.group_count];
            reader.forEachGroupHeader(info.group_count, (i, header) -> _chromatograms[i] = new ChromGroupHeaderInfo(header));
            _transitions = new ChromTransition[info.transition_count];
            reader.forEachTransition(info.transition_count, (i, transition) -> _transitions[i] = new ChromTransition(transition));
            _log.debug("Done loading chromatogram headers");
        }
    }

    public static class CachedFile
    {
        private final String _filePath;
        private final String _sampleId;
        private final String _serialNumber;
        private final String _instrumentInfo;
        private final int _flags;

        // skyline_cached_file.flags
        private static final int SINGLE_MATCH_MZ = 0x02;

        public CachedFile(SkylineAlgorithms.CachedFileStruct file)
        {
            _filePath = Objects.toString(file.getFilePath(), "");
            _sampleId = file.getSampleId();
            _serialNumber = file.getSerialNumber();
            _instrumentInfo = file.getInstrumentInfo();
            _flags = file.flags;
        }

        public String getFilePath()
        {
            return _filePath;
        }

        public String getSampleId()
        {
            return _sampleId;
        }

        public String getSerialNumber()
        {
            return _serialNumber;
        }

        public String getInstrumentInfo()
        {
            return _instrumentInfo;
        }

        public boolean IsSingleMatchMz()
        {
            return 0 != (_flags & SINGLE_MATCH_MZ);
        }
    }

    final int getCacheFileSize()
    {
        return _cacheFiles != null ? _cacheFiles.length : 0;
    }

    /**
     * Returns the number of transitions from the Precursor in the Skyline document that have a matching
     * chromatogram in the ChromGroupHeaderInfo.
     */
    public int countTransitionMatches(ChromGroupHeaderInfo header, List<? extends GeneralTransition> transitions, double tolerance)
    {
        var numChromTransitions = header.getNumTransitions();
        ChromTransition[] chromTransitions = getTransitions(header);
        int matchCount = 0;
        for (GeneralTransition transition : transitions)
        {
            for (int i = 0; i < numChromTransitions; i++)
            {
                if (header.toSignedMz(transition.getMz()).compareTolerant(chromTransitions[i].getProduct(header), tolerance) == 0)
                {
                    matchCount++;
                    break;
                }
            }
        }
        return matchCount;
    }

    public ChromTransition[] getTransitions(ChromGroupHeaderInfo chromGroupHeaderInfo)
    {
        int start = chromGroupHeaderInfo.getStartTransitionIndex();
        return Arrays.copyOfRange(_transitions, start, start + chromGroupHeaderInfo.getNumTransitions());
    }

    public ChromatogramGroupId getTextId(ChromGroupHeaderInfo chromGroupHeaderInfo)
    {
        if (_chromatogramGroupIds != null)
        {
            int index = chromGroupHeaderInfo.getTextIdIndex();
            if (index < 0)
            {
                return null;
            }
            return _chromatogramGroupIds.get(index);
        }
        int index = chromGroupHeaderInfo.getTextIdIndex();
        if (index < 0)
        {
            return null;
        }
        var textId = _legacyTextIds.get(index);
        if (textId.isQcTrace())
        {
            return ChromatogramGroupId.forQcTraceName(textId.text());
        }
        Target target = Target.fromChromatogramTextId(textId.text());
        if (target == null)
        {
            return null;
        }
        return new ChromatogramGroupId(target, null);
    }

    public String getFilePath(ChromGroupHeaderInfo chromGroupHeaderInfo) {
        return _cacheFiles[chromGroupHeaderInfo.getFileIndex()].getFilePath();
    }
}

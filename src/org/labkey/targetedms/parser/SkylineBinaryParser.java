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
import org.proteowizard.skyline.algorithms.ChromatogramGroup;
import org.proteowizard.skyline.algorithms.SkydDataFile;
import org.proteowizard.skyline.algorithms.SkydFile;

import java.io.File;
import java.io.IOException;
import java.util.List;

/**
 * Reads the .skyd binary file, for chromatogram data, with Skyline's own reader ({@link SkydFile}),
 * which knows every version of the format.
 */
public class SkylineBinaryParser
{
    private final File _file;
    private final boolean _deleteFileOnClose;
    private final Logger _log;

    private SkydFile _skyd;

    public static final DataType DATA_TYPE = new DataType("skyd");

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

    /** In order of precursor m/z; null when the file could not be read */
    public List<ChromatogramGroup> getChromatograms()
    {
        return _skyd == null ? null : _skyd.getGroups();
    }

    /** The groups extracted for a precursor m/z, as Skyline finds them; empty when the file could not be read */
    public List<ChromatogramGroup> findChromatograms(SignedMz precursorMz, double tolerance)
    {
        return _skyd == null ? List.of() : _skyd.findGroups(precursorMz.getMz(), precursorMz.isNegative(), tolerance);
    }

    /** The data file a path in the document refers to; null when there is none */
    public SkydDataFile findDataFile(String filePath)
    {
        return _skyd == null ? null : _skyd.findDataFile(filePath);
    }

    public void close()
    {
        if (_skyd != null)
        {
            try { _skyd.close(); } catch (IOException ignored) {}
        }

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
        _log.debug("Starting to load chromatogram headers");
        try
        {
            _skyd = SkydFile.open(_file.toPath());
        }
        catch (SkydFile.UnsupportedVersionException e)
        {
            _log.warn("{}. Skipping chromatogram import.", e.getMessage());
            return;
        }
        _log.debug("Done loading chromatogram headers");
    }
}

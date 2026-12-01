/*
 * Copyright (c) 2017-2026 LabKey Corporation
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

import org.jetbrains.annotations.Nullable;
import org.proteowizard.skyline.algorithms.SkylineAlgorithms;

import java.util.List;
import java.util.stream.Collectors;

/**
 * The set of binary formats for the chromatogram data in a skyd file.
 * The ordinal values of these items are persisted in the
 * {@link PrecursorChromInfo#getChromatogramFormat()}.
 * Skyline's library ({@link SkylineAlgorithms}) decodes both.
 */
public enum ChromatogramBinaryFormat
{
    /**
     * Format that was exclusively used prior to skyd file format 12. All of the transitions in a ChromGroupHeader
     * info share one set of times.
     */
    Arrays(0),
    /**
     * Format which is sometimes used in skyd file format 12 and later when the transitions in a ChromGroupHeaderInfo
     * have separate sets of times. The binary format is a Google Protocol Buffer.
     */
    ChromatogramGroupData(SkylineAlgorithms.GROUP_RAW_CHROMATOGRAMS);

    /** The group header flags that select this format */
    private final int _flags;

    ChromatogramBinaryFormat(int flags)
    {
        _flags = flags;
    }

    /**
     * Decodes a group's chromatograms from their bytes as stored in the skyd file.
     * @param uncompressedSize null when not known, as for data stored before LabKey saved it
     * @param numTrans -1 for a group without transitions, which still has one chromatogram
     */
    public Chromatogram readChromatogram(byte[] compressedBytes, @Nullable Integer uncompressedSize, int numPoints, int numTrans,
                                         Chromatogram.SourceStatus status) throws SkylineAlgorithms.SkylineAlgorithmsException
    {
        List<TimeIntensities> transitionTimeIntensities = SkylineAlgorithms.decodeChromatograms(compressedBytes,
                        uncompressedSize, numPoints, numTrans == -1 ? 1 : numTrans, _flags).stream()
                .map(chromatogram -> new TimeIntensities(chromatogram.times(), chromatogram.intensities()))
                .collect(Collectors.toList());
        return new Chromatogram(transitionTimeIntensities, status);
    }
}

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
import org.proteowizard.skyline.algorithms.ChromatogramGroup;
import org.proteowizard.skyline.algorithms.SkylineAlgorithms;
import org.proteowizard.skyline.algorithms.StoredChromatograms;

/**
 * Whether the chromatograms of a group share one set of times, as LabKey stores it: the ordinal
 * values of these items are persisted in {@link PrecursorChromInfo#getChromatogramFormat()}.
 * Skyline's library decodes both.
 */
public enum ChromatogramBinaryFormat
{
    /** All of the chromatograms in a group share one set of times */
    Arrays,
    /** Each chromatogram in the group has its own times */
    ChromatogramGroupData;

    public static ChromatogramBinaryFormat of(ChromatogramGroup group)
    {
        return group.storedChromatograms().eachHasOwnTimes() ? ChromatogramGroupData : Arrays;
    }

    /**
     * Decodes a group's chromatograms from their bytes as stored in the skyd file, on one set of times as
     * Skyline interpolates them.
     * @param uncompressedSize null when not known, as for data stored before LabKey saved it
     * @param numTrans -1 for a group without transitions, which still has one chromatogram
     */
    public Chromatogram readChromatogram(byte[] compressedBytes, @Nullable Integer uncompressedSize, int numPoints, int numTrans,
                                         Chromatogram.SourceStatus status) throws SkylineAlgorithms.SkylineAlgorithmsException
    {
        StoredChromatograms stored = new StoredChromatograms(0, compressedBytes.length, uncompressedSize, numPoints,
                numTrans == -1 ? 1 : numTrans, this == ChromatogramGroupData);
        return new Chromatogram(stored.decodeInterpolated(compressedBytes), status);
    }
}

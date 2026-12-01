/*
 * Copyright (c) 2017-2026 LabKey Corporation
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package org.labkey.targetedms.parser.skyd;

import org.jetbrains.annotations.Nullable;
import org.labkey.targetedms.parser.ChromatogramBinaryFormat;
import org.labkey.targetedms.parser.SignedMz;
import org.proteowizard.skyline.algorithms.SkylineAlgorithms;

import java.util.EnumSet;

/**
 * Structure which describes a group of chromatograms, as Skyline's library reads it from a .skyd file
 * of any version.
 */
public class ChromGroupHeaderInfo
{
    // Skyline's value for an unknown start or end time
    private static final float UNKNOWN_TIME = -1;

    private final int textIdIndex;
    private final int startTransitionIndex;
    private final int numPoints;
    private final int compressedSize;
    private final EnumSet<FlagValues> flagValues;
    private final short fileIndex;
    private final short numTransitions;
    private final double precursor;
    private final long locationPoints;
    private final int uncompressedSize;
    private final float startTime;
    private final float endTime;

    public ChromGroupHeaderInfo(SkylineAlgorithms.GroupHeaderStruct header) throws SkylineAlgorithms.SkylineAlgorithmsException
    {
        textIdIndex = header.text_id_index;
        startTransitionIndex = header.start_transition_index;
        numPoints = header.num_points;
        compressedSize = header.compressed_size;
        flagValues = FlagValues.fromCurrentBits(Short.toUnsignedInt(header.flags));
        // The library gives a negative precursor m/z for negative polarity
        if (header.precursor < 0)
        {
            flagValues.add(FlagValues.polarity_negative);
        }
        fileIndex = header.file_index;
        numTransitions = header.num_transitions;
        precursor = header.precursor;
        locationPoints = header.location_points;
        // Files before format 11 do not store it, but their headers determine it
        Integer size = header.uncompressed_size >= 0 ? Integer.valueOf(header.uncompressed_size)
                : SkylineAlgorithms.getUncompressedSize(header.num_points, Short.toUnsignedInt(header.num_transitions),
                        Short.toUnsignedInt(header.flags));
        uncompressedSize = size == null ? -1 : size;
        // As Skyline does for new headers: a range that is not a range is unknown. Files before format 11
        // have 0 for both.
        boolean knownTimes = header.start_time >= 0 && header.start_time < header.end_time;
        startTime = knownTimes ? header.start_time : UNKNOWN_TIME;
        endTime = knownTimes ? header.end_time : UNKNOWN_TIME;
    }

    public int getFileIndex()
    {
        return Short.toUnsignedInt(fileIndex);
    }

    public EnumSet<FlagValues> getFlagValues() {
        return flagValues;
    }

    public short getFlagBits()
    {
        return (short) FlagValues.toLegacyBits(flagValues);
    }

    public enum FlagValues
    {
        has_mass_errors(0x01, 0x01),
        has_calculated_mzs (0, 0x02),
        extracted_base_peak (0x02, 0x04),
        has_ms1_scan_ids (0x04, 0x08),
        has_sim_scan_ids (0x08, 0x10),
        has_frag_scan_ids(0x10, 0x20),
        polarity_negative(0, 0x40),
        raw_chromatograms(0x20, 0x80),
        // Three bits for ion mobility info
        ion_mobility_type_1(0, 0x100),
        ion_mobility_type_2(0, 0x200),
        ion_mobility_type_3(0, 0x400),
        dda_acquisition_method(0x40, 0x800),
        extracted_qc_trace(0x80, 0x1000);

        private final int currentFlagValue;
        private final int legacyFlagValue;

        /**
         * @param currentFlagValue the value that the flag has in current (skyd format 18 or greater, Skyline 23_1) skyd files,
         *                         and in every header the library returns.
         * @param legacyFlagValue the value that the flag used to have in older skyd files, still stored in SampleFileChromInfo.Flags.
         */
        FlagValues(int currentFlagValue, int legacyFlagValue)
        {
            this.currentFlagValue = currentFlagValue;
            this.legacyFlagValue = legacyFlagValue;
        }

        public static EnumSet<FlagValues> fromLegacyBits(int bits)
        {
            EnumSet<FlagValues> enumSet = EnumSet.noneOf(FlagValues.class);
            for (FlagValues flag : FlagValues.values())
            {
                if (0 != (flag.legacyFlagValue & bits))
                {
                    enumSet.add(flag);
                }
            }
            return enumSet;
        }

        public static EnumSet<FlagValues> fromCurrentBits(int bits)
        {
            EnumSet<FlagValues> enumSet = EnumSet.noneOf(FlagValues.class);
            for (FlagValues flag : FlagValues.values()) {
                if (0 != (flag.currentFlagValue & bits)) {
                    enumSet.add(flag);
                }
            }
            return enumSet;
        }

        public static int toLegacyBits(EnumSet<FlagValues> flags) {
            int result = 0;
            for (FlagValues flag : flags) {
                result |= flag.legacyFlagValue;
            }
            return result;
        }
    }

    public int getTextIdIndex()
    {
        return textIdIndex;
    }

    public int getStartTransitionIndex()
    {
        return startTransitionIndex;
    }

    public int getNumPoints()
    {
        return numPoints;
    }

    public int getCompressedSize()
    {
        return compressedSize;
    }

    public short getNumTransitions()
    {
        return numTransitions;
    }

    public long getLocationPoints()
    {
        return locationPoints;
    }

    /**
     * The size of the data uncompressed; computed for skyd files before format 11, which did not store it.
     */
    @Nullable
    public Integer getUncompressedSize()
    {
        return uncompressedSize < 0 ? null : uncompressedSize;
    }

    @Nullable
    public Float getStartTime()
    {
        return startTime == UNKNOWN_TIME ? null : startTime;
    }

    @Nullable
    public Float getEndTime()
    {
        return endTime == UNKNOWN_TIME ? null : endTime;
    }

    public SignedMz getPrecursor() {
        return new SignedMz(Math.abs(precursor), isNegativePolarity());
    }

    public double getPrecursorMz() {
        return precursor;
    }

    public SignedMz toSignedMz(double mz) {
        return new SignedMz(Math.abs(mz), isNegativePolarity());
    }

    public boolean isNegativePolarity() {
        return flagValues.contains(FlagValues.polarity_negative);
    }

    public boolean excludesTime(double time) {
        if (getStartTime() == null || getEndTime() == null) {
            return false;
        }
        return startTime > time || endTime < time;
    }

    public ChromatogramBinaryFormat getChromatogramBinaryFormat() {
        return getFlagValues().contains(FlagValues.raw_chromatograms)
                ? ChromatogramBinaryFormat.ChromatogramGroupData : ChromatogramBinaryFormat.Arrays;
    }
}

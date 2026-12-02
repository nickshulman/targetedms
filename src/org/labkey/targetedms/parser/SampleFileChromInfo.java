/*
 * Copyright (c) 2019-2026 LabKey Corporation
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

package org.labkey.targetedms.parser;

import org.jetbrains.annotations.Nullable;
import org.labkey.api.data.Container;
import org.proteowizard.skyline.algorithms.ChromatogramGroup;

import java.util.Map;

/**
 * User: vsharma
 * Date: 4/16/12
 * Time: 3:39 PM
 */
public class SampleFileChromInfo extends AbstractChromInfo
{
    private Float _startTime;
    private Float _endTime;
    private String _textId;

    private String _title;
    private Integer _flags;

    // The values of Flags, which are the flags of the chromatogram group as .skyd files before format 18 stored them
    private static final int FLAG_EXTRACTED_BASE_PEAK = 0x04;
    private static final int FLAG_POLARITY_NEGATIVE = 0x40;
    private static final int FLAG_RAW_CHROMATOGRAMS = 0x80;
    private static final int FLAG_EXTRACTED_QC_TRACE = 0x1000;
    private static final Map<ChromatogramGroup.Flag, Integer> FLAG_VALUES = Map.of(
            ChromatogramGroup.Flag.HAS_MASS_ERRORS, 0x01,
            ChromatogramGroup.Flag.EXTRACTED_BASE_PEAK, FLAG_EXTRACTED_BASE_PEAK,
            ChromatogramGroup.Flag.HAS_MS1_SCAN_IDS, 0x08,
            ChromatogramGroup.Flag.HAS_SIM_SCAN_IDS, 0x10,
            ChromatogramGroup.Flag.HAS_FRAG_SCAN_IDS, 0x20,
            ChromatogramGroup.Flag.DDA_ACQUISITION_METHOD, 0x800,
            ChromatogramGroup.Flag.EXTRACTED_QC_TRACE, FLAG_EXTRACTED_QC_TRACE);

    /** The value of Flags for a group */
    public static int toStoredFlags(ChromatogramGroup group)
    {
        int flags = 0;
        for (ChromatogramGroup.Flag flag : group.flags())
        {
            flags |= FLAG_VALUES.get(flag);
        }
        if (group.negativePolarity())
        {
            flags |= FLAG_POLARITY_NEGATIVE;
        }
        if (group.storedChromatograms().eachHasOwnTimes())
        {
            flags |= FLAG_RAW_CHROMATOGRAMS;
        }
        return flags;
    }

    public SampleFileChromInfo()
    {
    }

    public SampleFileChromInfo(Container c)
    {
        super(c);
    }


    @Nullable
    @Override
    protected byte[] getChromatogram()
    {
        // We've never stored this type of chromatogram in the DB
        return null;
    }

    @Override
    public int getNumTransitions()
    {
        // We don't have transitions, and all chromatograms of this type should be of a format that doesn't need this
        return -1;
    }

    public Float getStartTime()
    {
        return _startTime;
    }

    public void setStartTime(Float startTime)
    {
        _startTime = startTime;
    }

    public Float getEndTime()
    {
        return _endTime;
    }

    public void setEndTime(Float endTime)
    {
        _endTime = endTime;
    }

    public String getTextId()
    {
        return _textId;
    }

    public void setTextId(String textId)
    {
        _textId = textId;
    }

    public String getTitle()
    {
        if (_title == null)
        {
            if (_textId != null)
            {
                _title = _textId;
            }
            else
            {
                // We didn't start capturing these flags at import time until 22.3
                if (_flags != null)
                {
                    if ((_flags & FLAG_EXTRACTED_BASE_PEAK) != 0)
                    {
                        _title = "Base Peak Chromatogram";
                    }
                    else if ((_flags & FLAG_EXTRACTED_QC_TRACE) != 0)
                    {
                        _title = "QC Trace";
                    }
                    else
                    {
                        _title = "Total Ion Chromatogram";
                    }
                }
                else
                {
                    _title = "Unknown trace";
                }
            }
        }
        return _title;
    }

    public void setFlags(Integer flags)
    {
        _flags = flags;
    }

    public Integer getFlags()
    {
        return _flags;
    }
}

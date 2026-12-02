/*
 * Copyright (c) 2012-2026 LabKey Corporation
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

import java.util.List;

/**
 * The chromatograms of a group on one set of times, as Skyline interpolates chromatograms whose points
 * have their own times (SkylineAlgorithms' StoredChromatograms.decodeInterpolated).
 */
public class Chromatogram
{
    private final List<org.proteowizard.skyline.algorithms.Chromatogram> _chromatograms;
    private final SourceStatus _status;

    public Chromatogram(List<org.proteowizard.skyline.algorithms.Chromatogram> chromatograms, SourceStatus status)
    {
        _chromatograms = chromatograms;
        _status = status;
    }

    public int getTransitionsCount()
    {
        return _chromatograms.size();
    }

    public enum SourceStatus
    {
        dbOnly("DB contains bytes, but not offset so impossible to retrieve directly from file"),
        diskOnly("DB does not contain bytes, but does have indices and data was retrieved successfully from file"),
        noSkydResolved("DB contains bytes and offset, but we can't resolve the SKYD path, perhaps because the S3 bucket is no longer configured"),
        skydMissing("DB contains bytes and offset, but we can't find the SKYD file that's referenced"),
        mismatch("Both DB-based and file-based bytes available, but they didn't match"),
        match("Both DB-based and file-based bytes available, and they match");

        private final String _description;

        SourceStatus(String description)
        {
            _description = description;
        }

        public String getDescription()
        {
            return _description;
        }
    }

    public SourceStatus getStatus()
    {
        return _status;
    }

    /** The times every chromatogram of the group shares */
    public float[] getTimes()
    {
        return _chromatograms.isEmpty() ? new float[0] : _chromatograms.getFirst().times();
    }

    /** A chromatogram's intensities at {@link #getTimes()} */
    public float[] getIntensities(int index)
    {
        return _chromatograms.get(index).intensities();
    }
}

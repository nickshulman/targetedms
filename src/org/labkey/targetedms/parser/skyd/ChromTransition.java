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

import org.labkey.targetedms.parser.SignedMz;
import org.proteowizard.skyline.algorithms.SkylineAlgorithms;

/**
 * One chromatogram of a group, as Skyline's library reads it from a .skyd file of any version.
 */
public class ChromTransition
{
    private final double _product;
    private final short _flagBits;
    private final short _optimizationStep;

    public ChromTransition(SkylineAlgorithms.TransitionStruct transition)
    {
        _product = transition.product;
        _flagBits = transition.flags;
        _optimizationStep = transition.optimization_step;
    }

    public SignedMz getProduct(ChromGroupHeaderInfo chromGroupHeaderInfo) {
        return new SignedMz(Math.abs(_product), chromGroupHeaderInfo.isNegativePolarity());
    }

    public int getOptimizationStep() {
        return _optimizationStep;
    }

    public boolean isMissingMassErrors() {
        return 0 != (_flagBits & 0x04);
    }

    public ChromSource getChromSource() {
        return ChromSource.values()[_flagBits & 0x03];
    }

    public enum ChromSource {
        unknown,
        ms1,
        fragment,
        sim
    }
}

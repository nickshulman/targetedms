/*
 * Copyright (c) 2017-2019 LabKey Corporation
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
package org.labkey.targetedms.calculations.quantification;

import org.proteowizard.skyline.algorithms.RegressionFit;
import org.proteowizard.skyline.algorithms.RegressionWeighting;
import org.proteowizard.skyline.algorithms.SkylineAlgorithms;

/**
 * A calibration curve fitted by Skyline's own code (SkylineAlgorithms), with how many points it was fitted to,
 * or why it could not be fitted. Values the curve does not have are 0.
 */
public class CalibrationCurve
{
    private final org.proteowizard.skyline.algorithms.CalibrationCurve _curve;
    private final int _pointCount;
    private final String _errorMessage;

    private CalibrationCurve(org.proteowizard.skyline.algorithms.CalibrationCurve curve, int pointCount, String errorMessage)
    {
        _curve = curve;
        _pointCount = pointCount;
        _errorMessage = errorMessage;
    }

    /**
     * The fit a document names, among those Panorama stores and draws; NONE for any other, which includes
     * bilinear and linear in log space until the CalibrationCurve table has their turning point.
     */
    public static RegressionFit parseRegressionFit(String name)
    {
        RegressionFit fit = RegressionFit.fromName(name);
        return fit == RegressionFit.LINEAR || fit == RegressionFit.LINEAR_THROUGH_ZERO || fit == RegressionFit.QUADRATIC
                ? fit : RegressionFit.NONE;
    }

    /** The weighting a document names; NONE for a name SkylineAlgorithms does not know */
    public static RegressionWeighting parseRegressionWeighting(String name)
    {
        RegressionWeighting weighting = RegressionWeighting.fromName(name);
        return weighting == null ? RegressionWeighting.NONE : weighting;
    }

    public static CalibrationCurve fit(RegressionFit fit, double[] x, double[] y, double[] weights)
    {
        if (fit != RegressionFit.NONE && x.length == 0)
        {
            return new CalibrationCurve(null, 0, "Unable to calculate curve, since there are no data points available");
        }
        try
        {
            org.proteowizard.skyline.algorithms.CalibrationCurve curve = fit.fit(x, y, weights);
            return new CalibrationCurve(curve, fit == RegressionFit.NONE ? 0 : x.length,
                    curve == null ? "Unable to calculate curve" : null);
        }
        catch (SkylineAlgorithms.SkylineAlgorithmsException e)
        {
            return new CalibrationCurve(null, x.length, e.getMessage());
        }
    }

    public static CalibrationCurve forNoExternalStandards()
    {
        return fit(RegressionFit.NONE, new double[0], new double[0], null);
    }

    private static double valueOrZero(double value)
    {
        return Double.isNaN(value) ? 0 : value;
    }

    public double getSlope()
    {
        return _curve == null ? 0 : valueOrZero(_curve.slope());
    }

    public double getIntercept()
    {
        return _curve == null ? 0 : valueOrZero(_curve.intercept());
    }

    public double getQuadraticCoefficient()
    {
        return _curve == null ? 0 : valueOrZero(_curve.quadraticCoefficient());
    }

    public int getPointCount()
    {
        return _pointCount;
    }

    public Double getRSquared()
    {
        return _curve == null || Double.isNaN(_curve.rSquared()) ? null : _curve.rSquared();
    }

    public String getErrorMessage()
    {
        return _errorMessage;
    }

    /** The response for a concentration; NaN when there is no curve */
    public Double getY(double x)
    {
        if (_curve == null)
        {
            return Double.NaN;
        }
        try
        {
            return _curve.getY(x);
        }
        catch (SkylineAlgorithms.SkylineAlgorithmsException e)
        {
            return Double.NaN;
        }
    }

    /** The concentration for a response; NaN where the curve has none */
    public Double getX(double y)
    {
        if (_curve == null)
        {
            return Double.NaN;
        }
        try
        {
            Double x = _curve.getX(y);
            return x == null ? Double.NaN : x;
        }
        catch (SkylineAlgorithms.SkylineAlgorithmsException e)
        {
            return Double.NaN;
        }
    }
}

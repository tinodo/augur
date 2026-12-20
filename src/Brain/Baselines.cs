namespace Augur.Brain;

public sealed record BaselineStats(
    int Windows,
    int WithData,
    double Median,
    double P95,
    double P99,
    double Max);

// The values a rule would have looked at: at every evaluation time of a
// stretch of history, the aggregate of the points in the window that ends
// then. The same values are used to measure what is normal and to replay a
// rule, so the two always agree with how the rule really evaluates.
public static class WindowSeries
{
    public static IReadOnlyList<double?> Values(
        IReadOnlyList<MetricPoint> points,
        string aggregation,
        TimeSpan window,
        TimeSpan frequency,
        DateTimeOffset start,
        DateTimeOffset end)
    {
        MetricPoint[] ordered = points
            .Where(point => point.Value is not null)
            .OrderBy(point => point.Time)
            .ToArray();
        var values = new List<double?>();
        for (DateTimeOffset at = start + window; at <= end; at += frequency)
        {
            DateTimeOffset from = at - window;
            int index = FirstAfter(ordered, from);
            var inside = new List<double>();
            for (; index < ordered.Length && ordered[index].Time <= at; index++)
            {
                inside.Add(ordered[index].Value!.Value);
            }

            values.Add(inside.Count == 0 ? null : Aggregate(inside, aggregation));
        }

        return values;
    }

    public static double Aggregate(
        IReadOnlyList<double> values,
        string aggregation)
    {
        return aggregation switch
        {
            "Minimum" => values.Min(),
            "Maximum" => values.Max(),
            "Average" => values.Average(),
            _ => values.Sum(),
        };
    }

    private static int FirstAfter(MetricPoint[] ordered, DateTimeOffset time)
    {
        int low = 0;
        int high = ordered.Length;
        while (low < high)
        {
            int middle = low + (high - low) / 2;
            if (ordered[middle].Time > time)
            {
                high = middle;
            }
            else
            {
                low = middle + 1;
            }
        }

        return low;
    }
}

// Measures what is normal for one resource from its own history, and turns a
// statistic and a factor the model chose into a level. The level is a number
// computed here, from measured values, and never one the model stated.
public static class Baselines
{
    // A level rests on at least this many windows that had data, which are
    // at least a fifth of all the windows of the stretch.
    public const int MinimumWindowsWithData = 48;

    public static BaselineStats Measure(IReadOnlyList<double?> windows)
    {
        double[] sorted = windows
            .Where(value => value is not null)
            .Select(value => value!.Value)
            .Order()
            .ToArray();
        return sorted.Length == 0
            ? new BaselineStats(windows.Count, 0, 0, 0, 0, 0)
            : new BaselineStats(
                windows.Count,
                sorted.Length,
                Percentile(sorted, 0.5),
                Percentile(sorted, 0.95),
                Percentile(sorted, 0.99),
                sorted[^1]);
    }

    public static bool IsEnough(BaselineStats stats)
    {
        return stats.WithData >= MinimumWindowsWithData
            && stats.WithData * 5 >= stats.Windows;
    }

    // Null when no usable level comes out: one that is zero or negative, one
    // past 100 percent, or one that a rule could never reach or could not
    // stay silent under. A metric that sat at zero all along has no normal to
    // measure, and a rule "above zero" on it would fire on any activity.
    public static decimal? Resolve(
        BaselineStats stats,
        string statistic,
        decimal factor,
        string comparison,
        string unit)
    {
        double basis = statistic switch
        {
            "median" => stats.Median,
            "p95" => stats.P95,
            "p99" => stats.P99,
            "max" => stats.Max,
            _ => double.NaN,
        };
        double level = basis * (double)factor;
        if (!double.IsFinite(level)
            || level <= 0
            || level > 1_000_000_000_000d)
        {
            return null;
        }

        decimal rounded = RoundSignificant((decimal)level, 4);
        return rounded > 0 && CanFire(unit, comparison, rounded)
            ? KnowledgeValidator.Normalize(rounded)
            : null;
    }

    // Whether a rule with this comparison and level can both fire and stay
    // silent. Values are never negative and a percentage never passes 100, so
    // "below zero" and "above 100 percent" never fire, and "at or above zero"
    // and "at or below 100 percent" always do.
    internal static bool CanFire(
        string unit,
        string comparison,
        decimal level)
    {
        if (level < 0)
        {
            return false;
        }

        if (!string.Equals(unit, "Percent", StringComparison.Ordinal))
        {
            return comparison switch
            {
                "GreaterThan" or "LessThanOrEqual" => true,
                "GreaterThanOrEqual" or "LessThan" => level > 0,
                _ => false,
            };
        }

        return comparison switch
        {
            "GreaterThan" or "LessThanOrEqual" => level < 100,
            "GreaterThanOrEqual" or "LessThan" => level is > 0 and <= 100,
            _ => false,
        };
    }

    internal static decimal RoundSignificant(decimal value, int digits)
    {
        if (value == 0)
        {
            return 0;
        }

        int magnitude = (int)Math.Floor(Math.Log10((double)Math.Abs(value)));
        int scale = digits - 1 - magnitude;
        if (scale >= 0)
        {
            return Math.Round(
                value,
                Math.Min(scale, 10),
                MidpointRounding.AwayFromZero);
        }

        decimal unit = (decimal)Math.Pow(10, -scale);
        return Math.Round(value / unit, 0, MidpointRounding.AwayFromZero)
            * unit;
    }

    internal static double Percentile(double[] sorted, double fraction)
    {
        if (sorted.Length == 1)
        {
            return sorted[0];
        }

        double position = fraction * (sorted.Length - 1);
        int lower = (int)Math.Floor(position);
        int upper = Math.Min(lower + 1, sorted.Length - 1);
        return sorted[lower]
            + (sorted[upper] - sorted[lower]) * (position - lower);
    }
}

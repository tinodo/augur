namespace Augur.Brain;

public sealed record BacktestResult(
    int Windows,
    int WithData,
    int Fired,
    bool Passed,
    string Reason);

// Replays the proposed rule over the last day of the resource's own metric
// history, so the owner sees how often it would have fired, and a rule that
// would be silent or constantly firing is never offered.
public sealed class Backtester(IArmReader arm, TimeProvider timeProvider)
{
    public static readonly TimeSpan History = TimeSpan.FromHours(24);

    private const int MinimumWindowsWithData = 6;
    private const int MaximumPoints = 500;

    private static readonly TimeSpan[] Grains =
    [
        TimeSpan.FromMinutes(1),
        TimeSpan.FromMinutes(5),
        TimeSpan.FromMinutes(15),
        TimeSpan.FromMinutes(30),
        TimeSpan.FromHours(1),
        TimeSpan.FromHours(6),
        TimeSpan.FromHours(12),
        TimeSpan.FromDays(1),
    ];

    public async Task<BacktestResult> RunAsync(
        string azureResourceId,
        KnowledgeSignal signal,
        TimeSpan smallestGrain,
        CancellationToken cancellationToken)
    {
        TimeSpan window = SignalCatalog.Duration(signal.WindowSize)!.Value;
        TimeSpan frequency =
            SignalCatalog.Duration(signal.EvaluationFrequency)!.Value;
        TimeSpan grain = Grains.FirstOrDefault(
            candidate => candidate >= smallestGrain
                && candidate <= window
                && History / candidate <= MaximumPoints,
            window);
        DateTimeOffset end = timeProvider.GetUtcNow();
        DateTimeOffset start = end - History;
        IReadOnlyList<MetricPoint> points = await arm.GetMetricAsync(
            azureResourceId,
            signal.Namespace,
            signal.Metric,
            signal.Aggregation,
            start,
            end,
            grain,
            cancellationToken);
        return Evaluate(points, signal, window, frequency, start, end);
    }

    public static BacktestResult Evaluate(
        IReadOnlyList<MetricPoint> points,
        KnowledgeSignal signal,
        TimeSpan window,
        TimeSpan frequency,
        DateTimeOffset start,
        DateTimeOffset end)
    {
        int windows = 0;
        int withData = 0;
        int fired = 0;
        for (DateTimeOffset at = start + window; at <= end; at += frequency)
        {
            windows++;
            double[] values = points
                .Where(point => point.Value is not null
                    && point.Time > at - window
                    && point.Time <= at)
                .Select(point => point.Value!.Value)
                .ToArray();
            if (values.Length == 0)
            {
                continue;
            }

            withData++;
            if (Compare(Aggregate(values, signal.Aggregation), signal))
            {
                fired++;
            }
        }

        int needed = Math.Min(windows, MinimumWindowsWithData);
        if (windows == 0 || withData < needed || withData == 0)
        {
            return new BacktestResult(
                windows,
                withData,
                fired,
                false,
                "not_enough_history");
        }

        if (fired * 4 > withData)
        {
            return new BacktestResult(
                windows,
                withData,
                fired,
                false,
                "would_fire_too_often");
        }

        return new BacktestResult(windows, withData, fired, true, "passed");
    }

    private static double Aggregate(double[] values, string aggregation)
    {
        return aggregation switch
        {
            "Minimum" => values.Min(),
            "Maximum" => values.Max(),
            "Average" => values.Average(),
            _ => values.Sum(),
        };
    }

    private static bool Compare(double value, KnowledgeSignal signal)
    {
        double threshold = (double)signal.Threshold;
        return signal.Operator switch
        {
            "GreaterThan" => value > threshold,
            "GreaterThanOrEqual" => value >= threshold,
            "LessThan" => value < threshold,
            _ => value <= threshold,
        };
    }
}

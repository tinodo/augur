namespace Augur.Brain;

public sealed record BacktestResult(
    int Windows,
    int WithData,
    int Fired,
    bool Passed,
    string Reason);

// Where a level came from, kept with the proposal so the person who approves
// it sees the basis next to the number: the form, the statistic and factor
// the model chose, what was measured and over how long, and how long the
// replay that was not used to choose it ran.
public sealed record SignalBasis(
    string Form,
    string Statistic,
    decimal Factor,
    string Unit,
    double TuningDays,
    double ReplayHours,
    BaselineStats? Stats);

public sealed record SignalAnalysis(
    KnowledgeSignal Signal,
    BacktestResult Test,
    SignalBasis Basis);

// Looks at the last two weeks of the resource's own metric history. For a
// level that is measured, the history is split in two: the older part says
// what is normal and the newer part, which did not shape the level, is where
// the rule is replayed, so the owner sees how often it would have fired. A
// rule that would fire in a quarter of the checks or more is never offered;
// one that would have stayed silent is, because a rare condition is what an
// alert is for. A level that has a meaning of its own is replayed over all of
// the history.
public sealed class Backtester(IArmReader arm, TimeProvider timeProvider)
{
    public static readonly TimeSpan History = TimeSpan.FromDays(14);

    // The newer part is a share of the history there is, between these.
    public static readonly TimeSpan MinimumReplay = TimeSpan.FromHours(6);
    public static readonly TimeSpan MaximumReplay = TimeSpan.FromDays(4);

    private const double ReplayShare = 0.3;
    private const int MinimumWindowsWithData = 6;
    private const int MaximumPoints = 5_000;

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

    public async Task<SignalAnalysis> AnalyzeAsync(
        string azureResourceId,
        KnowledgeSignal signal,
        CatalogEntry entry,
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
        return Analyze(
            points,
            signal,
            entry.Unit,
            window,
            frequency,
            start,
            end);
    }

    public static SignalAnalysis Analyze(
        IReadOnlyList<MetricPoint> points,
        KnowledgeSignal signal,
        string unit,
        TimeSpan window,
        TimeSpan frequency,
        DateTimeOffset start,
        DateTimeOffset end)
    {
        if (signal.Form != ThresholdForms.Baseline)
        {
            return new SignalAnalysis(
                signal,
                Evaluate(points, signal, window, frequency, start, end),
                new SignalBasis(
                    ThresholdForms.Fixed,
                    "none",
                    0,
                    unit,
                    0,
                    (end - start).TotalHours,
                    null));
        }

        // Only the history there is counts: a resource younger than the
        // whole stretch is measured on what it has.
        DateTimeOffset? first = points
            .Where(point => point.Value is not null)
            .Select(point => (DateTimeOffset?)point.Time)
            .Min();
        if (first is null)
        {
            return Unmeasured(signal, unit, 0, 0, "not_enough_history");
        }

        DateTimeOffset tuningStart = first.Value > start ? first.Value : start;
        TimeSpan replay = Clamp(
            (end - tuningStart) * ReplayShare,
            MinimumReplay,
            MaximumReplay);
        DateTimeOffset split = end - replay;
        BaselineStats stats = Baselines.Measure(
            WindowSeries.Values(
                points,
                signal.Aggregation,
                window,
                frequency,
                tuningStart,
                split));
        if (!Baselines.IsEnough(stats))
        {
            return Unmeasured(
                signal,
                unit,
                stats.Windows,
                stats.WithData,
                "not_enough_history");
        }

        decimal? level = Baselines.Resolve(
            stats,
            signal.Statistic,
            signal.Factor,
            signal.Operator,
            unit);
        if (level is null)
        {
            return Unmeasured(
                signal,
                unit,
                stats.Windows,
                stats.WithData,
                "no_usable_level");
        }

        KnowledgeSignal resolved = signal with { Threshold = level.Value };
        return new SignalAnalysis(
            resolved,
            Evaluate(
                points,
                resolved,
                window,
                frequency,
                split - window,
                end),
            new SignalBasis(
                ThresholdForms.Baseline,
                signal.Statistic,
                signal.Factor,
                unit,
                (split - tuningStart).TotalDays,
                replay.TotalHours,
                stats));
    }

    public static BacktestResult Evaluate(
        IReadOnlyList<MetricPoint> points,
        KnowledgeSignal signal,
        TimeSpan window,
        TimeSpan frequency,
        DateTimeOffset start,
        DateTimeOffset end)
    {
        IReadOnlyList<double?> values = WindowSeries.Values(
            points,
            signal.Aggregation,
            window,
            frequency,
            start,
            end);
        int windows = values.Count;
        int withData = 0;
        int fired = 0;
        foreach (double? value in values)
        {
            if (value is null)
            {
                continue;
            }

            withData++;
            if (Compare(value.Value, signal))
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

    private static SignalAnalysis Unmeasured(
        KnowledgeSignal signal,
        string unit,
        int windows,
        int withData,
        string reason)
    {
        return new SignalAnalysis(
            signal,
            new BacktestResult(windows, withData, 0, false, reason),
            new SignalBasis(
                ThresholdForms.Baseline,
                signal.Statistic,
                signal.Factor,
                unit,
                0,
                0,
                null));
    }

    private static TimeSpan Clamp(
        TimeSpan value,
        TimeSpan minimum,
        TimeSpan maximum)
    {
        return value < minimum
            ? minimum
            : value > maximum ? maximum : value;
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

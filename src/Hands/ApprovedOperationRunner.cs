using System.Text.RegularExpressions;
using Azure;
using Microsoft.Extensions.Logging;

namespace Augur.Hands;

public enum RunDisposition
{
    Ignored,
    AlreadyRecorded,
    Recorded,
}

// Runs one approved operation named by a queue message. The message is only
// a pointer: the request, the approval and the scope all come from the
// decision store that only the operator console can write, so a forged
// message can at most re-run something the owner already approved.
public sealed class ApprovedOperationRunner(
    HandsExecutionParser parser,
    HandsOperationService service,
    IExecutionRequestStore requests,
    IOutcomeLedger ledger,
    TimeProvider timeProvider,
    ILogger<ApprovedOperationRunner> logger)
{
    public static readonly TimeSpan ClaimLease = TimeSpan.FromMinutes(2);

    private static readonly Regex OperationIdPattern =
        new(
            "^operation-[0-9a-f]{32}$",
            RegexOptions.CultureInvariant);

    public async Task<RunDisposition> RunAsync(
        string message,
        CancellationToken cancellationToken)
    {
        string operationId = message.Trim();
        if (!OperationIdPattern.IsMatch(operationId))
        {
            logger.LogWarning(
                "Ignored a message that is not an operation id.");
            return RunDisposition.Ignored;
        }

        if (await ledger.HasOutcomeAsync(operationId, cancellationToken))
        {
            return RunDisposition.AlreadyRecorded;
        }

        ReadOnlyMemory<byte>? request = await requests.GetAsync(
            operationId,
            cancellationToken);
        if (request is null)
        {
            logger.LogWarning(
                "No approved request exists for operation {OperationId}.",
                operationId);
            return RunDisposition.Ignored;
        }

        DateTimeOffset now = timeProvider.GetUtcNow();
        if (await ledger.TryClaimAsync(
                operationId,
                now,
                ClaimLease,
                cancellationToken) == ClaimOutcome.InFlight)
        {
            throw new TransientExecutionException(
                "The operation is being executed by another attempt.");
        }

        ExecutionRequest? parsed = null;
        if (parser.TryParseRequest(
                request.Value,
                out ExecutionRequest? candidate,
                out _))
        {
            parsed = candidate;
        }

        string status;
        string reason;
        ExecutionResult result;
        try
        {
            result = await service.ExecuteAsync(
                request.Value,
                cancellationToken);
            status = StatusOf(result.Status);
            reason = result.Reason ?? string.Empty;
        }
        catch (RequestFailedException exception)
            when (IsRefusal(exception.Status))
        {
            // Azure has refused this request; retrying it unchanged cannot
            // help, so it is recorded and the owner can try again.
            result = new ExecutionResult(
                ExecutionStatus.Invalid,
                operationId,
                null,
                null);
            status = "failed";
            reason = "azure_" + exception.Status
                + (string.IsNullOrEmpty(exception.ErrorCode)
                    ? string.Empty
                    : "_" + exception.ErrorCode);
        }

        if (result.Status == ExecutionStatus.Disabled)
        {
            logger.LogWarning(
                "Execution is disabled; operation {OperationId} stays pending.",
                operationId);
            return RunDisposition.Ignored;
        }

        string? targetKey = parsed is null
            ? null
            : HandsOperationService.TargetKey(parsed.Operation);
        if (result.Status == ExecutionStatus.Applied
            && result.Details is { } details)
        {
            await ledger.WriteTargetStateAsync(
                new TargetState(
                    1,
                    "target_state",
                    details.TargetKey,
                    details.AzureResourceId,
                    details.AlertRuleName,
                    result.AlertRuleId,
                    details.PlanHash,
                    operationId,
                    details.CostMicrosUsd,
                    details.Removed ? "removed" : "active",
                    BlobOutcomeLedger.Format(now)),
                cancellationToken);
        }

        await ledger.WriteOutcomeAsync(
            new OutcomeRecord(
                1,
                "outcome",
                operationId,
                parsed?.Operation.Operation ?? "unknown",
                status,
                Sanitize(reason),
                result.AlertRuleId,
                targetKey,
                BlobOutcomeLedger.Format(timeProvider.GetUtcNow())),
            cancellationToken);
        logger.LogInformation(
            "Operation {OperationId} finished as {Status}.",
            operationId,
            status);
        return RunDisposition.Recorded;
    }

    private static bool IsRefusal(int status)
    {
        return status is >= 400 and < 500
            and not 408
            and not 429;
    }

    private static string StatusOf(ExecutionStatus status)
    {
        return status switch
        {
            ExecutionStatus.Applied => "applied",
            ExecutionStatus.AlreadyApplied => "applied",
            ExecutionStatus.Invalid => "invalid",
            _ => "denied",
        };
    }

    private static string Sanitize(string value)
    {
        string cleaned = Regex.Replace(
            value,
            "[^A-Za-z0-9 _.,:-]",
            string.Empty,
            RegexOptions.CultureInvariant);
        return cleaned.Length <= 120 ? cleaned : cleaned[..120];
    }
}

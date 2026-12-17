using Microsoft.Azure.Functions.Worker;
using Microsoft.Extensions.Logging;

namespace Augur.FlexProof;

public sealed class SyntheticInvocationFunction(
    ILogger<SyntheticInvocationFunction> logger)
{
    [Function("AugurFlexProof")]
    public void Run(
        [QueueTrigger(
            "flex-proof-invocations",
            Connection = "AzureWebJobsStorage")]
        string message)
    {
        ProofInvocation invocation = ProofInvocation.Parse(message);
        string proofCommit =
            Environment.GetEnvironmentVariable("PROOF_COMMIT") ?? "unset";
        string packageSha256 =
            Environment.GetEnvironmentVariable("PROOF_PACKAGE_SHA256") ??
            "unset";
        logger.LogInformation(
            "FlexProofInvoked Product={Product} InvocationId={InvocationId} " +
            "ProofCommit={ProofCommit} PackageSha256={PackageSha256} Probe=1",
            invocation.Product,
            invocation.InvocationId,
            proofCommit,
            packageSha256);
    }
}

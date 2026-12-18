using Xunit;

namespace Augur.FlexProof.Tests;

public sealed class ProofInvocationTests
{
    [Fact]
    public void ParseAcceptsBoundedSyntheticInvocation()
    {
        ProofInvocation invocation =
            ProofInvocation.Parse("augur|proof-run_001");

        Assert.Equal("augur", invocation.Product);
        Assert.Equal("proof-run_001", invocation.InvocationId);
    }

    [Theory]
    [InlineData("")]
    [InlineData("herald|proof-run-001")]
    [InlineData("augur|")]
    [InlineData("augur|proof run")]
    [InlineData("augur|proof|extra")]
    public void ParseRejectsInvalidInvocation(string value)
    {
        Assert.Throws<FormatException>(() => ProofInvocation.Parse(value));
    }

    [Fact]
    public void ParseRejectsOversizedInvocation()
    {
        string value = $"augur|{new string('a', 123)}";

        Assert.Throws<FormatException>(() => ProofInvocation.Parse(value));
    }
}

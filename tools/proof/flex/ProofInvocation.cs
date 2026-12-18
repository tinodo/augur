namespace Augur.FlexProof;

public sealed record ProofInvocation(string Product, string InvocationId)
{
    public const string ExpectedProduct = "augur";

    public static ProofInvocation Parse(string value)
    {
        if (string.IsNullOrWhiteSpace(value))
        {
            throw new FormatException("A synthetic proof invocation is required.");
        }

        if (value.Length > 128)
        {
            throw new FormatException("The synthetic proof invocation is too long.");
        }

        string[] parts = value.Split('|', StringSplitOptions.TrimEntries);
        if (parts.Length != 2
            || !string.Equals(
                parts[0],
                ExpectedProduct,
                StringComparison.Ordinal))
        {
            throw new FormatException("The synthetic proof invocation product is invalid.");
        }

        string invocationId = parts[1];
        if (invocationId.Length is 0 or > 96
            || invocationId.Any(character =>
                !char.IsAsciiLetterOrDigit(character)
                && character is not '-' and not '_'))
        {
            throw new FormatException("The synthetic proof invocation identifier is invalid.");
        }

        return new ProofInvocation(ExpectedProduct, invocationId);
    }
}

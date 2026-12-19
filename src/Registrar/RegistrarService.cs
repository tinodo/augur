namespace Augur.Registrar;

public sealed class RegistrarService(
    MonitoringCandidateParser parser,
    ReviewDraftFactory factory,
    IReviewDraftStore store)
{
    public async Task<RegistrarResult> RegisterAsync(
        string candidateJson,
        CancellationToken cancellationToken)
    {
        if (!parser.TryParse(
                candidateJson,
                out MonitoringCandidate? candidate)
            || candidate is null)
        {
            return RegistrarResult.Rejected;
        }

        ReviewDraft draft = factory.Create(candidate);
        ReviewDraft persisted = await store.StoreAsync(
            draft,
            cancellationToken);
        return RegistrarResult.Stored(persisted);
    }

    public Task<ReviewDraft?> GetAsync(
        string draftId,
        int version,
        CancellationToken cancellationToken)
    {
        return store.GetAsync(
            draftId,
            version,
            cancellationToken);
    }

    public Task<IReadOnlyList<StoredReviewDraft>> ListAsync(
        int maximum,
        CancellationToken cancellationToken)
    {
        return store.ListAsync(maximum, cancellationToken);
    }
}

public sealed record RegistrarResult(
    bool Accepted,
    ReviewDraft? Draft)
{
    public static RegistrarResult Rejected { get; } =
        new(false, null);

    public static RegistrarResult Stored(ReviewDraft draft)
    {
        return new RegistrarResult(true, draft);
    }
}

using System.Globalization;

namespace Augur.Registrar;

public sealed class ReviewDraftFactory
{
    public ReviewDraft Create(MonitoringCandidate candidate)
    {
        DateTimeOffset observedAt = DateTimeOffset.ParseExact(
            candidate.ObservedAt,
            "yyyy-MM-dd'T'HH:mm:ss'Z'",
            CultureInfo.InvariantCulture,
            DateTimeStyles.AssumeUniversal
                | DateTimeStyles.AdjustToUniversal);
        string expiresAt = observedAt
            .AddMinutes(15)
            .ToString(
                "yyyy-MM-dd'T'HH:mm:ss'Z'",
                CultureInfo.InvariantCulture);
        string identity = CanonicalJson.HashObject(
            new
            {
                candidate.ScopeId,
                candidate.Target.ResourceId,
                candidate.Target.Incarnation,
                candidate.ProposedOperation,
                candidate.IdempotencyKey,
            });
        string draftId = $"draft:{identity[..40]}";
        string cardId = $"draft-card-{identity[..32]}";
        string operationId = $"operation-draft-{identity[..32]}";
        string approvalId = $"approval-pending-{identity[..32]}";

        string[] limitations =
        [
            "requires_owner_review",
            "requires_provider_evidence",
            "no_provider_policy_assumed",
        ];
        var unsignedCard = new DraftCard(
            1,
            "card",
            cardId,
            1,
            "monitoring_review",
            candidate.ProposedOperation,
            [candidate.ProposedOperation == "upsert"
                ? "resource_change_event"
                : "resource_absence_event"],
            [
                new DraftCardDimension(
                    "target",
                    [candidate.Target.ResourceId]),
                new DraftCardDimension(
                    "source_kind",
                    [candidate.SourceEventType]),
            ],
            [candidate.EvidenceHash],
            limitations,
            $"event:{candidate.EvidenceHash[..40]}",
            string.Empty);
        string cardHash = CanonicalJson.HashObjectWithout(
            unsignedCard,
            "contentHash");
        DraftCard card = unsignedCard with
        {
            ContentHash = cardHash,
        };

        RuleOperation operation = candidate.ProposedOperation switch
        {
            "upsert" => new RuleOperation(
                1,
                "rule_operation",
                "upsert",
                operationId,
                1,
                candidate.ScopeId,
                candidate.Target,
                "model:owner-reviewed",
                $"{card.Id}:{card.Version}",
                "route:owner-review",
                [candidate.EvidenceHash],
                0,
                null,
                null,
                null,
                approvalId,
                candidate.ObservedAt,
                expiresAt,
                candidate.IdempotencyKey),
            _ => new RuleOperation(
                1,
                "rule_operation",
                "cleanup",
                operationId,
                1,
                candidate.ScopeId,
                candidate.Target,
                null,
                null,
                null,
                null,
                null,
                candidate.EvidenceHash,
                candidate.EvidenceHash,
                "verified_target_absence",
                approvalId,
                candidate.ObservedAt,
                expiresAt,
                candidate.IdempotencyKey),
        };

        var unsignedDraft = new ReviewDraft(
            1,
            "rule_operation_draft",
            draftId,
            1,
            "awaiting_approval",
            candidate.Id,
            candidate.EvidenceHash,
            operation,
            card,
            string.Empty);
        string draftHash = CanonicalJson.HashObjectWithout(
            unsignedDraft,
            "contentHash");
        return unsignedDraft with
        {
            ContentHash = draftHash,
        };
    }
}

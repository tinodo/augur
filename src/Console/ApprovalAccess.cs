using System.Globalization;

namespace Augur.OperatorConsole;

// The person who asked to approve, as far as the sign-in says. Groups come
// from the claims of a Microsoft Entra token and cover only the groups that
// are assigned to the console's enterprise application.
public sealed record ApproverIdentity(
    string ObjectId,
    string? Name,
    IReadOnlySet<string> Groups,
    bool GroupsOverflow)
{
    public Approver ToApprover()
    {
        return new Approver(ObjectId, Name);
    }
}

public sealed record Nomination(
    bool Allowed,
    string Message,
    string Policy,
    string? RouteKey,
    string? Team)
{
    public static Nomination Refuse(
        string message,
        string policy,
        string? routeKey,
        string? team)
    {
        return new Nomination(false, message, policy, routeKey, team);
    }
}

// Who is named to approve a change to a resource. Being named is one half of
// approving: the other half is that Azure lets the person do it.
public sealed class ApprovalNominations(AutopilotOptions options)
{
    public bool IsOperator(string? objectId)
    {
        return options.Configured && options.IsApprover(objectId);
    }

    // Whether the person is named on the route that covers the resource, by
    // object id or through a group. Only groups the console admits count, so
    // taking a group off the allowed list ends what it nominated at once,
    // even while Microsoft Entra still lists it in a person's claims.
    public bool IsNamed(RouteRecord route, ApproverIdentity who)
    {
        string id = who.ObjectId.ToLower(CultureInfo.InvariantCulture);
        return route.ApproverObjectIds.Contains(id)
            || (!who.GroupsOverflow
                && route.ApproverGroupIds.Any(
                    group => who.Groups.Contains(group)
                        && options.Destinations?.AdmitsGroup(group) == true));
    }

    // What a person may see of a proposal, a rule or a decision: operators
    // see everything, and a person named on the route that covers the
    // resource sees that route's items. Nobody else sees anything, so a team
    // never reads another team's resources.
    public bool Sees(
        RouteDocument document,
        string resourceId,
        ApproverIdentity? who)
    {
        if (who is null)
        {
            return false;
        }

        if (IsOperator(who.ObjectId))
        {
            return true;
        }

        (RouteRecord? route, _) = RouteResolver.Resolve(document, resourceId);
        return route is not null && IsNamed(route, who);
    }

    public Nomination Nominate(
        RouteDocument document,
        string resourceId,
        ApproverIdentity who)
    {
        bool isOperator = IsOperator(who.ObjectId);
        (RouteRecord? route, Declaration? declaration) =
            RouteResolver.Resolve(document, resourceId);
        if (route is null)
        {
            return isOperator
                ? new Nomination(
                    true,
                    string.Empty,
                    ApprovalPolicies.WriteAccess,
                    null,
                    null)
                : Nomination.Refuse(
                    "No team has declared this resource, so only an " +
                    "operator can approve it.",
                    ApprovalPolicies.WriteAccess,
                    null,
                    null);
        }

        string team = declaration?.Team ?? route.Name;
        if (isOperator)
        {
            return new Nomination(
                true,
                string.Empty,
                route.ApprovalPolicy,
                route.Key,
                team);
        }

        if (route.ApprovalPolicy == ApprovalPolicies.OperatorsOnly)
        {
            return Nomination.Refuse(
                $"Only operators approve for {route.Name}.",
                route.ApprovalPolicy,
                route.Key,
                team);
        }

        if (IsNamed(route, who))
        {
            return new Nomination(
                true,
                string.Empty,
                route.ApprovalPolicy,
                route.Key,
                team);
        }

        return Nomination.Refuse(
            who.GroupsOverflow && route.ApproverGroupIds.Count > 0
                ? "You are in too many groups for Microsoft Entra to " +
                    "list them, so Augur cannot tell whether you are in " +
                    $"an approver group of {route.Name}. Ask an operator " +
                    "to add you by name."
                : $"You are not named as an approver for {route.Name}.",
            route.ApprovalPolicy,
            route.Key,
            team);
    }
}

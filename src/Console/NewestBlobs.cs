namespace Augur.OperatorConsole;

// Keeps only the newest blobs while a long listing streams past, so a large
// archive never has to be held in memory and "newest" stays exact.
public sealed class NewestBlobs(int capacity)
{
    private static readonly Comparer<(DateTimeOffset Modified, string Name)> OldestFirst =
        Comparer<(DateTimeOffset Modified, string Name)>.Create(
            (left, right) =>
            {
                int byTime = left.Modified.CompareTo(right.Modified);
                return byTime != 0
                    ? byTime
                    : string.CompareOrdinal(right.Name, left.Name);
            });

    private readonly PriorityQueue<
        (DateTimeOffset Modified, string Name),
        (DateTimeOffset Modified, string Name)> queue = new(OldestFirst);

    public int Count => queue.Count;

    public void Add(string name, DateTimeOffset modified)
    {
        queue.Enqueue((modified, name), (modified, name));
        if (queue.Count > capacity)
        {
            queue.Dequeue();
        }
    }

    public (string Name, DateTimeOffset Modified)[] Newest()
    {
        return queue.UnorderedItems
            .Select(entry => entry.Element)
            .OrderByDescending(value => value.Modified)
            .ThenBy(value => value.Name, StringComparer.Ordinal)
            .Select(value => (value.Name, value.Modified))
            .ToArray();
    }
}

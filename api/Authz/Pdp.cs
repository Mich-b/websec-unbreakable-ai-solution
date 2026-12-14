using System.Text.Json;
using System.Text.RegularExpressions;
using OpenFga.Sdk.Client;
using OpenFga.Sdk.Client.Model;
using OpenFga.Sdk.Configuration;

namespace Unbreakable.Api.Authz;

/// <summary>
/// What the caller wants to do. The API (the Policy Enforcement Point) only names the action;
/// *who* may do it is decided exclusively by the PDP (OpenFGA). There are no authorization rules in API code.
/// </summary>
public enum MessageAction
{
    Read,       // GET /api/messages/{id}, inbox, search, export
    Delete,     // DELETE /api/messages/{id}
    ViewSent,   // GET /api/messages/sent (envelope only, no ciphertext)
}

public interface IPdp
{
    Task<bool> IsAllowedAsync(string userSub, MessageAction action, Guid messageId, CancellationToken ct);
    Task<Guid[]> AllowedMessagesAsync(string userSub, MessageAction action, CancellationToken ct);

    /// <summary>Policy Information: record the relationships of a new message (sender, recipient).</summary>
    Task RecordMessageAsync(Guid messageId, string senderSub, string recipientSub, CancellationToken ct);

    /// <summary>Remove the relationships of a deleted message.</summary>
    Task ForgetMessageAsync(Guid messageId, string senderSub, string recipientSub, CancellationToken ct);
}

public sealed record FgaSettings(string ApiUrl, string ApiToken, string StoreId, string ModelId);

/// <summary>
/// Thin PEP adapter over OpenFGA. It only translates verbs to relation names (the mapping from the
/// HTTP verb to a Check, as in the OpenFGA docs) and never decides anything itself.
/// </summary>
public sealed partial class OpenFgaPdp : IPdp, IDisposable
{
    // The verb -> relation mapping. The meaning of each relation lives in openfga/model.fga.
    private static readonly IReadOnlyDictionary<MessageAction, string> Relation = new Dictionary<MessageAction, string>
    {
        [MessageAction.Read] = "can_read",
        [MessageAction.Delete] = "can_delete",
        [MessageAction.ViewSent] = "can_view_sent",
    };

    private readonly OpenFgaClient _client;

    public OpenFgaPdp(FgaSettings s)
    {
        _client = new OpenFgaClient(new ClientConfiguration
        {
            ApiUrl = s.ApiUrl,
            StoreId = s.StoreId,
            AuthorizationModelId = s.ModelId,
            Credentials = new Credentials
            {
                Method = CredentialsMethod.ApiToken,
                Config = new CredentialsConfig { ApiToken = s.ApiToken },
            },
        });
    }

    public async Task<bool> IsAllowedAsync(string userSub, MessageAction action, Guid messageId, CancellationToken ct)
    {
        var res = await _client.Check(new ClientCheckRequest
        {
            User = FgaUser(userSub),
            Relation = Relation[action],
            Object = FgaMessage(messageId),
        }, cancellationToken: ct);
        return res.Allowed == true; // fail closed on null
    }

    public async Task<Guid[]> AllowedMessagesAsync(string userSub, MessageAction action, CancellationToken ct)
    {
        var res = await _client.ListObjects(new ClientListObjectsRequest
        {
            User = FgaUser(userSub),
            Relation = Relation[action],
            Type = "message",
        }, cancellationToken: ct);

        var ids = new List<Guid>(res.Objects.Count);
        foreach (var obj in res.Objects)
        {
            if (obj.StartsWith("message:", StringComparison.Ordinal) && Guid.TryParse(obj.AsSpan(8), out var id))
                ids.Add(id);
        }
        return ids.ToArray();
    }

    public Task RecordMessageAsync(Guid messageId, string senderSub, string recipientSub, CancellationToken ct) =>
        _client.Write(new ClientWriteRequest
        {
            Writes =
            [
                new ClientTupleKey { User = FgaUser(senderSub), Relation = "sender", Object = FgaMessage(messageId) },
                new ClientTupleKey { User = FgaUser(recipientSub), Relation = "recipient", Object = FgaMessage(messageId) },
            ],
        }, cancellationToken: ct);

    public Task ForgetMessageAsync(Guid messageId, string senderSub, string recipientSub, CancellationToken ct) =>
        _client.Write(new ClientWriteRequest
        {
            Deletes =
            [
                new ClientTupleKeyWithoutCondition { User = FgaUser(senderSub), Relation = "sender", Object = FgaMessage(messageId) },
                new ClientTupleKeyWithoutCondition { User = FgaUser(recipientSub), Relation = "recipient", Object = FgaMessage(messageId) },
            ],
        }, cancellationToken: ct);

    private static string FgaUser(string sub)
    {
        // Defence in depth: an OIDC subject must never be able to inject FGA syntax (':', '#', spaces).
        if (!SubjectPattern().IsMatch(sub)) throw new ArgumentException("Invalid subject identifier.", nameof(sub));
        return "user:" + sub;
    }

    private static string FgaMessage(Guid id) => "message:" + id.ToString("D");

    [GeneratedRegex("^[A-Za-z0-9-]{1,64}$")]
    private static partial Regex SubjectPattern();

    public void Dispose() => _client.Dispose();

    /// <summary>Reads store and model id produced by the one-shot bootstrap container.</summary>
    public static FgaSettings LoadSettings(IConfiguration cfg)
    {
        var apiUrl = cfg["Fga:ApiUrl"] ?? throw new InvalidOperationException("Fga:ApiUrl missing");
        var token = cfg["Fga:ApiToken"] ?? throw new InvalidOperationException("Fga:ApiToken missing");
        var file = cfg["Fga:ConfigFile"] ?? "/run/fga/fga.json";
        using var doc = JsonDocument.Parse(File.ReadAllText(file));
        var storeId = doc.RootElement.GetProperty("storeId").GetString()!;
        var modelId = doc.RootElement.GetProperty("modelId").GetString()!;
        return new FgaSettings(apiUrl, token, storeId, modelId);
    }
}

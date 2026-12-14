using System.Security.Claims;
using System.Text.RegularExpressions;
using Microsoft.EntityFrameworkCore;
using Unbreakable.Api.Authz;
using Unbreakable.Api.Data;

namespace Unbreakable.Api.Endpoints;

public sealed record SendMessageRequest(string? Recipient, int LineNumber, string? Ciphertext, string? Mac);

public sealed record MessageDto(Guid Id, string Sender, string Recipient, int LineNumber, string Ciphertext, string Mac, DateTimeOffset CreatedAt);

public sealed record EnvelopeDto(Guid Id, string Recipient, int LineNumber, DateTimeOffset CreatedAt);

public static partial class Messages
{
    // Input validation (ASVS V2 / V1): allow-lists only.
    [GeneratedRegex("^[a-z0-9._-]{3,64}$")] private static partial Regex UsernamePattern();
    [GeneratedRegex("^[A-Z0-9_]{1,200}$")] private static partial Regex CiphertextPattern();
    [GeneratedRegex("^[0-9a-f]{64}$")] private static partial Regex MacPattern();

    public static void Map(WebApplication app)
    {
        var api = app.MapGroup("/api").RequireAuthorization().RequireRateLimiting("per-user");

        api.MapGet("/me", Me);
        api.MapGet("/users/{username}", LookupUser);

        var msgs = api.MapGroup("/messages");
        msgs.MapPost("/", Send).RequireRateLimiting("send");
        msgs.MapGet("/", Inbox);
        msgs.MapGet("/sent", Sent);
        msgs.MapGet("/search", Search);
        msgs.MapGet("/export", Export);
        msgs.MapGet("/{id:guid}", Get);
        msgs.MapDelete("/{id:guid}", Delete);
    }

    /// <summary>The caller's stable identity: the `sub` claim of the validated access token.</summary>
    private static string Sub(ClaimsPrincipal user) =>
        user.FindFirstValue("sub") ?? throw new InvalidOperationException("Token without sub passed validation");

    /// <summary>Registers (or refreshes) the caller in the user directory so others can address messages to them.</summary>
    private static async Task<IResult> Me(ClaimsPrincipal user, AppDb db, CancellationToken ct)
    {
        var sub = Sub(user);
        var username = user.FindFirstValue("preferred_username")?.ToLowerInvariant() ?? "";
        if (!UsernamePattern().IsMatch(username))
            return Results.Problem("Username does not meet the allowed pattern.", statusCode: 400);

        // Parameterised upsert (no string concatenation -> no SQL injection).
        await db.Database.ExecuteSqlInterpolatedAsync(
            $"INSERT INTO users (sub, username, created_at) VALUES ({sub}, {username}, now()) ON CONFLICT (sub) DO UPDATE SET username = EXCLUDED.username",
            ct);
        return Results.Ok(new { sub, username });
    }

    /// <summary>Exact-match lookup only (no listing of all users) to limit user enumeration.</summary>
    private static async Task<IResult> LookupUser(string username, AppDb db, CancellationToken ct)
    {
        username = username.ToLowerInvariant();
        if (!UsernamePattern().IsMatch(username)) return Results.NotFound();
        var exists = await db.Users.AnyAsync(u => u.Username == username, ct);
        return exists ? Results.Ok(new { username }) : Results.NotFound();
    }

    private static async Task<IResult> Send(SendMessageRequest req, ClaimsPrincipal user, AppDb db, IPdp pdp,
        ILoggerFactory lf, CancellationToken ct)
    {
        var log = lf.CreateLogger("Audit");
        var recipientName = req.Recipient?.ToLowerInvariant() ?? "";
        if (!UsernamePattern().IsMatch(recipientName) || req.LineNumber is < 1 or > 100_000
            || req.Ciphertext is null || !CiphertextPattern().IsMatch(req.Ciphertext)
            || req.Mac is null || !MacPattern().IsMatch(req.Mac))
            return Results.ValidationProblem(new Dictionary<string, string[]>
            {
                ["message"] = ["Expected recipient (username), lineNumber 1-100000, ciphertext [A-Z0-9_]{1,200} and an HMAC-SHA256 hex tag."],
            });

        var senderSub = Sub(user);
        var recipient = await db.Users.AsNoTracking().FirstOrDefaultAsync(u => u.Username == recipientName, ct);
        if (recipient is null) return Results.Problem("Unknown recipient.", statusCode: 404);

        var msg = new Message
        {
            Id = Guid.NewGuid(),
            SenderSub = senderSub,
            RecipientSub = recipient.Sub,
            LineNumber = req.LineNumber,
            Ciphertext = req.Ciphertext,
            Mac = req.Mac,
            CreatedAt = DateTimeOffset.UtcNow,
        };
        // One-time pad: register the line for this conversation (both directions) in the insert-only table, atomically
        // with the message. A second use - also in a reply, from another browser, or after a delete - is refused.
        var (pairLo, pairHi) = string.CompareOrdinal(senderSub, recipient.Sub) <= 0
            ? (senderSub, recipient.Sub) : (recipient.Sub, senderSub);
        try
        {
            await using var tx = await db.Database.BeginTransactionAsync(ct);
            await db.Database.ExecuteSqlInterpolatedAsync(
                $"INSERT INTO used_lines (pair_lo, pair_hi, line_number) VALUES ({pairLo}, {pairHi}, {req.LineNumber})", ct);
            db.Messages.Add(msg);
            await db.SaveChangesAsync(ct);
            await tx.CommitAsync(ct);
        }
        catch (Exception ex) when (ex is Npgsql.PostgresException { SqlState: "23505" }
                                   || ex.InnerException is Npgsql.PostgresException { SqlState: "23505" })
        {
            log.LogWarning("AUDIT line_reuse_rejected sender={Sender} line={Line}", senderSub, req.LineNumber);
            return Results.Problem("This codebook line was already used in this conversation. Use a new line.", statusCode: 409);
        }

        try
        {
            // Policy information for the PDP: who sent it, who receives it.
            await pdp.RecordMessageAsync(msg.Id, senderSub, recipient.Sub, ct);
        }
        catch (Exception ex)
        {
            // Compensate: a message without relationships would be unreachable anyway (fail closed), but do not keep orphans.
            db.Messages.Remove(msg);
            await db.SaveChangesAsync(CancellationToken.None);
            log.LogError(ex, "AUDIT message_create_failed sender={Sender}", senderSub);
            return Results.Problem("Authorization service unavailable.", statusCode: 503);
        }

        log.LogInformation("AUDIT message_created id={Id} sender={Sender} recipient={Recipient} line={Line}",
            msg.Id, senderSub, recipient.Sub, msg.LineNumber);
        return Results.Created($"/api/messages/{msg.Id}", new { id = msg.Id });
    }

    /// <summary>Inbox: the PDP decides which messages the caller may read (ListObjects); the DB only supplies data.</summary>
    private static async Task<IResult> Inbox(ClaimsPrincipal user, AppDb db, IPdp pdp, CancellationToken ct)
    {
        var allowed = await pdp.AllowedMessagesAsync(Sub(user), MessageAction.Read, ct);
        return Results.Ok(await Project(db.Messages.Where(m => allowed.Contains(m.Id)), db, ct));
    }

    /// <summary>Sent items: envelope only (recipient, line number, time) - the PDP decides which.</summary>
    private static async Task<IResult> Sent(ClaimsPrincipal user, AppDb db, IPdp pdp, CancellationToken ct)
    {
        var allowed = await pdp.AllowedMessagesAsync(Sub(user), MessageAction.ViewSent, ct);
        var rows = await (from m in db.Messages.AsNoTracking()
                          where allowed.Contains(m.Id)
                          join r in db.Users on m.RecipientSub equals r.Sub
                          orderby m.CreatedAt descending
                          select new EnvelopeDto(m.Id, r.Username, m.LineNumber, m.CreatedAt)).ToListAsync(ct);
        return Results.Ok(rows);
    }

    /// <summary>Search on metadata only (sender, period). The server cannot search content: it only has ciphertext.</summary>
    private static async Task<IResult> Search(ClaimsPrincipal user, AppDb db, IPdp pdp, string? from,
        DateTimeOffset? since, DateTimeOffset? until, CancellationToken ct)
    {
        var allowed = await pdp.AllowedMessagesAsync(Sub(user), MessageAction.Read, ct);
        var q = db.Messages.Where(m => allowed.Contains(m.Id));
        if (!string.IsNullOrEmpty(from))
        {
            from = from.ToLowerInvariant();
            if (!UsernamePattern().IsMatch(from)) return Results.Ok(Array.Empty<MessageDto>());
            q = q.Where(m => db.Users.Any(u => u.Sub == m.SenderSub && u.Username == from));
        }
        if (since is not null) q = q.Where(m => m.CreatedAt >= since);
        if (until is not null) q = q.Where(m => m.CreatedAt <= until);
        return Results.Ok(await Project(q, db, ct));
    }

    /// <summary>Export of everything the caller may read, as a JSON download (still ciphertext + MAC only).</summary>
    private static async Task<IResult> Export(ClaimsPrincipal user, AppDb db, IPdp pdp, ILoggerFactory lf, CancellationToken ct)
    {
        var sub = Sub(user);
        var allowed = await pdp.AllowedMessagesAsync(sub, MessageAction.Read, ct);
        var rows = await Project(db.Messages.Where(m => allowed.Contains(m.Id)), db, ct);
        lf.CreateLogger("Audit").LogInformation("AUDIT export user={User} count={Count}", sub, rows.Count);
        return Results.Json(new { exportedAt = DateTimeOffset.UtcNow, messages = rows },
            contentType: "application/json", statusCode: 200)
            .WithHeader("Content-Disposition", "attachment; filename=\"unbreakable-export.json\"");
    }

    private static async Task<IResult> Get(Guid id, ClaimsPrincipal user, AppDb db, IPdp pdp, ILoggerFactory lf, CancellationToken ct)
    {
        var sub = Sub(user);
        if (!await pdp.IsAllowedAsync(sub, MessageAction.Read, id, ct))
        {
            lf.CreateLogger("Audit").LogWarning("AUDIT authz_denied action=read user={User} message={Id}", sub, id);
            return Results.NotFound(); // 404 instead of 403: do not reveal that the message exists
        }
        var rows = await Project(db.Messages.Where(m => m.Id == id), db, ct);
        return rows.Count == 1 ? Results.Ok(rows[0]) : Results.NotFound();
    }

    private static async Task<IResult> Delete(Guid id, ClaimsPrincipal user, AppDb db, IPdp pdp, ILoggerFactory lf, CancellationToken ct)
    {
        var log = lf.CreateLogger("Audit");
        var sub = Sub(user);
        if (!await pdp.IsAllowedAsync(sub, MessageAction.Delete, id, ct))
        {
            log.LogWarning("AUDIT authz_denied action=delete user={User} message={Id}", sub, id);
            return Results.NotFound();
        }
        var msg = await db.Messages.FirstOrDefaultAsync(m => m.Id == id, ct);
        if (msg is null) return Results.NotFound();

        // Revoke first (fail closed), then remove the data.
        await pdp.ForgetMessageAsync(msg.Id, msg.SenderSub, msg.RecipientSub, ct);
        db.Messages.Remove(msg);
        await db.SaveChangesAsync(ct);
        log.LogInformation("AUDIT message_deleted id={Id} user={User}", id, sub);
        return Results.NoContent();
    }

    private static Task<List<MessageDto>> Project(IQueryable<Message> q, AppDb db, CancellationToken ct) =>
        (from m in q.AsNoTracking()
         join s in db.Users on m.SenderSub equals s.Sub
         join r in db.Users on m.RecipientSub equals r.Sub
         orderby m.CreatedAt descending
         select new MessageDto(m.Id, s.Username, r.Username, m.LineNumber, m.Ciphertext, m.Mac, m.CreatedAt))
        .ToListAsync(ct);

    private static IResult WithHeader(this IResult result, string name, string value) => new HeaderResult(result, name, value);

    private sealed class HeaderResult(IResult inner, string name, string value) : IResult
    {
        public Task ExecuteAsync(HttpContext ctx)
        {
            ctx.Response.Headers[name] = value;
            return inner.ExecuteAsync(ctx);
        }
    }
}

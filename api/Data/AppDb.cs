using Microsoft.EntityFrameworkCore;

namespace Unbreakable.Api.Data;

/// <summary>A user as known to the API: only the stable OIDC subject and the display username.</summary>
public sealed class AppUser
{
    public string Sub { get; set; } = "";
    public string Username { get; set; } = "";
    public DateTimeOffset CreatedAt { get; set; }
}

/// <summary>
/// A message as stored by the server. The server only ever sees ciphertext (mod-37 one-time pad),
/// the codebook line number and an HMAC-SHA256 tag. Plaintext and keys never reach the backend.
/// </summary>
public sealed class Message
{
    public Guid Id { get; set; }
    public string SenderSub { get; set; } = "";
    public string RecipientSub { get; set; } = "";
    public int LineNumber { get; set; }
    public string Ciphertext { get; set; } = "";
    public string Mac { get; set; } = "";
    public DateTimeOffset CreatedAt { get; set; }
}

public sealed class AppDb(DbContextOptions<AppDb> options) : DbContext(options)
{
    public DbSet<AppUser> Users => Set<AppUser>();
    public DbSet<Message> Messages => Set<Message>();

    protected override void OnModelCreating(ModelBuilder b)
    {
        // The schema itself is created by postgres/init (the API's DB role has no DDL rights).
        b.Entity<AppUser>(e =>
        {
            e.ToTable("users");
            e.HasKey(x => x.Sub);
            e.Property(x => x.Sub).HasColumnName("sub");
            e.Property(x => x.Username).HasColumnName("username");
            e.Property(x => x.CreatedAt).HasColumnName("created_at");
        });
        b.Entity<Message>(e =>
        {
            e.ToTable("messages");
            e.HasKey(x => x.Id);
            e.Property(x => x.Id).HasColumnName("id");
            e.Property(x => x.SenderSub).HasColumnName("sender_sub");
            e.Property(x => x.RecipientSub).HasColumnName("recipient_sub");
            e.Property(x => x.LineNumber).HasColumnName("line_number");
            e.Property(x => x.Ciphertext).HasColumnName("ciphertext");
            e.Property(x => x.Mac).HasColumnName("mac");
            e.Property(x => x.CreatedAt).HasColumnName("created_at");
        });
    }
}

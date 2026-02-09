using Assignment1.Models;
using Microsoft.EntityFrameworkCore;

namespace Assignment1.Data
{
    public class ApplicationDbContext : DbContext
    {
        public ApplicationDbContext(DbContextOptions<ApplicationDbContext> options)
            : base(options)
        {
        }

        public DbSet<User> Users { get; set; }
        public DbSet<PasswordHistory> PasswordHistories { get; set; }
        public DbSet<LoginAudit> LoginAudits { get; set; }
        public DbSet<UserSession> UserSessions { get; set; }
        public DbSet<PasswordResetToken> PasswordResetTokens { get; set; }

        protected override void OnModelCreating(ModelBuilder modelBuilder)
        {
            base.OnModelCreating(modelBuilder);

            // User Configuration
            modelBuilder.Entity<User>(entity =>
            {
                entity.HasKey(e => e.UserId);
                entity.HasIndex(e => e.Email).IsUnique();
                entity.Property(e => e.RegistrationDate).HasDefaultValueSql("GETUTCDATE()");
                entity.Property(e => e.LastLoginDate).IsRequired(false);
                entity.Property(e => e.LockoutEndTime).IsRequired(false);
            });

            // PasswordHistory Configuration
            modelBuilder.Entity<PasswordHistory>(entity =>
            {
                entity.HasKey(e => e.PasswordHistoryId);
                entity.HasOne(e => e.User)
                    .WithMany(u => u.PasswordHistories)
                    .HasForeignKey(e => e.UserId)
                    .OnDelete(DeleteBehavior.Cascade);
            });

            // LoginAudit Configuration
            modelBuilder.Entity<LoginAudit>(entity =>
            {
                entity.HasKey(e => e.LoginAuditId);
                entity.HasOne(e => e.User)
                    .WithMany(u => u.LoginAudits)
                    .HasForeignKey(e => e.UserId)
                    .OnDelete(DeleteBehavior.Cascade);
                entity.HasIndex(e => new { e.UserId, e.ActivityDate }).IsDescending(false, true);
            });

            // UserSession Configuration
            modelBuilder.Entity<UserSession>(entity =>
            {
                entity.HasKey(e => e.SessionId);
                entity.HasOne(e => e.User)
                    .WithMany(u => u.Sessions)
                    .HasForeignKey(e => e.UserId)
                    .OnDelete(DeleteBehavior.Cascade);
                entity.HasIndex(e => e.SessionToken).IsUnique();
            });

            // PasswordResetToken Configuration
            modelBuilder.Entity<PasswordResetToken>(entity =>
            {
                entity.HasKey(e => e.ResetTokenId);
                entity.HasOne(e => e.User)
                    .WithMany()
                    .HasForeignKey(e => e.UserId)
                    .OnDelete(DeleteBehavior.Cascade);
                entity.HasIndex(e => e.Token).IsUnique();
                entity.HasIndex(e => new { e.UserId, e.IsUsed, e.ExpiryDate });
            });
        }
    }
}

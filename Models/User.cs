using System.ComponentModel.DataAnnotations;
using System.ComponentModel.DataAnnotations.Schema;

namespace Assignment1.Models
{
    public class User
    {
        [Key]
        public int UserId { get; set; }

        [Required(ErrorMessage = "First Name is required")]
        [StringLength(100)]
        public string FirstName { get; set; } = string.Empty;

        [Required(ErrorMessage = "Last Name is required")]
        [StringLength(100)]
        public string LastName { get; set; } = string.Empty;

        [Required(ErrorMessage = "Gender is required")]
        [StringLength(10)]
        public string Gender { get; set; } = string.Empty;

        [Required(ErrorMessage = "NRIC is required")]
        [StringLength(500)]
        public string EncryptedNRIC { get; set; } = string.Empty; // Stored encrypted

        [Required(ErrorMessage = "Email address is required")]
        [EmailAddress(ErrorMessage = "Invalid email format")]
        [StringLength(255)]
        public string Email { get; set; } = string.Empty;

        [Required(ErrorMessage = "Password is required")]
        [StringLength(255)]
        public string PasswordHash { get; set; } = string.Empty;

        [Required(ErrorMessage = "Date of Birth is required")]
        public DateTime DateOfBirth { get; set; }

        [StringLength(500)]
        public string? ResumeFilePath { get; set; }

        [Column(TypeName = "nvarchar(max)")]
        public string? WhoAmI { get; set; } // Allows special characters, sanitized

        public DateTime RegistrationDate { get; set; } = DateTime.UtcNow;

        public bool IsLocked { get; set; } = false;

        public DateTime? LockoutEndTime { get; set; }

        public int FailedLoginAttempts { get; set; } = 0;

        public DateTime? LastLoginDate { get; set; }

        public bool IsEmailConfirmed { get; set; } = false;

        public string? PhoneNumber { get; set; }

        public bool TwoFactorEnabled { get; set; } = false;

        public string? TwoFactorSecret { get; set; }

        // Password history - store hashes of last 2 passwords
        public virtual ICollection<PasswordHistory>? PasswordHistories { get; set; }

        // Login audits
        public virtual ICollection<LoginAudit>? LoginAudits { get; set; }

        // Sessions
        public virtual ICollection<UserSession>? Sessions { get; set; }
    }
}

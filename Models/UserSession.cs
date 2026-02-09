using System.ComponentModel.DataAnnotations;
using System.ComponentModel.DataAnnotations.Schema;

namespace Assignment1.Models
{
    public class UserSession
    {
        [Key]
        public int SessionId { get; set; }

        [Required]
        public int UserId { get; set; }

        [Required]
        [StringLength(500)]
        public string SessionToken { get; set; } = string.Empty;

        [Required]
        [StringLength(100)]
        public string IpAddress { get; set; } = string.Empty;

        [StringLength(500)]
        public string? UserAgent { get; set; }

        [Required]
        public DateTime CreatedAt { get; set; } = DateTime.UtcNow;

        [Required]
        public DateTime ExpiresAt { get; set; }

        public DateTime? LoggedOutAt { get; set; }

        public bool IsActive { get; set; } = true;

        [StringLength(50)]
        public string? DeviceIdentifier { get; set; }

        [ForeignKey("UserId")]
        public virtual User? User { get; set; }
    }
}

using System.ComponentModel.DataAnnotations;
using System.ComponentModel.DataAnnotations.Schema;

namespace Assignment1.Models
{
    public class LoginAudit
    {
        [Key]
        public int LoginAuditId { get; set; }

        [Required]
        public int UserId { get; set; }

        [Required]
        [StringLength(255)]
        public string Activity { get; set; } = string.Empty;

        [Required]
        [StringLength(50)]
        public string ActivityType { get; set; } = string.Empty; // "LOGIN", "LOGOUT", "FAILED_LOGIN", "PASSWORD_CHANGE", etc.

        [Required]
        [StringLength(100)]
        public string IpAddress { get; set; } = string.Empty;

        [StringLength(500)]
        public string? UserAgent { get; set; }

        [Required]
        public DateTime ActivityDate { get; set; } = DateTime.UtcNow;

        [StringLength(50)]
        public string? DeviceName { get; set; }

        [ForeignKey("UserId")]
        public virtual User? User { get; set; }
    }
}

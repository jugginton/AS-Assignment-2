using System.ComponentModel.DataAnnotations;
using System.ComponentModel.DataAnnotations.Schema;

namespace Assignment1.Models
{
    public class PasswordHistory
    {
        [Key]
        public int PasswordHistoryId { get; set; }

        [Required]
        public int UserId { get; set; }

        [Required]
        [StringLength(255)]
        public string PasswordHash { get; set; } = string.Empty;

        [Required]
        public DateTime ChangedDate { get; set; } = DateTime.UtcNow;

        public DateTime? LastChangedDate { get; set; }

        [ForeignKey("UserId")]
        public virtual User? User { get; set; }
    }
}

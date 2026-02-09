using Assignment1.Data;
using Assignment1.Models;
using Microsoft.EntityFrameworkCore;

namespace Assignment1.Services
{
    public interface IAuditService
    {
        Task LogActivityAsync(int userId, string activity, string activityType, string ipAddress, string? userAgent, string? deviceName);
        Task<List<LoginAudit>> GetUserAuditLogsAsync(int userId, int days = 30);
    }

    public class AuditService : IAuditService
    {
        private readonly ApplicationDbContext _context;

        public AuditService(ApplicationDbContext context)
        {
            _context = context;
        }

        public async Task LogActivityAsync(int userId, string activity, string activityType, string ipAddress, string? userAgent, string? deviceName)
        {
            try
            {
                // Verify user exists before logging
                var userExists = await _context.Users.AnyAsync(u => u.UserId == userId);
                if (!userExists)
                {
                    return; // Skip logging if user doesn't exist
                }

                var auditLog = new LoginAudit
                {
                    UserId = userId,
                    Activity = activity,
                    ActivityType = activityType,
                    IpAddress = ipAddress,
                    UserAgent = userAgent,
                    ActivityDate = DateTime.UtcNow,
                    DeviceName = deviceName
                };

                _context.LoginAudits.Add(auditLog);
                await _context.SaveChangesAsync();
            }
            catch (Exception ex)
            {
                // Log error but don't throw - audit logging should not break the application
                System.Diagnostics.Debug.WriteLine($"Audit logging error: {ex.Message}");
            }
        }

        public async Task<List<LoginAudit>> GetUserAuditLogsAsync(int userId, int days = 30)
        {
            try
            {
                var fromDate = DateTime.UtcNow.AddDays(-days);
                return await _context.LoginAudits
                    .Where(l => l.UserId == userId && l.ActivityDate >= fromDate)
                    .OrderByDescending(l => l.ActivityDate)
                    .ToListAsync();
            }
            catch (Exception ex)
            {
                System.Diagnostics.Debug.WriteLine($"Error retrieving audit logs: {ex.Message}");
                return new List<LoginAudit>();
            }
        }
    }
}

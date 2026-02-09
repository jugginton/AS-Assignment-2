using Assignment1.Data;
using Assignment1.Models;
using Microsoft.EntityFrameworkCore;
using System.Security.Cryptography;
using System.Text;

namespace Assignment1.Services
{
    public interface ISessionService
    {
        Task<string> CreateSessionAsync(int userId, string ipAddress, string userAgent, string? deviceIdentifier);
        Task<bool> ValidateSessionAsync(string sessionToken);
        Task<UserSession?> GetSessionAsync(string sessionToken);
        Task LogoutAsync(string sessionToken);
        Task LogoutAllSessionsAsync(int userId);
        Task LogoutOtherSessionsAsync(int userId, string currentSessionToken);
        Task CleanupExpiredSessionsAsync();
        Task<List<UserSession>> GetActiveSessionsForUserAsync(int userId);
        Task<(bool HasMultipleLogins, int ActiveSessionCount, List<UserSession> OtherSessions)> DetectMultipleLoginsAsync(int userId, string currentDeviceIdentifier);
        Task<bool> IsDeviceAlreadyLoggedInAsync(int userId, string deviceIdentifier);
        string GetDeviceDisplayName(string userAgent);
        string GetBrowserName(string userAgent);
        string GetOperatingSystem(string userAgent);
    }

    public class SessionService : ISessionService
    {
        private readonly ApplicationDbContext _context;
        private readonly IConfiguration _configuration;
        private readonly ILogger<SessionService> _logger;

        public SessionService(
            ApplicationDbContext context,
            IConfiguration configuration,
            ILogger<SessionService> logger)
        {
            _context = context;
            _configuration = configuration;
            _logger = logger;
        }

        private int GetSessionTimeoutMinutes()
        {
            return _configuration.GetValue<int>("Security:SessionTimeout", 30);
        }

        public async Task<string> CreateSessionAsync(int userId, string ipAddress, string userAgent, string? deviceIdentifier)
        {
            var sessionToken = GenerateSessionToken();
            var sessionTimeout = GetSessionTimeoutMinutes();
            var expiresAt = DateTime.UtcNow.AddMinutes(sessionTimeout);

            var session = new UserSession
            {
                UserId = userId,
                SessionToken = sessionToken,
                IpAddress = ipAddress,
                UserAgent = userAgent,
                CreatedAt = DateTime.UtcNow,
                ExpiresAt = expiresAt,
                IsActive = true,
                DeviceIdentifier = deviceIdentifier
            };

            _context.UserSessions.Add(session);
            await _context.SaveChangesAsync();

            _logger.LogInformation($"Session created for user {userId} from IP {ipAddress}, expires in {sessionTimeout} minutes");

            return sessionToken;
        }

        public async Task<bool> ValidateSessionAsync(string sessionToken)
        {
            // Use AsNoTracking to avoid tracking conflicts
            var session = await _context.UserSessions
                .AsNoTracking()
                .FirstOrDefaultAsync(s => s.SessionToken == sessionToken && s.IsActive);

            if (session == null || !session.IsActive)
            {
                _logger.LogWarning($"Session validation failed: Session not found or inactive for token: {sessionToken?.Substring(0, 10)}...");
                return false;
            }

            if (session.ExpiresAt < DateTime.UtcNow)
            {
                _logger.LogInformation($"Session expired for user {session.UserId}");
                
                // Mark as expired
                var sessionToUpdate = await _context.UserSessions.FindAsync(session.SessionId);
                if (sessionToUpdate != null)
                {
                    sessionToUpdate.IsActive = false;
                    sessionToUpdate.LoggedOutAt = DateTime.UtcNow;
                    await _context.SaveChangesAsync();
                }

                return false;
            }

            // Extend session on activity (sliding expiration)
            var sessionTimeout = GetSessionTimeoutMinutes();
            var sessionToExtend = await _context.UserSessions.FindAsync(session.SessionId);
            if (sessionToExtend != null)
            {
                sessionToExtend.ExpiresAt = DateTime.UtcNow.AddMinutes(sessionTimeout);
                await _context.SaveChangesAsync();
                _logger.LogDebug($"Session extended for user {session.UserId} until {sessionToExtend.ExpiresAt}");
            }

            return true;
        }

        public async Task<UserSession?> GetSessionAsync(string sessionToken)
        {
            var session = await _context.UserSessions
                .Include(s => s.User)
                .AsNoTracking()
                .FirstOrDefaultAsync(s => s.SessionToken == sessionToken && s.IsActive);

            if (session == null)
            {
                _logger.LogWarning($"GetSessionAsync: Session not found or inactive for token: {sessionToken?.Substring(0, 10)}...");
            }
            else if (session.User == null)
            {
                _logger.LogWarning($"GetSessionAsync: Session found but User is null for userId: {session.UserId}");
            }

            return session;
        }

        public async Task LogoutAsync(string sessionToken)
        {
            // Don't use GetSessionAsync to avoid tracking conflicts
            // Instead, query directly and update
            var session = await _context.UserSessions
                .FirstOrDefaultAsync(s => s.SessionToken == sessionToken);
                
            if (session != null)
            {
                session.IsActive = false;
                session.LoggedOutAt = DateTime.UtcNow;
                // No need to call Update() - EF Core is already tracking this entity
                await _context.SaveChangesAsync();

                _logger.LogInformation($"User {session.UserId} logged out from session {session.SessionId}");
            }
        }

        public async Task LogoutAllSessionsAsync(int userId)
        {
            var activeSessions = await GetActiveSessionsForUserAsync(userId);

            foreach (var session in activeSessions)
            {
                session.IsActive = false;
                session.LoggedOutAt = DateTime.UtcNow;
            }

            await _context.SaveChangesAsync();

            _logger.LogInformation($"All sessions logged out for user {userId}. Count: {activeSessions.Count}");
        }

        public async Task LogoutOtherSessionsAsync(int userId, string currentSessionToken)
        {
            var activeSessions = await _context.UserSessions
                .Where(s => s.UserId == userId && s.IsActive && s.SessionToken != currentSessionToken)
                .ToListAsync();

            foreach (var session in activeSessions)
            {
                session.IsActive = false;
                session.LoggedOutAt = DateTime.UtcNow;
            }

            await _context.SaveChangesAsync();

            _logger.LogInformation($"Other sessions logged out for user {userId}. Count: {activeSessions.Count}");
        }

        public async Task CleanupExpiredSessionsAsync()
        {
            var expiredSessions = await _context.UserSessions
                .Where(s => s.ExpiresAt < DateTime.UtcNow && s.IsActive)
                .ToListAsync();

            foreach (var session in expiredSessions)
            {
                session.IsActive = false;
                session.LoggedOutAt = DateTime.UtcNow;
            }

            await _context.SaveChangesAsync();

            _logger.LogInformation($"Cleaned up {expiredSessions.Count} expired sessions");
        }

        public async Task<List<UserSession>> GetActiveSessionsForUserAsync(int userId)
        {
            return await _context.UserSessions
                .Where(s => s.UserId == userId && s.IsActive && s.ExpiresAt > DateTime.UtcNow)
                .OrderByDescending(s => s.CreatedAt)
                .ToListAsync();
        }

        public async Task<(bool HasMultipleLogins, int ActiveSessionCount, List<UserSession> OtherSessions)> DetectMultipleLoginsAsync(
            int userId,
            string currentDeviceIdentifier)
        {
            try
            {
                var activeSessions = await GetActiveSessionsForUserAsync(userId);
                var activeSessionCount = activeSessions.Count;

                var otherDeviceSessions = activeSessions
                    .Where(s => s.DeviceIdentifier != currentDeviceIdentifier)
                    .ToList();

                var hasMultipleLogins = otherDeviceSessions.Any();

                if (hasMultipleLogins)
                {
                    _logger.LogWarning(
                        $"Multiple login detected for user {userId}. " +
                        $"Total active sessions: {activeSessionCount}, " +
                        $"Other devices: {otherDeviceSessions.Count}");

                    // Log each other session for audit
                    foreach (var session in otherDeviceSessions)
                    {
                        var deviceName = GetDeviceDisplayName(session.UserAgent ?? "Unknown");
                        var browser = GetBrowserName(session.UserAgent ?? "Unknown");

                        _logger.LogWarning(
                            $"Concurrent session detected - User: {userId}, " +
                            $"Device: {deviceName}, Browser: {browser}, " +
                            $"IP: {session.IpAddress}, " +
                            $"Created: {session.CreatedAt:yyyy-MM-dd HH:mm:ss}");
                    }
                }
                else
                {
                    _logger.LogInformation($"Single device login for user {userId}");
                }

                return (hasMultipleLogins, activeSessionCount, otherDeviceSessions);
            }
            catch (Exception ex)
            {
                _logger.LogError($"Error detecting multiple logins: {ex.Message}");
                return (false, 0, new List<UserSession>());
            }
        }

        public async Task<bool> IsDeviceAlreadyLoggedInAsync(int userId, string deviceIdentifier)
        {
            return await _context.UserSessions
                .AnyAsync(s =>
                    s.UserId == userId &&
                    s.IsActive &&
                    s.DeviceIdentifier == deviceIdentifier &&
                    s.ExpiresAt > DateTime.UtcNow);
        }

        public string GetDeviceDisplayName(string userAgent)
        {
            if (string.IsNullOrEmpty(userAgent))
                return "Unknown Device";

            var ua = userAgent.ToLower();

            // Mobile devices
            if (ua.Contains("iphone")) return "iPhone";
            if (ua.Contains("ipad")) return "iPad";
            if (ua.Contains("android") && ua.Contains("mobile")) return "Android Phone";
            if (ua.Contains("android")) return "Android Tablet";
            if (ua.Contains("windows phone")) return "Windows Phone";

            // Desktop
            if (ua.Contains("windows")) return "Windows PC";
            if (ua.Contains("macintosh") || ua.Contains("mac os")) return "Mac";
            if (ua.Contains("linux")) return "Linux PC";

            // Tablets
            if (ua.Contains("tablet")) return "Tablet";

            return "Desktop";
        }

        public string GetBrowserName(string userAgent)
        {
            if (string.IsNullOrEmpty(userAgent))
                return "Unknown Browser";

            var ua = userAgent.ToLower();

            // Check in order of specificity
            if (ua.Contains("edg/")) return "Edge";
            if (ua.Contains("opr/") || ua.Contains("opera")) return "Opera";
            if (ua.Contains("chrome/")) return "Chrome";
            if (ua.Contains("safari/") && !ua.Contains("chrome")) return "Safari";
            if (ua.Contains("firefox/")) return "Firefox";
            if (ua.Contains("msie") || ua.Contains("trident/")) return "Internet Explorer";

            return "Other Browser";
        }

        public string GetOperatingSystem(string userAgent)
        {
            if (string.IsNullOrEmpty(userAgent))
                return "Unknown OS";

            var ua = userAgent.ToLower();

            if (ua.Contains("windows nt 10.0")) return "Windows 10/11";
            if (ua.Contains("windows nt 6.3")) return "Windows 8.1";
            if (ua.Contains("windows nt 6.2")) return "Windows 8";
            if (ua.Contains("windows nt 6.1")) return "Windows 7";
            if (ua.Contains("windows")) return "Windows";

            if (ua.Contains("mac os x")) return "macOS";
            if (ua.Contains("macintosh")) return "Mac OS";

            if (ua.Contains("android")) return "Android";
            if (ua.Contains("iphone") || ua.Contains("ipad")) return "iOS";

            if (ua.Contains("linux")) return "Linux";
            if (ua.Contains("ubuntu")) return "Ubuntu";

            return "Unknown OS";
        }

        private string GenerateSessionToken()
        {
            var randomBytes = new byte[32];
            using (var rng = RandomNumberGenerator.Create())
            {
                rng.GetBytes(randomBytes);
            }
            return Convert.ToBase64String(randomBytes);
        }
    }
}

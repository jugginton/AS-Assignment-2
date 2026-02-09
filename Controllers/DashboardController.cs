using Assignment1.Data;
using Assignment1.Models;
using Assignment1.Services;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;

namespace Assignment1.Controllers
{
    public class DashboardController : Controller
    {
        private readonly ISessionService _sessionService;
        private readonly IEncryptionService _encryptionService;
        private readonly IAuditService _auditService;
        private readonly IAuthService _authService;
        private readonly IPasswordService _passwordService;
        private readonly ApplicationDbContext _context;
        private readonly ITwoFactorService _twoFactorService;
        private readonly ILogger<DashboardController> _logger;

        public DashboardController(
            ISessionService sessionService,
            IEncryptionService encryptionService,
            IAuditService auditService,
            IAuthService authService,
            IPasswordService passwordService,
            ApplicationDbContext context,
            ITwoFactorService twoFactorService,
            ILogger<DashboardController> logger)
        {
            _sessionService = sessionService;
            _encryptionService = encryptionService;
            _auditService = auditService;
            _authService = authService;
            _passwordService = passwordService;
            _context = context;
            _twoFactorService = twoFactorService;
            _logger = logger;
        }

        // Helper methods
        private string? GetSessionToken()
        {
            return Request.Cookies["SessionToken"];
        }

        private async Task<User?> GetUserAsync(int userId)
        {
            return await _context.Users.FindAsync(userId);
        }

        private string GetClientIpAddress()
        {
            return Request.HttpContext.Connection.RemoteIpAddress?.ToString() ?? "Unknown";
        }

        private string GetDeviceName()
        {
            var userAgent = Request.Headers["User-Agent"].ToString();
            if (userAgent.Contains("Mobile"))
                return "Mobile";
            if (userAgent.Contains("Tablet"))
                return "Tablet";
            return "Desktop";
        }

        [HttpGet]
        public async Task<IActionResult> Home()
        {
            var sessionToken = GetSessionToken();
            if (string.IsNullOrEmpty(sessionToken))
                return RedirectToAction("Login", "Auth");

            var session = await _sessionService.GetSessionAsync(sessionToken);
            if (session == null)
                return RedirectToAction("Login", "Auth");

            // Check if password is expired
            var isPasswordExpired = await _authService.IsPasswordExpiredAsync(session.UserId);
            if (isPasswordExpired)
            {
                TempData["ErrorMessage"] = "Your password has expired. You must change your password to continue.";
                return RedirectToAction("Profile");
            }

            // Return user info with decrypted sensitive data
            ViewBag.SessionToken = sessionToken;
            ViewBag.UserId = session.UserId;

            return View(session);
        }

        [HttpGet]
        public async Task<IActionResult> Profile()
        {
            var sessionToken = GetSessionToken();
            if (string.IsNullOrEmpty(sessionToken))
                return RedirectToAction("Login", "Auth");

            var session = await _sessionService.GetSessionAsync(sessionToken);
            if (session == null)
                return RedirectToAction("Login", "Auth");

            // Get user data
            var user = await GetUserAsync(session.UserId);
            if (user == null)
                return RedirectToAction("Login", "Auth");

            // Decrypt NRIC for display
            var decryptedNRIC = string.IsNullOrEmpty(user.EncryptedNRIC) 
                ? "[Not Set]" 
                : _encryptionService.Decrypt(user.EncryptedNRIC);

            // Pass user data to view
            ViewBag.FirstName = user.FirstName;
            ViewBag.LastName = user.LastName;
            ViewBag.Email = user.Email;
            ViewBag.Gender = user.Gender;
            ViewBag.DateOfBirth = user.DateOfBirth.ToString("yyyy-MM-dd");
            ViewBag.NRIC = decryptedNRIC;
            ViewBag.WhoAmI = user.WhoAmI ?? "[Not Set]";
            ViewBag.HasResume = !string.IsNullOrEmpty(user.ResumeFilePath);
            ViewBag.TwoFactorEnabled = user.TwoFactorEnabled;

            return View();
        }

        [HttpPost]
        [ValidateAntiForgeryToken]
        public async Task<IActionResult> ChangePassword(string currentPassword, string newPassword, string confirmPassword)
        {
            var sessionToken = GetSessionToken();
            if (string.IsNullOrEmpty(sessionToken))
                return RedirectToAction("Login", "Auth");

            var session = await _sessionService.GetSessionAsync(sessionToken);
            if (session == null)
                return RedirectToAction("Login", "Auth");

            if (newPassword != confirmPassword)
            {
                TempData["ErrorMessage"] = "New passwords do not match";
                return RedirectToAction("Profile");
            }

            var passwordStrength = _passwordService.ValidatePasswordStrength(newPassword);
            if (!passwordStrength.IsStrong)
            {
                TempData["ErrorMessage"] = passwordStrength.Feedback;
                return RedirectToAction("Profile");
            }

            // Check if password change is allowed (minimum interval check)
            if (!await _authService.CanChangePasswordAsync(session.UserId))
            {
                TempData["ErrorMessage"] = "You can only change your password once every 1 minute. Please try again later.";
                return RedirectToAction("Profile");
            }

            // Validate password history
            if (!await _authService.ValidatePasswordHistoryAsync(session.UserId, newPassword, _passwordService))
            {
                TempData["ErrorMessage"] = "You cannot reuse your last 2 passwords";
                return RedirectToAction("Profile");
            }

            // Update password
            var user = await GetUserAsync(session.UserId);
            if (user == null || !_passwordService.VerifyPassword(currentPassword, user.PasswordHash))
            {
                TempData["ErrorMessage"] = "Current password is incorrect";
                return RedirectToAction("Profile");
            }

            user.PasswordHash = _passwordService.HashPassword(newPassword);
            _context.Users.Update(user);
            await _context.SaveChangesAsync();

            await _authService.AddPasswordHistoryAsync(session.UserId, user.PasswordHash);

            // Log password change
            await _auditService.LogActivityAsync(
                session.UserId,
                "Password changed",
                "PASSWORD_CHANGE",
                GetClientIpAddress(),
                Request.Headers["User-Agent"].ToString(),
                GetDeviceName());

            TempData["SuccessMessage"] = "Password changed successfully";
            return RedirectToAction("Profile");
        }

        [HttpGet]
        public async Task<IActionResult> AuditLog()
        {
            var sessionToken = Request.Cookies["SessionToken"];
            if (string.IsNullOrEmpty(sessionToken))
            {
                return RedirectToAction("Login", "Auth");
            }

            var session = await _sessionService.GetSessionAsync(sessionToken);
            if (session == null)
            {
                _logger.LogWarning("Session not found for token when accessing AuditLog");
                return RedirectToAction("Login", "Auth");
            }

            var auditLogs = await _auditService.GetUserAuditLogsAsync(session.UserId);

            // Manually load user if not loaded
            if (session.User == null)
            {
                session.User = await _context.Users.FindAsync(session.UserId);
            }

            ViewBag.UserName = session.User != null
                ? $"{session.User.FirstName} {session.User.LastName}"
                : "User";

            return View(auditLogs);
        }

        [HttpGet]
        public async Task<IActionResult> ActiveSessions()
        {
            var sessionToken = Request.Cookies["SessionToken"];
            if (string.IsNullOrEmpty(sessionToken))
            {
                return RedirectToAction("Login", "Auth");
            }

            var session = await _sessionService.GetSessionAsync(sessionToken);
            if (session == null)
            {
                _logger.LogWarning("Session not found for token when accessing ActiveSessions");
                return RedirectToAction("Login", "Auth");
            }

            var activeSessions = await _sessionService.GetActiveSessionsForUserAsync(session.UserId);

            // Manually load user if not loaded
            if (session.User == null)
            {
                session.User = await _context.Users.FindAsync(session.UserId);
            }

            ViewBag.UserName = session.User != null 
                ? $"{session.User.FirstName} {session.User.LastName}" 
                : "User";
            ViewBag.CurrentSessionToken = sessionToken;
            
            return View(activeSessions);
        }

        [HttpGet]
        public async Task<IActionResult> GetActiveSessionsData()
        {
            var sessionToken = Request.Cookies["SessionToken"];
            if (string.IsNullOrEmpty(sessionToken))
            {
                return Unauthorized();
            }

            var session = await _sessionService.GetSessionAsync(sessionToken);
            if (session == null || !session.IsActive)
            {
                // Session is no longer active - return 401
                return Unauthorized();
            }

            var activeSessions = await _sessionService.GetActiveSessionsForUserAsync(session.UserId);

            var sessionData = activeSessions.Select(s => new
            {
                sessionId = s.SessionId,
                sessionToken = s.SessionToken,
                deviceName = _sessionService.GetDeviceDisplayName(s.UserAgent ?? "Unknown"),
                browserName = _sessionService.GetBrowserName(s.UserAgent ?? "Unknown"),
                osName = _sessionService.GetOperatingSystem(s.UserAgent ?? "Unknown"),
                ipAddress = s.IpAddress,
                createdAt = s.CreatedAt,
                expiresAt = s.ExpiresAt,
                isActive = s.IsActive,
                isCurrent = s.SessionToken == sessionToken,
                minutesLeft = (int)(s.ExpiresAt - DateTime.UtcNow).TotalMinutes
            }).ToList();

            return Json(new { 
                success = true, 
                sessions = sessionData,
                currentSessionToken = sessionToken
            });
        }

        [HttpPost]
        [ValidateAntiForgeryToken]
        public async Task<IActionResult> LogoutSession(int sessionId)
        {
            var currentSessionToken = Request.Cookies["SessionToken"];
            if (string.IsNullOrEmpty(currentSessionToken))
            {
                return RedirectToAction("Login", "Auth");
            }

            var currentSession = await _sessionService.GetSessionAsync(currentSessionToken);
            if (currentSession == null)
            {
                return RedirectToAction("Login", "Auth");
            }

            // Get the session to logout - use FindAsync to avoid tracking conflicts
            var sessionToLogout = await _context.UserSessions
                .AsNoTracking()
                .FirstOrDefaultAsync(s => s.SessionId == sessionId);
            
            if (sessionToLogout != null && sessionToLogout.UserId == currentSession.UserId)
            {
                // Logout using the session token
                await _sessionService.LogoutAsync(sessionToLogout.SessionToken);
                
                var deviceName = _sessionService.GetDeviceDisplayName(sessionToLogout.UserAgent ?? "Unknown");
                
                await _auditService.LogActivityAsync(
                    currentSession.UserId,
                    $"User manually logged out session from {deviceName}",
                    "SESSION_LOGOUT",
                    GetClientIpAddress(),
                    Request.Headers["User-Agent"].ToString(),
                    "Current Device");

                TempData["SuccessMessage"] = "Session logged out successfully";
            }

            return RedirectToAction("ActiveSessions");
        }

        [HttpPost]
        [ValidateAntiForgeryToken]
        public async Task<IActionResult> LogoutAllOtherSessions()
        {
            var currentSessionToken = Request.Cookies["SessionToken"];
            if (string.IsNullOrEmpty(currentSessionToken))
            {
                return RedirectToAction("Login", "Auth");
            }

            var currentSession = await _sessionService.GetSessionAsync(currentSessionToken);
            if (currentSession == null)
            {
                return RedirectToAction("Login", "Auth");
            }

            await _sessionService.LogoutOtherSessionsAsync(currentSession.UserId, currentSessionToken);
            
            await _auditService.LogActivityAsync(
                currentSession.UserId,
                "User logged out all other sessions",
                "LOGOUT_ALL_OTHER_SESSIONS",
                GetClientIpAddress(),
                Request.Headers["User-Agent"].ToString(),
                "Current Device");

            TempData["SuccessMessage"] = "All other sessions have been logged out";
            
            return RedirectToAction("ActiveSessions");
        }

        [HttpGet]
        public async Task<IActionResult> Setup2FA()
        {
            var sessionToken = GetSessionToken();
            if (string.IsNullOrEmpty(sessionToken))
                return RedirectToAction("Login", "Auth");

            var session = await _sessionService.GetSessionAsync(sessionToken);
            if (session == null)
                return RedirectToAction("Login", "Auth");

            var user = await GetUserAsync(session.UserId);
            if (user == null)
                return RedirectToAction("Login", "Auth");

            if (user.TwoFactorEnabled)
            {
                TempData["ErrorMessage"] = "Two-factor authentication is already enabled";
                return RedirectToAction("Profile");
            }

            // Generate secret and QR code
            var secret = _twoFactorService.GenerateSecret();
            var qrCodeUri = _twoFactorService.GenerateQrCodeUri(user.Email, secret);

            // Store secret temporarily in user record
            user.TwoFactorSecret = secret;
            _context.Users.Update(user);
            await _context.SaveChangesAsync();

            ViewBag.QrCodeUri = qrCodeUri;
            ViewBag.Secret = secret;
            ViewBag.Email = user.Email;

            return View();
        }

        [HttpPost]
        [ValidateAntiForgeryToken]
        public async Task<IActionResult> Enable2FA(string code)
        {
            var sessionToken = GetSessionToken();
            if (string.IsNullOrEmpty(sessionToken))
                return RedirectToAction("Login", "Auth");

            var session = await _sessionService.GetSessionAsync(sessionToken);
            if (session == null)
                return RedirectToAction("Login", "Auth");

            if (string.IsNullOrWhiteSpace(code) || code.Length != 6)
            {
                TempData["ErrorMessage"] = "Please enter a valid 6-digit code";
                return RedirectToAction("Setup2FA");
            }

            var isValid = await _twoFactorService.ValidateSetupCodeAsync(session.UserId, code);

            if (isValid)
            {
                var user = await GetUserAsync(session.UserId);
                if (user != null)
                {
                    user.TwoFactorEnabled = true;
                    _context.Users.Update(user);
                    await _context.SaveChangesAsync();

                    await _auditService.LogActivityAsync(
                        session.UserId,
                        "Two-factor authentication enabled",
                        "2FA_ENABLED",
                        GetClientIpAddress(),
                        Request.Headers["User-Agent"].ToString(),
                        GetDeviceName());

                    TempData["SuccessMessage"] = "Two-factor authentication has been successfully enabled";
                }

                return RedirectToAction("Profile");
            }

            TempData["ErrorMessage"] = "Invalid verification code. Please try again.";
            return RedirectToAction("Setup2FA");
        }

        [HttpPost]
        [ValidateAntiForgeryToken]
        public async Task<IActionResult> Disable2FA()
        {
            var sessionToken = GetSessionToken();
            if (string.IsNullOrEmpty(sessionToken))
                return RedirectToAction("Login", "Auth");

            var session = await _sessionService.GetSessionAsync(sessionToken);
            if (session == null)
                return RedirectToAction("Login", "Auth");

            var success = await _twoFactorService.DisableTwoFactorAsync(session.UserId);

            if (success)
            {
                await _auditService.LogActivityAsync(
                    session.UserId,
                    "Two-factor authentication disabled",
                    "2FA_DISABLED",
                    GetClientIpAddress(),
                    Request.Headers["User-Agent"].ToString(),
                    GetDeviceName());

                TempData["SuccessMessage"] = "Two-factor authentication has been disabled";
            }

            return RedirectToAction("Profile");
        }

        [HttpGet]
        public async Task<IActionResult> ViewResume()
        {
            var sessionToken = GetSessionToken();
            if (string.IsNullOrEmpty(sessionToken))
                return RedirectToAction("Login", "Auth");

            var session = await _sessionService.GetSessionAsync(sessionToken);
            if (session == null)
                return RedirectToAction("Login", "Auth");

            var user = await GetUserAsync(session.UserId);
            if (user == null || string.IsNullOrEmpty(user.ResumeFilePath))
                return NotFound();

            var filePath = Path.Combine(Directory.GetCurrentDirectory(), "wwwroot", user.ResumeFilePath.TrimStart('/'));

            if (!System.IO.File.Exists(filePath))
                return NotFound();

            var fileBytes = await System.IO.File.ReadAllBytesAsync(filePath);
            var fileName = Path.GetFileName(filePath);
            var contentType = fileName.EndsWith(".pdf") ? "application/pdf" : "application/vnd.openxmlformats-officedocument.wordprocessingml.document";

            return File(fileBytes, contentType, fileName);
        }

        [HttpPost]
        [ValidateAntiForgeryToken]
        public async Task<IActionResult> UpdateProfile(string whoAmI)
        {
            var sessionToken = GetSessionToken();
            if (string.IsNullOrEmpty(sessionToken))
                return RedirectToAction("Login", "Auth");

            var session = await _sessionService.GetSessionAsync(sessionToken);
            if (session == null)
                return RedirectToAction("Login", "Auth");

            var user = await GetUserAsync(session.UserId);
            if (user == null)
                return RedirectToAction("Login", "Auth");

            // Update the Who Am I field (only editable field)
            user.WhoAmI = !string.IsNullOrWhiteSpace(whoAmI) ? whoAmI.Trim() : null;

            _context.Users.Update(user);
            await _context.SaveChangesAsync();

            // Log profile update
            await _auditService.LogActivityAsync(
                session.UserId,
                "Profile updated - Bio changed",
                "PROFILE_UPDATE",
                GetClientIpAddress(),
                Request.Headers["User-Agent"].ToString(),
                GetDeviceName());

            TempData["SuccessMessage"] = "Profile updated successfully";
            return RedirectToAction("Profile");
        }

        [HttpPost]
        [ValidateAntiForgeryToken]
        public async Task<IActionResult> DeleteResume()
        {
            var sessionToken = GetSessionToken();
            if (string.IsNullOrEmpty(sessionToken))
                return RedirectToAction("Login", "Auth");

            var session = await _sessionService.GetSessionAsync(sessionToken);
            if (session == null)
                return RedirectToAction("Login", "Auth");

            var user = await GetUserAsync(session.UserId);
            if (user == null)
                return RedirectToAction("Login", "Auth");

            if (!string.IsNullOrEmpty(user.ResumeFilePath))
            {
                // Delete physical file
                var filePath = Path.Combine(Directory.GetCurrentDirectory(), "wwwroot", user.ResumeFilePath.TrimStart('/'));
                if (System.IO.File.Exists(filePath))
                {
                    System.IO.File.Delete(filePath);
                }

                // Update user record
                user.ResumeFilePath = null;
                _context.Users.Update(user);
                await _context.SaveChangesAsync();

                // Log resume deletion
                await _auditService.LogActivityAsync(
                    session.UserId,
                    "Resume deleted",
                    "RESUME_DELETE",
                    GetClientIpAddress(),
                    Request.Headers["User-Agent"].ToString(),
                    GetDeviceName());

                TempData["SuccessMessage"] = "Resume deleted successfully";
            }

            return RedirectToAction("Profile");
        }
    }
}

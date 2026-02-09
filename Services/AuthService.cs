using Assignment1.Data;
using Assignment1.Models;
using Microsoft.EntityFrameworkCore;
using System.Security.Cryptography;
using System.Text;
using Microsoft.Extensions.Configuration;

namespace Assignment1.Services
{
    public interface IAuthService
    {
        Task<(bool Success, string Message, User? User)> RegisterAsync(RegistrationViewModel model, string ipAddress);
        Task<(bool Success, string Message, User? User)> LoginAsync(string email, string password, string ipAddress, string userAgent);
        Task<bool> CheckDuplicateEmailAsync(string email, int? excludeUserId = null);
        Task<bool> IsAccountLockedAsync(int userId);
        Task LockAccountAsync(int userId, int lockoutMinutes = 15);
        Task UnlockAccountAsync(int userId);
        Task IncreaseFailedLoginAttemptsAsync(int userId);
        Task ResetFailedLoginAttemptsAsync(int userId);
        Task<bool> ValidatePasswordHistoryAsync(int userId, string newPassword, IPasswordService passwordService);
        Task AddPasswordHistoryAsync(int userId, string passwordHash);
        Task<AuthResult> GetUserByEmailAsync(string email);
        Task<bool> IsPasswordExpiredAsync(int userId);
        Task<bool> CanChangePasswordAsync(int userId);
        Task<int> GetDaysSinceLastPasswordChangeAsync(int userId);
    }

    public class RegistrationViewModel
    {
        public string FirstName { get; set; } = string.Empty;
        public string LastName { get; set; } = string.Empty;
        public string Gender { get; set; } = string.Empty;
        public string NRIC { get; set; } = string.Empty;
        public string Email { get; set; } = string.Empty;
        public string Password { get; set; } = string.Empty;
        public string ConfirmPassword { get; set; } = string.Empty;
        public DateTime DateOfBirth { get; set; }
        public string? WhoAmI { get; set; }
        public IFormFile? Resume { get; set; }
    }

    public class AuthResult
    {
        public bool Success { get; set; }
        public string Message { get; set; } = string.Empty;
        public User? User { get; set; }
    }

    public class AuthService : IAuthService
    {
        private readonly ApplicationDbContext _context;
        private readonly IPasswordService _passwordService;
        private readonly IEncryptionService _encryptionService;
        private readonly IInputValidationService _validationService;
        private readonly IConfiguration _configuration;
        private const int DefaultMaxFailedLoginAttempts = 3;
        private const int DefaultLockoutMinutes = 15;

        public AuthService(
            ApplicationDbContext context,
            IPasswordService passwordService,
            IEncryptionService encryptionService,
            IInputValidationService validationService,
            IConfiguration configuration)
        {
            _context = context;
            _passwordService = passwordService;
            _encryptionService = encryptionService;
            _validationService = validationService;
            _configuration = configuration;
        }

        private int GetMaxFailedLoginAttempts()
        {
            return _configuration.GetValue<int>("Security:MaxFailedLoginAttempts", DefaultMaxFailedLoginAttempts);
        }

        private int GetAccountLockoutDuration()
        {
            return _configuration.GetValue<int>("Security:AccountLockoutDuration", DefaultLockoutMinutes);
        }

        private int GetPasswordHistoryCount()
        {
            return _configuration.GetValue<int>("Security:PasswordHistoryCount", 2);
        }

        private int GetPasswordMaxAgeMinutes()
        {
            return _configuration.GetValue<int>("Security:PasswordMaxAge", 90);
        }

        private int GetPasswordChangeMinIntervalMinutes()
        {
            return _configuration.GetValue<int>("Security:PasswordChangeMinInterval", 24);
        }

        public async Task<(bool Success, string Message, User? User)> RegisterAsync(RegistrationViewModel model, string ipAddress)
        {
            // Validate input
            if (string.IsNullOrWhiteSpace(model.FirstName))
                return (false, "First name is required", null);

            if (string.IsNullOrWhiteSpace(model.LastName))
                return (false, "Last name is required", null);

            if (!_validationService.IsValidEmail(model.Email))
                return (false, "Invalid email address", null);

            if (!_validationService.IsValidNRIC(model.NRIC))
                return (false, "Invalid NRIC format", null);

            if (!_validationService.IsValidDateOfBirth(model.DateOfBirth))
                return (false, "You must be at least 18 years old", null);

            if (model.Password != model.ConfirmPassword)
                return (false, "Passwords do not match", null);

            var passwordStrength = _passwordService.ValidatePasswordStrength(model.Password);
            if (!passwordStrength.IsStrong)
                return (false, passwordStrength.Feedback, null);

            // Check duplicate email
            if (await CheckDuplicateEmailAsync(model.Email))
                return (false, "Email address already registered", null);

            // Process resume file
            string? resumePath = null;
            if (model.Resume != null)
            {
                var allowedExtensions = new[] { ".pdf", ".docx", ".doc" };
                const long maxFileSize = 5 * 1024 * 1024; // 5MB

                if (!_validationService.IsValidFileUpload(model.Resume, allowedExtensions, maxFileSize))
                    return (false, "Invalid resume file. Please upload a PDF or Word document (max 5MB)", null);

                // Save resume file
                resumePath = await SaveResumeFileAsync(model.Resume);
            }

            // Create user
            var user = new User
            {
                FirstName = _validationService.SanitizeText(model.FirstName),
                LastName = _validationService.SanitizeText(model.LastName),
                Gender = _validationService.SanitizeText(model.Gender),
                EncryptedNRIC = _encryptionService.Encrypt(model.NRIC),
                Email = model.Email.ToLowerInvariant(),
                PasswordHash = _passwordService.HashPassword(model.Password),
                DateOfBirth = model.DateOfBirth,
                ResumeFilePath = resumePath,
                WhoAmI = !string.IsNullOrWhiteSpace(model.WhoAmI) ? _validationService.SanitizeHtml(model.WhoAmI) : null,
                RegistrationDate = DateTime.UtcNow,
                IsEmailConfirmed = false
            };

            try
            {
                _context.Users.Add(user);
                await _context.SaveChangesAsync();

                // Add initial password history
                await AddPasswordHistoryAsync(user.UserId, user.PasswordHash);

                // Log registration activity
                // You would integrate audit logging here

                return (true, "Registration successful. Please check your email to confirm your account.", user);
            }
            catch (Exception ex)
            {
                return (false, "Registration failed: " + ex.Message, null);
            }
        }

        public async Task<(bool Success, string Message, User? User)> LoginAsync(string email, string password, string ipAddress, string userAgent)
        {
            if (string.IsNullOrWhiteSpace(email) || string.IsNullOrWhiteSpace(password))
                return (false, "Email and password are required", null);

            var user = await _context.Users.FirstOrDefaultAsync(u => u.Email == email.ToLowerInvariant());

            if (user == null)
                return (false, "Invalid email or password", null);

            // Check if account is locked
            if (await IsAccountLockedAsync(user.UserId))
            {
                if (user.LockoutEndTime > DateTime.UtcNow)
                    return (false, "Account is locked due to too many failed login attempts. Please try again later.", null);
                else
                    await UnlockAccountAsync(user.UserId);
            }

            // Verify password
            if (!_passwordService.VerifyPassword(password, user.PasswordHash))
            {
                await IncreaseFailedLoginAttemptsAsync(user.UserId);

                var maxAttempts = GetMaxFailedLoginAttempts();
                if (user.FailedLoginAttempts >= maxAttempts)
                {
                    var lockoutDuration = GetAccountLockoutDuration();
                    await LockAccountAsync(user.UserId, lockoutDuration);
                }

                return (false, "Invalid email or password", null);
            }

            // Reset failed attempts
            await ResetFailedLoginAttemptsAsync(user.UserId);

            // Update last login
            user.LastLoginDate = DateTime.UtcNow;
            _context.Users.Update(user);
            await _context.SaveChangesAsync();

            return (true, "Login successful", user);
        }

        public async Task<AuthResult> GetUserByEmailAsync(string email)
        {
            try
            {
                if (string.IsNullOrWhiteSpace(email))
                    return new AuthResult { Success = false, Message = "Email is required" };

                var user = await _context.Users.FirstOrDefaultAsync(u => u.Email.ToLower() == email.ToLower());

                if (user == null)
                    return new AuthResult { Success = false, Message = "User not found" };

                return new AuthResult { Success = true, User = user };
            }
            catch (Exception ex)
            {
                return new AuthResult { Success = false, Message = $"Error: {ex.Message}" };
            }
        }

        public async Task<bool> CheckDuplicateEmailAsync(string email, int? excludeUserId = null)
        {
            var normalizedEmail = email.ToLowerInvariant();
            var query = _context.Users.Where(u => u.Email == normalizedEmail);

            if (excludeUserId.HasValue)
                query = query.Where(u => u.UserId != excludeUserId.Value);

            return await query.AnyAsync();
        }

        public async Task<bool> IsAccountLockedAsync(int userId)
        {
            var user = await _context.Users.FirstOrDefaultAsync(u => u.UserId == userId);
            return user?.IsLocked ?? false;
        }

        public async Task LockAccountAsync(int userId, int lockoutMinutes = 15)
        {
            var user = await _context.Users.FirstOrDefaultAsync(u => u.UserId == userId);
            if (user != null)
            {
                user.IsLocked = true;
                user.LockoutEndTime = DateTime.UtcNow.AddMinutes(lockoutMinutes);
                _context.Users.Update(user);
                await _context.SaveChangesAsync();
            }
        }

        public async Task UnlockAccountAsync(int userId)
        {
            var user = await _context.Users.FirstOrDefaultAsync(u => u.UserId == userId);
            if (user != null)
            {
                user.IsLocked = false;
                user.LockoutEndTime = null;
                user.FailedLoginAttempts = 0;
                _context.Users.Update(user);
                await _context.SaveChangesAsync();
            }
        }

        public async Task IncreaseFailedLoginAttemptsAsync(int userId)
        {
            var user = await _context.Users.FirstOrDefaultAsync(u => u.UserId == userId);
            if (user != null)
            {
                user.FailedLoginAttempts++;
                _context.Users.Update(user);
                await _context.SaveChangesAsync();
            }
        }

        public async Task ResetFailedLoginAttemptsAsync(int userId)
        {
            var user = await _context.Users.FirstOrDefaultAsync(u => u.UserId == userId);
            if (user != null)
            {
                user.FailedLoginAttempts = 0;
                _context.Users.Update(user);
                await _context.SaveChangesAsync();
            }
        }

        public async Task<bool> ValidatePasswordHistoryAsync(int userId, string newPassword, IPasswordService passwordService)
        {
            // Check last N passwords based on configuration
            var historyCount = GetPasswordHistoryCount();
            var recentPasswords = await _context.PasswordHistories
                .Where(ph => ph.UserId == userId)
                .OrderByDescending(ph => ph.ChangedDate)
                .Take(historyCount)
                .ToListAsync();

            foreach (var passwordHistory in recentPasswords)
            {
                if (passwordService.VerifyPassword(newPassword, passwordHistory.PasswordHash))
                    return false; // Password matches history
            }

            return true; // Password is acceptable
        }

        public async Task AddPasswordHistoryAsync(int userId, string passwordHash)
        {
            var passwordHistory = new PasswordHistory
            {
                UserId = userId,
                PasswordHash = passwordHash,
                ChangedDate = DateTime.UtcNow
            };

            _context.PasswordHistories.Add(passwordHistory);
            await _context.SaveChangesAsync();
        }

        public async Task<bool> IsPasswordExpiredAsync(int userId)
        {
            try
            {
                var lastPasswordChange = await _context.PasswordHistories
                    .Where(ph => ph.UserId == userId)
                    .OrderByDescending(ph => ph.ChangedDate)
                    .Select(ph => ph.ChangedDate)
                    .FirstOrDefaultAsync();

                if (lastPasswordChange == default(DateTime))
                    return false; // No password history, consider as not expired

                var passwordMaxAge = GetPasswordMaxAgeMinutes();
                var expiryDate = lastPasswordChange.AddMinutes(passwordMaxAge);

                return DateTime.UtcNow > expiryDate;
            }
            catch
            {
                return false;
            }
        }

        public async Task<bool> CanChangePasswordAsync(int userId)
        {
            try
            {
                var lastPasswordChange = await _context.PasswordHistories
                    .Where(ph => ph.UserId == userId)
                    .OrderByDescending(ph => ph.ChangedDate)
                    .Select(ph => ph.ChangedDate)
                    .FirstOrDefaultAsync();

                if (lastPasswordChange == default(DateTime))
                    return true; // No password history, allow change

                var minInterval = GetPasswordChangeMinIntervalMinutes();
                var nextAllowedChange = lastPasswordChange.AddMinutes(minInterval);

                return DateTime.UtcNow >= nextAllowedChange;
            }
            catch
            {
                return true;
            }
        }

        public async Task<int> GetDaysSinceLastPasswordChangeAsync(int userId)
        {
            try
            {
                var lastPasswordChange = await _context.PasswordHistories
                    .Where(ph => ph.UserId == userId)
                    .OrderByDescending(ph => ph.ChangedDate)
                    .Select(ph => ph.ChangedDate)
                    .FirstOrDefaultAsync();

                if (lastPasswordChange == default(DateTime))
                    return 0;

                return (int)(DateTime.UtcNow - lastPasswordChange).TotalDays;
            }
            catch
            {
                return 0;
            }
        }

        // ... [Existing methods]

        private async Task<string> SaveResumeFileAsync(IFormFile file)
        {
            var uploadsPath = Path.Combine(Directory.GetCurrentDirectory(), "wwwroot", "uploads", "resumes");
            Directory.CreateDirectory(uploadsPath);

            var fileName = $"{Guid.NewGuid()}{Path.GetExtension(file.FileName)}";
            var filePath = Path.Combine(uploadsPath, fileName);

            using (var stream = new FileStream(filePath, FileMode.Create))
            {
                await file.CopyToAsync(stream);
            }

            return $"/uploads/resumes/{fileName}";
        }
    }
}

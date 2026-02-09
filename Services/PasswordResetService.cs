using Assignment1.Data;
using Assignment1.Models;
using Microsoft.EntityFrameworkCore;
using System.Security.Cryptography;
using System.Text;

namespace Assignment1.Services
{
    public interface IPasswordResetService
    {
        Task<(bool Success, string Message)> GeneratePasswordResetTokenAsync(string email, string resetLink, string ipAddress, IEmailService emailService);
        Task<(bool Success, string Message, PasswordResetToken? Token)> ValidateResetTokenAsync(string token);
        Task<(bool Success, string Message)> ResetPasswordAsync(string token, string newPassword, IPasswordService passwordService);
    }

    public class PasswordResetService : IPasswordResetService
    {
        private readonly ApplicationDbContext _context;
        private readonly ILogger<PasswordResetService> _logger;
        private const int TokenExpiryHours = 24;

        public PasswordResetService(ApplicationDbContext context, ILogger<PasswordResetService> logger)
        {
            _context = context;
            _logger = logger;
        }

        /// <summary>
        /// Generates a password reset token and sends it via email
        /// </summary>
        public async Task<(bool Success, string Message)> GeneratePasswordResetTokenAsync(
            string email, 
            string resetLink, 
            string ipAddress, 
            IEmailService emailService)
        {
            try
            {
                // Find user by email
                var user = await _context.Users.FirstOrDefaultAsync(u => u.Email == email.ToLowerInvariant());

                if (user == null)
                {
                    // For security, don't reveal if email exists or not
                    _logger.LogInformation($"Password reset requested for non-existent email: {email}");
                    return (true, "If this email exists in our system, you will receive a password reset link shortly");
                }

                // Generate secure random token
                var token = GenerateSecureToken();
                var expiryDate = DateTime.UtcNow.AddHours(TokenExpiryHours);

                // Invalidate any existing tokens
                var existingTokens = await _context.PasswordResetTokens
                    .Where(t => t.UserId == user.UserId && !t.IsUsed)
                    .ToListAsync();

                foreach (var existingToken in existingTokens)
                {
                    existingToken.IsUsed = true;
                    existingToken.UsedDate = DateTime.UtcNow;
                }

                // Create new reset token
                var resetToken = new PasswordResetToken
                {
                    UserId = user.UserId,
                    Token = token,
                    CreatedDate = DateTime.UtcNow,
                    ExpiryDate = expiryDate,
                    IPAddress = ipAddress,
                    IsUsed = false
                };

                _context.PasswordResetTokens.Add(resetToken);
                await _context.SaveChangesAsync();

                // Construct reset link
                var fullResetLink = $"{resetLink}?token={Uri.EscapeDataString(token)}";

                // Send email
                var emailResult = await emailService.SendPasswordResetEmailAsync(
                    email,
                    fullResetLink,
                    $"{user.FirstName} {user.LastName}");

                if (!emailResult.Success)
                {
                    _logger.LogError($"Failed to send password reset email to {email}: {emailResult.Message}");
                    return (false, emailResult.Message);
                }

                _logger.LogInformation($"Password reset token generated and email sent for user: {user.Email}");
                return (true, "If this email exists in our system, you will receive a password reset link shortly");
            }
            catch (Exception ex)
            {
                _logger.LogError($"Error generating password reset token: {ex.Message}");
                return (false, "An error occurred while processing your request");
            }
        }

        /// <summary>
        /// Validates a password reset token
        /// </summary>
        public async Task<(bool Success, string Message, PasswordResetToken? Token)> ValidateResetTokenAsync(string token)
        {
            try
            {
                if (string.IsNullOrWhiteSpace(token))
                    return (false, "Invalid or expired token", null);

                var resetToken = await _context.PasswordResetTokens
                    .Include(t => t.User)
                    .FirstOrDefaultAsync(t => t.Token == token);

                if (resetToken == null)
                {
                    _logger.LogWarning($"Invalid password reset token used");
                    return (false, "Invalid or expired token", null);
                }

                if (!resetToken.IsValid())
                {
                    _logger.LogWarning($"Expired or used password reset token for user: {resetToken.UserId}");
                    return (false, "This password reset link has expired or has already been used", null);
                }

                return (true, "Token is valid", resetToken);
            }
            catch (Exception ex)
            {
                _logger.LogError($"Error validating password reset token: {ex.Message}");
                return (false, "An error occurred while validating the token", null);
            }
        }

        /// <summary>
        /// Resets the password using a valid token
        /// </summary>
        public async Task<(bool Success, string Message)> ResetPasswordAsync(
            string token, 
            string newPassword, 
            IPasswordService passwordService)
        {
            try
            {
                var validation = await ValidateResetTokenAsync(token);
                if (!validation.Success || validation.Token == null)
                    return (false, validation.Message);

                var resetToken = validation.Token;

                // Validate password strength
                var passwordStrength = passwordService.ValidatePasswordStrength(newPassword);
                if (!passwordStrength.IsStrong)
                    return (false, passwordStrength.Feedback);

                var user = resetToken.User;
                if (user == null)
                    return (false, "User not found");

                // Hash the new password
                var newPasswordHash = passwordService.HashPassword(newPassword);

                // Update user's password
                user.PasswordHash = newPasswordHash;
                user.FailedLoginAttempts = 0;

                // Mark token as used
                resetToken.IsUsed = true;
                resetToken.UsedDate = DateTime.UtcNow;

                // Add to password history
                var passwordHistory = new PasswordHistory
                {
                    UserId = user.UserId,
                    PasswordHash = newPasswordHash,
                    ChangedDate = DateTime.UtcNow
                };

                _context.Users.Update(user);
                _context.PasswordResetTokens.Update(resetToken);
                _context.PasswordHistories.Add(passwordHistory);
                await _context.SaveChangesAsync();

                _logger.LogInformation($"Password reset successfully for user: {user.Email}");
                return (true, "Your password has been reset successfully. Please login with your new password.");
            }
            catch (Exception ex)
            {
                _logger.LogError($"Error resetting password: {ex.Message}");
                return (false, "An error occurred while resetting your password");
            }
        }

        /// <summary>
        /// Generates a cryptographically secure random token
        /// </summary>
        private string GenerateSecureToken()
        {
            using (var rng = RandomNumberGenerator.Create())
            {
                var tokenData = new byte[32];
                rng.GetBytes(tokenData);
                return Convert.ToBase64String(tokenData);
            }
        }
    }
}

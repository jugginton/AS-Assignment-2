using System.Text.RegularExpressions;
using System.Security.Cryptography;
using System.Text;

namespace Assignment1.Services
{
    public interface IPasswordService
    {
        string HashPassword(string password);
        bool VerifyPassword(string password, string hash);
        PasswordStrengthResult ValidatePasswordStrength(string password);
    }

    public class PasswordStrengthResult
    {
        public bool IsStrong { get; set; }
        public List<string> Errors { get; set; } = new();
        public string Feedback { get; set; } = string.Empty;
    }

    public class PasswordService : IPasswordService
    {
        private const int MinPasswordLength = 12;

        public string HashPassword(string password)
        {
            if (string.IsNullOrEmpty(password))
                throw new ArgumentNullException(nameof(password));

            using (var sha256 = SHA256.Create())
            {
                var saltBytes = new byte[16];
                using (var rng = RandomNumberGenerator.Create())
                {
                    rng.GetBytes(saltBytes);
                }

                var pbkdf2 = new Rfc2898DeriveBytes(password, saltBytes, 10000, HashAlgorithmName.SHA256);
                var hash = pbkdf2.GetBytes(20);

                var hashBytes = new byte[36];
                Array.Copy(saltBytes, 0, hashBytes, 0, 16);
                Array.Copy(hash, 0, hashBytes, 16, 20);

                return Convert.ToBase64String(hashBytes);
            }
        }

        public bool VerifyPassword(string password, string hash)
        {
            if (string.IsNullOrEmpty(password) || string.IsNullOrEmpty(hash))
                return false;

            try
            {
                var hashBytes = Convert.FromBase64String(hash);
                var saltBytes = new byte[16];
                Array.Copy(hashBytes, 0, saltBytes, 0, 16);

                var pbkdf2 = new Rfc2898DeriveBytes(password, saltBytes, 10000, HashAlgorithmName.SHA256);
                var hashToCompare = pbkdf2.GetBytes(20);

                for (int i = 0; i < 20; i++)
                {
                    if (hashBytes[i + 16] != hashToCompare[i])
                        return false;
                }
                return true;
            }
            catch
            {
                return false;
            }
        }

        public PasswordStrengthResult ValidatePasswordStrength(string password)
        {
            var result = new PasswordStrengthResult();

            if (string.IsNullOrEmpty(password))
            {
                result.Errors.Add("Password is required");
                result.IsStrong = false;
                return result;
            }

            // Check minimum length
            if (password.Length < MinPasswordLength)
            {
                result.Errors.Add($"Password must be at least {MinPasswordLength} characters long");
            }

            // Check for lowercase
            if (!Regex.IsMatch(password, @"[a-z]"))
            {
                result.Errors.Add("Password must contain at least one lowercase letter");
            }

            // Check for uppercase
            if (!Regex.IsMatch(password, @"[A-Z]"))
            {
                result.Errors.Add("Password must contain at least one uppercase letter");
            }

            // Check for numbers
            if (!Regex.IsMatch(password, @"[0-9]"))
            {
                result.Errors.Add("Password must contain at least one number");
            }

            // Check for special characters
            if (!Regex.IsMatch(password, @"[!@#$%^&*()_+\-=\[\]{};':"",.<>?/\\|`~]"))
            {
                result.Errors.Add("Password must contain at least one special character");
            }

            result.IsStrong = result.Errors.Count == 0;

            if (result.IsStrong)
            {
                result.Feedback = "Strong password! Your password meets all security requirements.";
            }
            else
            {
                result.Feedback = string.Join(" ", result.Errors);
            }

            return result;
        }
    }
}

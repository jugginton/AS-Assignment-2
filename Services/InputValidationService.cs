using System.Net;

namespace Assignment1.Services
{
    public interface IInputValidationService
    {
        bool IsValidEmail(string email);
        bool IsValidNRIC(string nric);
        bool IsValidPhoneNumber(string phone);
        bool IsValidDateOfBirth(DateTime dateOfBirth);
        string SanitizeHtml(string input);
        string SanitizeText(string input);
        bool IsValidFileUpload(IFormFile file, string[] allowedExtensions, long maxFileSize);
    }

    public class InputValidationService : IInputValidationService
    {
        public bool IsValidEmail(string email)
        {
            try
            {
                var addr = new System.Net.Mail.MailAddress(email);
                return addr.Address == email && email.Length <= 255;
            }
            catch
            {
                return false;
            }
        }

        public bool IsValidNRIC(string nric)
        {
            // Singapore NRIC format: SXXX1234A or TXXX1234A (9 characters)
            // This is a basic validation - adjust based on your country's format
            if (string.IsNullOrEmpty(nric))
                return false;

            if (nric.Length != 9)
                return false;

            if (!char.IsLetter(nric[0]) || !char.IsDigit(nric[1]) || !char.IsDigit(nric[2]) ||
                !char.IsDigit(nric[3]) || !char.IsDigit(nric[4]) || !char.IsDigit(nric[5]) ||
                !char.IsDigit(nric[6]) || !char.IsDigit(nric[7]) || !char.IsLetter(nric[8]))
                return false;

            return true;
        }

        public bool IsValidPhoneNumber(string phone)
        {
            if (string.IsNullOrEmpty(phone))
                return false;

            // Remove common formatting
            var cleaned = System.Text.RegularExpressions.Regex.Replace(phone, @"[^\d+]", "");

            // Allow 7-15 digits (ITU-T standard)
            return cleaned.Length >= 7 && cleaned.Length <= 15 && cleaned.All(char.IsDigit);
        }

        public bool IsValidDateOfBirth(DateTime dateOfBirth)
        {
            var age = DateTime.Now.Year - dateOfBirth.Year;
            if (dateOfBirth.Date > DateTime.Now.AddYears(-age))
                age--;

            // Must be at least 18 years old
            return age >= 18 && age <= 120;
        }

        public string SanitizeHtml(string input)
        {
            if (string.IsNullOrEmpty(input))
                return string.Empty;

            // For the "Who Am I" field, allow safe content but remove potentially harmful tags
            // Remove script tags and event handlers
            var sanitized = System.Text.RegularExpressions.Regex.Replace(input, @"<script[^>]*>.*?</script>", "", System.Text.RegularExpressions.RegexOptions.IgnoreCase);
            sanitized = System.Text.RegularExpressions.Regex.Replace(sanitized, @"on\w+\s*=\s*['""][^'""]*['""]", "", System.Text.RegularExpressions.RegexOptions.IgnoreCase);
            sanitized = System.Text.RegularExpressions.Regex.Replace(sanitized, @"on\w+\s*=\s*[^\s>]*", "", System.Text.RegularExpressions.RegexOptions.IgnoreCase);

            return WebUtility.HtmlEncode(sanitized);
        }

        public string SanitizeText(string input)
        {
            if (string.IsNullOrEmpty(input))
                return string.Empty;

            // Remove potentially harmful characters while allowing special chars in "Who Am I"
            // Basic HTML encoding
            return WebUtility.HtmlEncode(input);
        }

        public bool IsValidFileUpload(IFormFile file, string[] allowedExtensions, long maxFileSize)
        {
            if (file == null || file.Length == 0)
                return false;

            // Check file size
            if (file.Length > maxFileSize)
                return false;

            // Check file extension
            var fileExtension = Path.GetExtension(file.FileName).ToLowerInvariant();
            if (!allowedExtensions.Contains(fileExtension))
                return false;

            // Additional validation: check MIME type
            var allowedMimes = new[] { "application/msword", "application/vnd.openxmlformats-officedocument.wordprocessingml.document", "application/pdf" };
            if (!allowedMimes.Contains(file.ContentType?.ToLowerInvariant() ?? string.Empty))
                return false;

            return true;
        }
    }
}

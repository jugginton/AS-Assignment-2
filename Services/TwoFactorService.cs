using System.Security.Cryptography;
using System.Text;
using Assignment1.Data;
using Assignment1.Models;
using Microsoft.EntityFrameworkCore;

namespace Assignment1.Services
{
    public interface ITwoFactorService
    {
        string GenerateSecret();
        string GenerateQrCodeUri(string email, string secret);
        bool VerifyCode(string secret, string code);
        Task<bool> EnableTwoFactorAsync(int userId, string secret);
        Task<bool> DisableTwoFactorAsync(int userId);
        Task<bool> ValidateTwoFactorCodeAsync(int userId, string code);
        Task<bool> ValidateSetupCodeAsync(int userId, string code);
        string[] GenerateBackupCodes(int count = 10);
    }

    public class TwoFactorService : ITwoFactorService
    {
        private readonly ApplicationDbContext _context;
        private const string Issuer = "Ace Job Agency";

        public TwoFactorService(ApplicationDbContext context)
        {
            _context = context;
        }

        public string GenerateSecret()
        {
            // Generate a 20-byte (160-bit) secret for TOTP
            var bytes = new byte[20];
            using (var rng = RandomNumberGenerator.Create())
            {
                rng.GetBytes(bytes);
            }
            return Base32Encode(bytes);
        }

        public string GenerateQrCodeUri(string email, string secret)
        {
            // Generate otpauth:// URI for QR code
            var encodedIssuer = Uri.EscapeDataString(Issuer);
            var encodedEmail = Uri.EscapeDataString(email);
            return $"otpauth://totp/{encodedIssuer}:{encodedEmail}?secret={secret}&issuer={encodedIssuer}";
        }

        public bool VerifyCode(string secret, string code)
        {
            if (string.IsNullOrWhiteSpace(secret) || string.IsNullOrWhiteSpace(code))
                return false;

            if (code.Length != 6 || !int.TryParse(code, out _))
                return false;

            // Get current time-based code
            var currentCode = GenerateTOTP(secret);
            
            // Check current code and adjacent time windows (±1 step = ±30 seconds)
            var previousCode = GenerateTOTP(secret, -1);
            var nextCode = GenerateTOTP(secret, 1);

            return code == currentCode || code == previousCode || code == nextCode;
        }

        public async Task<bool> EnableTwoFactorAsync(int userId, string secret)
        {
            try
            {
                var user = await _context.Users.FindAsync(userId);
                if (user == null)
                    return false;

                user.TwoFactorEnabled = true;
                user.TwoFactorSecret = secret;

                await _context.SaveChangesAsync();
                return true;
            }
            catch
            {
                return false;
            }
        }

        public async Task<bool> DisableTwoFactorAsync(int userId)
        {
            try
            {
                var user = await _context.Users.FindAsync(userId);
                if (user == null)
                    return false;

                user.TwoFactorEnabled = false;
                user.TwoFactorSecret = null;

                await _context.SaveChangesAsync();
                return true;
            }
            catch
            {
                return false;
            }
        }

        public async Task<bool> ValidateTwoFactorCodeAsync(int userId, string code)
        {
            try
            {
                var user = await _context.Users.FindAsync(userId);
                if (user == null || !user.TwoFactorEnabled || string.IsNullOrEmpty(user.TwoFactorSecret))
                    return false;

                return VerifyCode(user.TwoFactorSecret, code);
            }
            catch
            {
                return false;
            }
        }

        public async Task<bool> ValidateSetupCodeAsync(int userId, string code)
        {
            try
            {
                var user = await _context.Users.FindAsync(userId);
                if (user == null || string.IsNullOrEmpty(user.TwoFactorSecret))
                    return false;

                return VerifyCode(user.TwoFactorSecret, code);
            }
            catch
            {
                return false;
            }
        }

        public string[] GenerateBackupCodes(int count = 10)
        {
            var codes = new string[count];
            using (var rng = RandomNumberGenerator.Create())
            {
                for (int i = 0; i < count; i++)
                {
                    var bytes = new byte[4];
                    rng.GetBytes(bytes);
                    var code = BitConverter.ToUInt32(bytes, 0) % 100000000;
                    codes[i] = code.ToString("D8");
                }
            }
            return codes;
        }

        private string GenerateTOTP(string secret, int timeStepOffset = 0)
        {
            var unixTimestamp = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
            var timeStep = (unixTimestamp / 30) + timeStepOffset;

            var secretBytes = Base32Decode(secret);
            var timeBytes = BitConverter.GetBytes(timeStep);
            
            if (BitConverter.IsLittleEndian)
                Array.Reverse(timeBytes);

            using (var hmac = new HMACSHA1(secretBytes))
            {
                var hash = hmac.ComputeHash(timeBytes);
                var offset = hash[hash.Length - 1] & 0x0F;
                
                var binary =
                    ((hash[offset] & 0x7F) << 24) |
                    ((hash[offset + 1] & 0xFF) << 16) |
                    ((hash[offset + 2] & 0xFF) << 8) |
                    (hash[offset + 3] & 0xFF);

                var otp = binary % 1000000;
                return otp.ToString("D6");
            }
        }

        private string Base32Encode(byte[] data)
        {
            const string base32Chars = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
            var result = new StringBuilder();
            
            for (int i = 0; i < data.Length; i += 5)
            {
                int byteCount = Math.Min(5, data.Length - i);
                ulong buffer = 0;
                
                for (int j = 0; j < byteCount; j++)
                {
                    buffer = (buffer << 8) | data[i + j];
                }
                
                int bitCount = byteCount * 8;
                while (bitCount > 0)
                {
                    int index = bitCount >= 5
                        ? (int)((buffer >> (bitCount - 5)) & 0x1F)
                        : (int)((buffer & (ulong)((1 << bitCount) - 1)) << (5 - bitCount));
                    
                    result.Append(base32Chars[index]);
                    bitCount -= 5;
                }
            }
            
            return result.ToString();
        }

        private byte[] Base32Decode(string base32)
        {
            const string base32Chars = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
            base32 = base32.ToUpper().Replace(" ", "").Replace("-", "");
            
            var bits = new StringBuilder();
            foreach (char c in base32)
            {
                int value = base32Chars.IndexOf(c);
                if (value < 0) continue;
                bits.Append(Convert.ToString(value, 2).PadLeft(5, '0'));
            }
            
            var bytes = new List<byte>();
            for (int i = 0; i + 8 <= bits.Length; i += 8)
            {
                bytes.Add(Convert.ToByte(bits.ToString(i, 8), 2));
            }
            
            return bytes.ToArray();
        }
    }
}

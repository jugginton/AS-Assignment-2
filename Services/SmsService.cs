using Twilio;
using Twilio.Rest.Api.V2010.Account;
using Twilio.Types;

namespace Assignment1.Services
{
    public interface ISmsService
    {
        Task<(bool Success, string Message)> SendPasswordResetSmsAsync(string phoneNumber, string resetLink, string userName);
        Task<(bool Success, string Message)> SendSmsAsync(string phoneNumber, string message);
    }

    public class SmsService : ISmsService
    {
        private readonly IConfiguration _configuration;
        private readonly ILogger<SmsService> _logger;

        public SmsService(IConfiguration configuration, ILogger<SmsService> logger)
        {
            _configuration = configuration;
            _logger = logger;
        }

        public async Task<(bool Success, string Message)> SendPasswordResetSmsAsync(string phoneNumber, string resetLink, string userName)
        {
            var message = $@"Hi {userName},

Your Ace Job Agency password reset link:
{resetLink}

This link expires in 24 hours.

If you didn't request this, ignore this message.

- Ace Job Agency";

            return await SendSmsAsync(phoneNumber, message);
        }

        public async Task<(bool Success, string Message)> SendSmsAsync(string phoneNumber, string message)
        {
            try
            {
                var accountSid = _configuration["Sms:TwilioAccountSid"] ?? "";
                var authToken = _configuration["Sms:TwilioAuthToken"] ?? "";
                var fromNumber = _configuration["Sms:TwilioPhoneNumber"] ?? "";

                // If no SMS configuration, log and return error
                if (string.IsNullOrEmpty(accountSid) || string.IsNullOrEmpty(authToken) || string.IsNullOrEmpty(fromNumber))
                {
                    _logger.LogWarning($"SMS service not configured. Missing credentials in appsettings.json");
                    return (false, "SMS service not configured. Update appsettings.json with Twilio credentials.");
                }

                // Initialize Twilio client
                TwilioClient.Init(accountSid, authToken);

                // Send SMS
                var smsMessage = await MessageResource.CreateAsync(
                    body: message,
                    from: new PhoneNumber(fromNumber),
                    to: new PhoneNumber(phoneNumber)
                );

                _logger.LogInformation($"SMS sent successfully to: {phoneNumber} with SID: {smsMessage.Sid}");
                return (true, "Password reset SMS sent successfully");
            }
            catch (Exception ex)
            {
                _logger.LogError($"Failed to send SMS: {ex.Message}");
                _logger.LogError($"Exception details: {ex}");
                return (false, $"Failed to send SMS: {ex.Message}");
            }
        }
    }
}

using MailKit.Net.Smtp;
using MimeKit;

namespace Assignment1.Services
{
    public interface IEmailService
    {
        Task<(bool Success, string Message)> SendPasswordResetEmailAsync(string toEmail, string resetLink, string userName);
        Task<(bool Success, string Message)> SendEmailAsync(string toEmail, string subject, string htmlBody);
    }

    public class EmailService : IEmailService
    {
        private readonly IConfiguration _configuration;
        private readonly ILogger<EmailService> _logger;

        public EmailService(IConfiguration configuration, ILogger<EmailService> logger)
        {
            _configuration = configuration;
            _logger = logger;
        }

        public async Task<(bool Success, string Message)> SendPasswordResetEmailAsync(string toEmail, string resetLink, string userName)
        {
            var subject = "Ace Job Agency - Password Reset Request";
            
            var htmlBody = $@"
                <!DOCTYPE html>
                <html>
                <head>
                    <style>
                        body {{ font-family: 'Segoe UI', Arial, sans-serif; }}
                        .container {{ max-width: 600px; margin: 0 auto; padding: 20px; }}
                        .header {{ background: linear-gradient(135deg, #1e3c72, #2a5298); color: white; padding: 20px; border-radius: 5px 5px 0 0; }}
                        .content {{ background: #f9f9f9; padding: 20px; border: 1px solid #ddd; }}
                        .footer {{ background: #f0f0f0; padding: 15px; text-align: center; border-radius: 0 0 5px 5px; color: #666; font-size: 12px; }}
                        .button {{ background: #1e3c72; color: white; padding: 12px 30px; text-decoration: none; border-radius: 4px; display: inline-block; margin: 20px 0; }}
                        .warning {{ color: #d9534f; font-size: 12px; margin-top: 15px; }}
                    </style>
                </head>
                <body>
                    <div class=""container"">
                        <div class=""header"">
                            <h2>?? Password Reset Request</h2>
                        </div>
                        <div class=""content"">
                            <p>Hi {userName},</p>
                            <p>We received a request to reset your password for your Ace Job Agency account.</p>
                            <p>If this was you, click the button below to reset your password:</p>
                            <a href=""{resetLink}"" class=""button"">Reset Password</a>
                            <p style=""color: #666; font-size: 14px;"">Or copy and paste this link in your browser:</p>
                            <p style=""background: #f0f0f0; padding: 10px; border-radius: 4px; word-break: break-all; font-size: 12px;"">{resetLink}</p>
                            <div class=""warning"">
                                <strong>? This link expires in 24 hours</strong><br>
                                If you did not request a password reset, please ignore this email. Your account remains secure.
                            </div>
                        </div>
                        <div class=""footer"">
                            <p>© 2024 Ace Job Agency. All rights reserved.</p>
                            <p>This is an automated email, please do not reply.</p>
                        </div>
                    </div>
                </body>
                </html>";

            return await SendEmailAsync(toEmail, subject, htmlBody);
        }

        public async Task<(bool Success, string Message)> SendEmailAsync(string toEmail, string subject, string htmlBody)
        {
            try
            {
                var smtpServer = _configuration["Email:SmtpServer"] ?? "smtp.gmail.com";
                var smtpPort = int.Parse(_configuration["Email:SmtpPort"] ?? "587");
                var senderEmail = _configuration["Email:SenderEmail"] ?? "";
                var senderPassword = _configuration["Email:SenderPassword"] ?? "";
                var enableSSL = bool.Parse(_configuration["Email:EnableSSL"] ?? "true");

                // If no email configuration, log and return error
                if (string.IsNullOrEmpty(senderEmail) || string.IsNullOrEmpty(senderPassword))
                {
                    _logger.LogWarning($"Email service not configured. Missing credentials in appsettings.json");
                    return (false, "Email service not configured. Update appsettings.json with SMTP credentials.");
                }

                // Create email message
                var message = new MimeMessage();
                message.From.Add(new MailboxAddress("Ace Job Agency", senderEmail));
                message.To.Add(new MailboxAddress("", toEmail));
                message.Subject = subject;
                message.Body = new TextPart("html") { Text = htmlBody };

                // Send email using MailKit
                using (var client = new MailKit.Net.Smtp.SmtpClient())
                {
                    // Connect to SMTP server with STARTTLS for port 587
                    // Port 587 requires STARTTLS, not SSL on connect
                    await client.ConnectAsync(smtpServer, smtpPort, MailKit.Security.SecureSocketOptions.StartTls);
                    
                    // Authenticate
                    await client.AuthenticateAsync(senderEmail, senderPassword);
                    
                    // Send message
                    await client.SendAsync(message);
                    
                    // Disconnect
                    await client.DisconnectAsync(true);

                    _logger.LogInformation($"Password reset email sent to: {toEmail}");
                    return (true, "Password reset email sent successfully");
                }
            }
            catch (Exception ex)
            {
                _logger.LogError($"Failed to send email: {ex.Message}");
                _logger.LogError($"Exception details: {ex}");
                return (false, $"Failed to send email: {ex.Message}");
            }
        }
    }
}

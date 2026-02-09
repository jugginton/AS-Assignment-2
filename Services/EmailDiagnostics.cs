using MailKit.Net.Smtp;
using MimeKit;

namespace Assignment1.Services
{
    /// <summary>
    /// Diagnostic tool to test email configuration
    /// </summary>
    public class EmailDiagnostics
    {
        public static async Task<string> TestEmailConfigurationAsync(
            string smtpServer,
            int smtpPort,
            string senderEmail,
            string senderPassword,
            bool enableSSL)
        {
            var results = new System.Text.StringBuilder();
            results.AppendLine("=== EMAIL CONFIGURATION DIAGNOSTIC ===\n");

            // Check 1: Credentials provided
            results.AppendLine($"? SMTP Server: {smtpServer}");
            results.AppendLine($"? SMTP Port: {smtpPort}");
            results.AppendLine($"? Sender Email: {senderEmail}");
            results.AppendLine($"? Password Length: {senderPassword?.Length ?? 0} characters");
            results.AppendLine($"? EnableSSL: {enableSSL}");
            results.AppendLine();

            // Check 2: Try to connect
            results.AppendLine("STEP 1: Connecting to SMTP server...");
            try
            {
                using (var client = new MailKit.Net.Smtp.SmtpClient())
                {
                    await client.ConnectAsync(smtpServer, smtpPort, enableSSL);
                    results.AppendLine("? Connection successful!");
                    results.AppendLine();

                    // Check 3: Try to authenticate
                    results.AppendLine("STEP 2: Authenticating...");
                    try
                    {
                        await client.AuthenticateAsync(senderEmail, senderPassword);
                        results.AppendLine("? Authentication successful!");
                        results.AppendLine();

                        // Check 4: Send test email
                        results.AppendLine("STEP 3: Sending test email...");
                        try
                        {
                            var message = new MimeMessage();
                            message.From.Add(new MailboxAddress("Ace Job Agency", senderEmail));
                            message.To.Add(new MailboxAddress("", senderEmail));
                            message.Subject = "Test Email - Ace Job Agency";
                            message.Body = new TextPart("html")
                            {
                                Text = "<h1>Test Email</h1><p>This is a test email to verify your SMTP configuration is working.</p>"
                            };

                            await client.SendAsync(message);
                            results.AppendLine("? Test email sent successfully!");
                            results.AppendLine();
                            results.AppendLine("? YOUR EMAIL CONFIGURATION IS WORKING!");
                            results.AppendLine();
                            results.AppendLine("NEXT STEPS:");
                            results.AppendLine("1. Check your email inbox");
                            results.AppendLine("2. If you received the test email, password reset emails will also work");
                            results.AppendLine("3. If you didn't receive it, check spam folder or Gmail settings");
                        }
                        catch (Exception ex)
                        {
                            results.AppendLine($"? Failed to send email: {ex.Message}");
                            results.AppendLine($"Details: {ex}");
                        }

                        await client.DisconnectAsync(true);
                    }
                    catch (Exception ex)
                    {
                        results.AppendLine($"? Authentication failed: {ex.Message}");
                        results.AppendLine();
                        results.AppendLine("POSSIBLE CAUSES:");
                        results.AppendLine("1. Gmail app password is incorrect");
                        results.AppendLine("2. 2-Factor authentication is not enabled");
                        results.AppendLine("3. App password has extra spaces");
                        results.AppendLine("4. Account is locked or suspended");
                        results.AppendLine();
                        results.AppendLine("SOLUTIONS:");
                        results.AppendLine("1. Go to: https://myaccount.google.com/apppasswords");
                        results.AppendLine("2. Generate a NEW app password");
                        results.AppendLine("3. Copy it EXACTLY with no spaces");
                        results.AppendLine("4. Update appsettings.json");
                        results.AppendLine("5. Restart the application");
                    }
                }
            }
            catch (Exception ex)
            {
                results.AppendLine($"? Connection failed: {ex.Message}");
                results.AppendLine();
                results.AppendLine("POSSIBLE CAUSES:");
                results.AppendLine("1. SMTP server is wrong (should be: smtp.gmail.com)");
                results.AppendLine("2. Port is wrong (should be: 587)");
                results.AppendLine("3. SSL/TLS setting is wrong (should be: true)");
                results.AppendLine("4. Firewall is blocking SMTP");
                results.AppendLine("5. Internet connection issue");
                results.AppendLine();
                results.AppendLine("SOLUTIONS:");
                results.AppendLine("1. Verify SMTP server: smtp.gmail.com");
                results.AppendLine("2. Verify port: 587");
                results.AppendLine("3. Verify EnableSSL: true");
                results.AppendLine("4. Check your firewall/antivirus");
                results.AppendLine("5. Check your internet connection");
            }

            return results.ToString();
        }
    }
}

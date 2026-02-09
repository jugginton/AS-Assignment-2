using Assignment1.Services;
using Microsoft.AspNetCore.Mvc;

namespace Assignment1.Controllers
{
    /// <summary>
    /// Diagnostic controller for testing email configuration
    /// ONLY for development/debugging - remove in production!
    /// </summary>
    [Route("api/[controller]")]
    [ApiController]
    public class DiagnosticsController : ControllerBase
    {
        private readonly IConfiguration _configuration;
        private readonly ILogger<DiagnosticsController> _logger;

        public DiagnosticsController(IConfiguration configuration, ILogger<DiagnosticsController> logger)
        {
            _configuration = configuration;
            _logger = logger;
        }

        /// <summary>
        /// Test email configuration
        /// GET: /api/diagnostics/test-email
        /// </summary>
        [HttpGet("test-email")]
        public async Task<IActionResult> TestEmailConfiguration()
        {
            try
            {
                var smtpServer = _configuration["Email:SmtpServer"] ?? "smtp.gmail.com";
                var smtpPort = int.Parse(_configuration["Email:SmtpPort"] ?? "587");
                var senderEmail = _configuration["Email:SenderEmail"] ?? "";
                var senderPassword = _configuration["Email:SenderPassword"] ?? "";
                var enableSSL = bool.Parse(_configuration["Email:EnableSSL"] ?? "true");

                var results = await EmailDiagnostics.TestEmailConfigurationAsync(
                    smtpServer,
                    smtpPort,
                    senderEmail,
                    senderPassword,
                    enableSSL);

                return Ok(new
                {
                    success = true,
                    message = "Email diagnostic test completed",
                    results = results
                });
            }
            catch (Exception ex)
            {
                _logger.LogError($"Email diagnostic error: {ex.Message}");
                return Ok(new
                {
                    success = false,
                    message = "Email diagnostic test failed",
                    error = ex.Message
                });
            }
        }

        /// <summary>
        /// Get current email configuration (sensitive - remove in production!)
        /// GET: /api/diagnostics/email-config
        /// </summary>
        [HttpGet("email-config")]
        public IActionResult GetEmailConfiguration()
        {
            return Ok(new
            {
                smtpServer = _configuration["Email:SmtpServer"],
                smtpPort = _configuration["Email:SmtpPort"],
                senderEmail = _configuration["Email:SenderEmail"],
                passwordLength = _configuration["Email:SenderPassword"]?.Length ?? 0,
                enableSSL = _configuration["Email:EnableSSL"],
                message = "Password is hidden for security"
            });
        }
    }
}

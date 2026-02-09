using Assignment1.Services;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Logging;

namespace Assignment1.Controllers
{
    public class AuthController : Controller
    {
        private readonly IAuthService _authService;
        private readonly ISessionService _sessionService;
        private readonly IAuditService _auditService;
        private readonly IInputValidationService _validationService;
        private readonly IPasswordResetService _passwordResetService;
        private readonly IPasswordService _passwordService;
        private readonly IEmailService _emailService;
        private readonly IRecaptchaService _recaptchaService;
        private readonly IConfiguration _configuration;
        private readonly ILogger<AuthController> _logger;
        private readonly ITwoFactorService _twoFactorService;

        public AuthController(
            IAuthService authService,
            ISessionService sessionService,
            IAuditService auditService,
            IInputValidationService validationService,
            IPasswordResetService passwordResetService,
            IPasswordService passwordService,
            IEmailService emailService,
            IRecaptchaService recaptchaService,
            IConfiguration configuration,
            ILogger<AuthController> logger,
            ITwoFactorService twoFactorService)
        {
            _authService = authService;
            _sessionService = sessionService;
            _auditService = auditService;
            _validationService = validationService;
            _passwordResetService = passwordResetService;
            _passwordService = passwordService;
            _emailService = emailService;
            _recaptchaService = recaptchaService;
            _configuration = configuration;
            _logger = logger;
            _twoFactorService = twoFactorService;
        }

        [HttpGet]
        public IActionResult Register()
        {
            ViewBag.RecaptchaSiteKey = _configuration["Recaptcha:SiteKey"];
            return View();
        }

        [HttpPost]
        [ValidateAntiForgeryToken]
        public async Task<IActionResult> Register(RegistrationViewModel model, string? token)
        {
            ViewBag.RecaptchaSiteKey = _configuration["Recaptcha:SiteKey"];

            // Verify reCAPTCHA token
            if (string.IsNullOrEmpty(token))
            {
                ModelState.AddModelError("", "reCAPTCHA verification failed. Please try again.");
                return View(model);
            }

            var recaptchaResult = await _recaptchaService.VerifyTokenAsync(token);

            if (!recaptchaResult.Success)
            {
                _logger.LogWarning($"reCAPTCHA verification failed for registration: {string.Join(", ", recaptchaResult.ErrorCodes)}");
                ModelState.AddModelError("", "reCAPTCHA verification failed. Please try again.");
                return View(model);
            }

            // Check score for registration action
            if (!_recaptchaService.IsScoreAcceptable("register", recaptchaResult.Score))
            {
                _logger.LogWarning($"reCAPTCHA score too low for registration. Score: {recaptchaResult.Score}");
                ModelState.AddModelError("", "Your request was flagged as suspicious. Please try again later.");
                return View(model);
            }

            if (!ModelState.IsValid)
            {
                return View(model);
            }

            var ipAddress = GetClientIpAddress();
            var userAgent = Request.Headers["User-Agent"].ToString();

            var result = await _authService.RegisterAsync(model, ipAddress);

            if (result.Success)
            {
                // Log registration activity
                if (result.User != null)
                {
                    await _auditService.LogActivityAsync(
                        result.User.UserId,
                        $"User registered successfully (reCAPTCHA score: {recaptchaResult.Score:F2})",
                        "REGISTRATION",
                        ipAddress,
                        userAgent,
                        GetDeviceName());
                }

                TempData["SuccessMessage"] = result.Message;
                return RedirectToAction("Login");
            }

            ModelState.AddModelError("", result.Message);
            return View(model);
        }

        [HttpGet]
        public IActionResult Login()
        {
            ViewBag.RecaptchaSiteKey = _configuration["Recaptcha:SiteKey"];
            return View();
        }

        [HttpPost]
        [ValidateAntiForgeryToken]
        public async Task<IActionResult> Login(string email, string password, string? token)
        {
            ViewBag.RecaptchaSiteKey = _configuration["Recaptcha:SiteKey"];

            if (string.IsNullOrWhiteSpace(email) || string.IsNullOrWhiteSpace(password))
            {
                ModelState.AddModelError("", "Email and password are required");
                return View();
            }

            // Verify reCAPTCHA token
            if (string.IsNullOrEmpty(token))
            {
                ModelState.AddModelError("", "reCAPTCHA verification failed. Please try again.");
                return View();
            }

            var recaptchaResult = await _recaptchaService.VerifyTokenAsync(token);

            if (!recaptchaResult.Success)
            {
                _logger.LogWarning($"reCAPTCHA verification failed for login: {string.Join(", ", recaptchaResult.ErrorCodes)}");
                ModelState.AddModelError("", "reCAPTCHA verification failed. Please try again.");
                return View();
            }

            // Check score for login action
            if (!_recaptchaService.IsScoreAcceptable("login", recaptchaResult.Score))
            {
                _logger.LogWarning($"reCAPTCHA score too low for login. Score: {recaptchaResult.Score}");
                ModelState.AddModelError("", "Your request was flagged as suspicious. Please try again later.");
                return View();
            }

            var ipAddress = GetClientIpAddress();
            var userAgent = Request.Headers["User-Agent"].ToString();
            var deviceIdentifier = GetDeviceIdentifier();

            var result = await _authService.LoginAsync(email, password, ipAddress, userAgent);

            if (result.Success && result.User != null)
            {
                // Check if 2FA is enabled
                if (result.User.TwoFactorEnabled)
                {
                    // Store email in TempData for 2FA verification
                    TempData["2FA_Email"] = email;
                    TempData["2FA_RecaptchaScore"] = recaptchaResult.Score.ToString("F2"); // Convert double to string
                    return RedirectToAction("Verify2FA");
                }

                // Check for multiple logins before creating new session
                var multipleLoginCheck = await _sessionService.DetectMultipleLoginsAsync(result.User.UserId, deviceIdentifier);

                // Create session
                var sessionToken = await _sessionService.CreateSessionAsync(
                    result.User.UserId,
                    ipAddress,
                    userAgent,
                    deviceIdentifier);

                // Set session cookie
                Response.Cookies.Append("SessionToken", sessionToken,
                    new CookieOptions
                    {
                        HttpOnly = true,
                        Secure = true,
                        SameSite = SameSiteMode.Strict,
                        Expires = DateTimeOffset.UtcNow.AddMinutes(30)
                    });

                // Log multiple login detection if found
                if (multipleLoginCheck.HasMultipleLogins)
                {
                    var deviceNames = string.Join(", ", 
                        multipleLoginCheck.OtherSessions.Select(s => 
                            $"{_sessionService.GetDeviceDisplayName(s.UserAgent ?? "Unknown")} ({_sessionService.GetBrowserName(s.UserAgent ?? "Unknown")})"));

                    await _auditService.LogActivityAsync(
                        result.User.UserId,
                        $"Multiple login detected - Active sessions: {multipleLoginCheck.ActiveSessionCount + 1}. Other devices: {deviceNames}",
                        "MULTIPLE_LOGIN_DETECTED",
                        ipAddress,
                        userAgent,
                        GetDeviceName());

                    // Store warning message for dashboard
                    TempData["SecurityWarning"] = $"You are logged in from {multipleLoginCheck.ActiveSessionCount + 1} device(s). " +
                        $"Other active session(s): {deviceNames}";
                }

                // Log login activity
                await _auditService.LogActivityAsync(
                    result.User.UserId,
                    $"User logged in successfully (reCAPTCHA score: {recaptchaResult.Score:F2})",
                    "LOGIN",
                    ipAddress,
                    userAgent,
                    GetDeviceName());

                return RedirectToAction("Home", "Dashboard");
            }

            // Log failed login attempt
            await _auditService.LogActivityAsync(
                0,
                $"Failed login attempt for email: {email} (reCAPTCHA score: {recaptchaResult.Score:F2})",
                "FAILED_LOGIN",
                ipAddress,
                userAgent,
                GetDeviceName());

            ModelState.AddModelError("", result.Message);
            return View();
        }

        [HttpPost]
        [ValidateAntiForgeryToken]
        public async Task<IActionResult> Logout()
        {
            if (Request.Cookies.TryGetValue("SessionToken", out var sessionToken))
            {
                await _sessionService.LogoutAsync(sessionToken);

                // Log logout activity
                var session = await _sessionService.GetSessionAsync(sessionToken);
                if (session != null)
                {
                    await _auditService.LogActivityAsync(
                        session.UserId,
                        "User logged out",
                        "LOGOUT",
                        GetClientIpAddress(),
                        Request.Headers["User-Agent"].ToString(),
                        GetDeviceName());
                }
            }

            Response.Cookies.Delete("SessionToken");
            TempData["SuccessMessage"] = "You have been logged out successfully";
            return RedirectToAction("Login");
        }

        [HttpGet]
        public IActionResult ForgotPassword()
        {
            return View();
        }

        [HttpPost]
        [ValidateAntiForgeryToken]
        public async Task<IActionResult> ForgotPassword(string email)
        {
            if (string.IsNullOrWhiteSpace(email))
            {
                ModelState.AddModelError("", "Email address is required");
                return View();
            }

            if (!_validationService.IsValidEmail(email))
            {
                ModelState.AddModelError("", "Invalid email format");
                return View();
            }

            var ipAddress = GetClientIpAddress();

            // Build reset link
            var resetUrl = Url.Action("ResetPassword", "Auth", null, Request.Scheme) ?? "";
            var result = await _passwordResetService.GeneratePasswordResetTokenAsync(
                email,
                resetUrl,
                ipAddress,
                _emailService);

            // Log the request
            await _auditService.LogActivityAsync(
                0,
                $"Password reset requested for email: {email}",
                "PASSWORD_RESET_REQUEST",
                ipAddress,
                Request.Headers["User-Agent"].ToString(),
                GetDeviceName());

            // Always show success message for security (don't reveal if email exists)
            TempData["SuccessMessage"] = "If this email exists in our system, you will receive a password reset link shortly";
            return RedirectToAction("ForgotPasswordConfirmation");
        }

        [HttpGet]
        public IActionResult ForgotPasswordConfirmation()
        {
            return View();
        }

        [HttpGet]
        public IActionResult Verify2FA()
        {
            var email = TempData["2FA_Email"] as string;
            if (string.IsNullOrEmpty(email))
            {
                return RedirectToAction("Login");
            }

            ViewBag.Email = email;
            TempData.Keep("2FA_Email");
            TempData.Keep("2FA_RecaptchaScore");
            return View();
        }

        [HttpPost]
        [ValidateAntiForgeryToken]
        public async Task<IActionResult> Verify2FA(string email, string code)
        {
            var storedEmail = TempData["2FA_Email"] as string;
            var recaptchaScoreString = TempData["2FA_RecaptchaScore"] as string;
            var recaptchaScore = !string.IsNullOrEmpty(recaptchaScoreString) && double.TryParse(recaptchaScoreString, out var score) ? score : 0.0;

            if (string.IsNullOrEmpty(storedEmail) || storedEmail != email)
            {
                return RedirectToAction("Login");
            }

            if (string.IsNullOrWhiteSpace(code) || code.Length != 6)
            {
                ModelState.AddModelError("", "Please enter a valid 6-digit code");
                ViewBag.Email = email;
                TempData["2FA_Email"] = email;
                TempData["2FA_RecaptchaScore"] = recaptchaScore.ToString("F2");
                return View();
            }

            var ipAddress = GetClientIpAddress();
            var userAgent = Request.Headers["User-Agent"].ToString();
            var deviceIdentifier = GetDeviceIdentifier();

            // Get user by email
            var result = await _authService.GetUserByEmailAsync(email);
            if (result.Success && result.User != null)
            {
                // Verify 2FA code
                var isValid = await _twoFactorService.ValidateTwoFactorCodeAsync(result.User.UserId, code);
                
                if (isValid)
                {
                    // Check for multiple logins before creating session
                    var multipleLoginCheck = await _sessionService.DetectMultipleLoginsAsync(result.User.UserId, deviceIdentifier);

                    // Create session
                    var sessionToken = await _sessionService.CreateSessionAsync(
                        result.User.UserId,
                        ipAddress,
                        userAgent,
                        deviceIdentifier);

                    // Set session cookie
                    Response.Cookies.Append("SessionToken", sessionToken,
                        new CookieOptions
                        {
                            HttpOnly = true,
                            Secure = true,
                            SameSite = SameSiteMode.Strict,
                            Expires = DateTimeOffset.UtcNow.AddMinutes(30)
                        });

                    // Log multiple login detection if found
                    if (multipleLoginCheck.HasMultipleLogins)
                    {
                        var deviceNames = string.Join(", ", 
                            multipleLoginCheck.OtherSessions.Select(s => 
                                $"{_sessionService.GetDeviceDisplayName(s.UserAgent ?? "Unknown")} ({_sessionService.GetBrowserName(s.UserAgent ?? "Unknown")})"));

                        await _auditService.LogActivityAsync(
                            result.User.UserId,
                            $"Multiple login detected after 2FA - Active sessions: {multipleLoginCheck.ActiveSessionCount + 1}. Other devices: {deviceNames}",
                            "MULTIPLE_LOGIN_DETECTED",
                            ipAddress,
                            userAgent,
                            GetDeviceName());

                        TempData["SecurityWarning"] = $"You are logged in from {multipleLoginCheck.ActiveSessionCount + 1} device(s). " +
                            $"Other active session(s): {deviceNames}";
                    }

                    // Log login activity
                    await _auditService.LogActivityAsync(
                        result.User.UserId,
                        $"User logged in with 2FA (reCAPTCHA score: {recaptchaScore:F2})",
                        "LOGIN_2FA",
                        ipAddress,
                        userAgent,
                        GetDeviceName());

                    return RedirectToAction("Home", "Dashboard");
                }
                else
                {
                    // Log failed 2FA attempt
                    await _auditService.LogActivityAsync(
                        result.User.UserId,
                        "Failed 2FA verification attempt",
                        "FAILED_2FA",
                        ipAddress,
                        userAgent,
                        GetDeviceName());

                    ModelState.AddModelError("", "Invalid verification code. Please try again.");
                    ViewBag.Email = email;
                    TempData["2FA_Email"] = email;
                    TempData["2FA_RecaptchaScore"] = recaptchaScore.ToString("F2");
                    return View();
                }
            }

            return RedirectToAction("Login");
        }

        [HttpGet]
        public async Task<IActionResult> ResetPassword(string token)
        {
            if (string.IsNullOrWhiteSpace(token))
            {
                TempData["ErrorMessage"] = "Invalid or missing reset token";
                return RedirectToAction("ForgotPassword");
            }

            var validation = await _passwordResetService.ValidateResetTokenAsync(token);

            if (!validation.Success)
            {
                TempData["ErrorMessage"] = validation.Message;
                return RedirectToAction("ForgotPassword");
            }

            var model = new ResetPasswordViewModel { Token = token };
            return View(model);
        }

        [HttpPost]
        [ValidateAntiForgeryToken]
        public async Task<IActionResult> ResetPassword(ResetPasswordViewModel model)
        {
            if (!ModelState.IsValid)
                return View(model);

            if (string.IsNullOrWhiteSpace(model.Token))
            {
                ModelState.AddModelError("", "Invalid reset token");
                return View(model);
            }

            if (model.Password != model.ConfirmPassword)
            {
                ModelState.AddModelError("", "Passwords do not match");
                return View(model);
            }

            var result = await _passwordResetService.ResetPasswordAsync(
                model.Token,
                model.Password,
                _passwordService);

            if (result.Success)
            {
                var ipAddress = GetClientIpAddress();
                await _auditService.LogActivityAsync(
                    0,
                    "Password reset successful",
                    "PASSWORD_RESET_SUCCESS",
                    ipAddress,
                    Request.Headers["User-Agent"].ToString(),
                    GetDeviceName());

                TempData["SuccessMessage"] = result.Message;
                return RedirectToAction("Login");
            }

            ModelState.AddModelError("", result.Message);
            return View(model);
        }

        private string GetClientIpAddress()
        {
            var ipAddress = Request.HttpContext.Connection.RemoteIpAddress?.ToString();
            return ipAddress ?? "Unknown";
        }

        private string GetDeviceName()
        {
            var userAgent = Request.Headers["User-Agent"].ToString();
            // Simple device detection - you can enhance this with a library
            if (userAgent.Contains("Mobile"))
                return "Mobile";
            if (userAgent.Contains("Tablet"))
                return "Tablet";
            return "Desktop";
        }

        private string GetDeviceIdentifier()
        {
            // Generate a unique identifier based on browser fingerprint
            var userAgent = Request.Headers["User-Agent"].ToString();
            var acceptLanguage = Request.Headers["Accept-Language"].ToString();
            var fingerprint = $"{userAgent}|{acceptLanguage}";

            using (var sha256 = System.Security.Cryptography.SHA256.Create())
            {
                var hashedBytes = sha256.ComputeHash(System.Text.Encoding.UTF8.GetBytes(fingerprint));
                return Convert.ToBase64String(hashedBytes);
            }
        }
    }
}

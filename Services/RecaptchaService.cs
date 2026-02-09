using Newtonsoft.Json;

namespace Assignment1.Services
{
    public interface IRecaptchaService
    {
        Task<RecaptchaVerificationResult> VerifyTokenAsync(string token);
        bool IsScoreAcceptable(string action, double score);
    }

    public class RecaptchaVerificationResult
    {
        public bool Success { get; set; }
        public double Score { get; set; }
        public string Action { get; set; } = string.Empty;
        public DateTime ChallengeTs { get; set; }
        public string Hostname { get; set; } = string.Empty;
        public List<string> ErrorCodes { get; set; } = new List<string>();
    }

    public class RecaptchaResponse
    {
        [JsonProperty("success")]
        public bool Success { get; set; }

        [JsonProperty("score")]
        public double Score { get; set; }

        [JsonProperty("action")]
        public string Action { get; set; } = string.Empty;

        [JsonProperty("challenge_ts")]
        public string ChallengeTs { get; set; } = string.Empty;

        [JsonProperty("hostname")]
        public string Hostname { get; set; } = string.Empty;

        [JsonProperty("error-codes")]
        public List<string> ErrorCodes { get; set; } = new List<string>();
    }

    public class RecaptchaService : IRecaptchaService
    {
        private readonly IConfiguration _configuration;
        private readonly ILogger<RecaptchaService> _logger;
        private const string GoogleVerifyUrl = "https://www.google.com/recaptcha/api/siteverify";

        private readonly Dictionary<string, double> _scoreThresholds = new()
        {
            { "login", 0.5 },
            { "register", 0.7 },
            { "password_reset", 0.6 },
            { "contact", 0.5 }
        };

        public RecaptchaService(IConfiguration configuration, ILogger<RecaptchaService> logger)
        {
            _configuration = configuration;
            _logger = logger;
        }

        public async Task<RecaptchaVerificationResult> VerifyTokenAsync(string token)
        {
            try
            {
                var secretKey = _configuration["Recaptcha:SecretKey"];

                if (string.IsNullOrEmpty(secretKey))
                {
                    _logger.LogWarning("reCAPTCHA secret key not configured");
                    return new RecaptchaVerificationResult
                    {
                        Success = false,
                        ErrorCodes = new List<string> { "missing_secret_key" }
                    };
                }

                if (string.IsNullOrEmpty(token))
                {
                    _logger.LogWarning("reCAPTCHA token is empty");
                    return new RecaptchaVerificationResult
                    {
                        Success = false,
                        ErrorCodes = new List<string> { "missing_token" }
                    };
                }

                using (var client = new HttpClient())
                {
                    var request = new FormUrlEncodedContent(new[]
                    {
                        new KeyValuePair<string, string>("secret", secretKey),
                        new KeyValuePair<string, string>("response", token)
                    });

                    var response = await client.PostAsync(GoogleVerifyUrl, request);

                    if (!response.IsSuccessStatusCode)
                    {
                        _logger.LogError($"Google reCAPTCHA API returned status: {response.StatusCode}");
                        return new RecaptchaVerificationResult
                        {
                            Success = false,
                            ErrorCodes = new List<string> { "api_error" }
                        };
                    }

                    var jsonContent = await response.Content.ReadAsStringAsync();
                    var result = JsonConvert.DeserializeObject<RecaptchaResponse>(jsonContent);

                    if (result == null)
                    {
                        _logger.LogError("Failed to deserialize reCAPTCHA response");
                        return new RecaptchaVerificationResult
                        {
                            Success = false,
                            ErrorCodes = new List<string> { "deserialization_error" }
                        };
                    }

                    var verificationResult = new RecaptchaVerificationResult
                    {
                        Success = result.Success,
                        Score = result.Score,
                        Action = result.Action,
                        ChallengeTs = !string.IsNullOrEmpty(result.ChallengeTs) 
                            ? DateTime.Parse(result.ChallengeTs) 
                            : DateTime.UtcNow,
                        Hostname = result.Hostname,
                        ErrorCodes = result.ErrorCodes ?? new List<string>()
                    };

                    _logger.LogInformation($"reCAPTCHA verification - Action: {verificationResult.Action}, Score: {verificationResult.Score}, Success: {verificationResult.Success}");

                    return verificationResult;
                }
            }
            catch (Exception ex)
            {
                _logger.LogError($"Error verifying reCAPTCHA token: {ex.Message}");
                return new RecaptchaVerificationResult
                {
                    Success = false,
                    ErrorCodes = new List<string> { "exception", ex.Message }
                };
            }
        }

        public bool IsScoreAcceptable(string action, double score)
        {
            if (string.IsNullOrEmpty(action))
                return false;

            var threshold = _scoreThresholds.ContainsKey(action.ToLower())
                ? _scoreThresholds[action.ToLower()]
                : 0.5;

            var isAcceptable = score >= threshold;

            _logger.LogInformation($"reCAPTCHA score validation - Action: {action}, Score: {score}, Threshold: {threshold}, Acceptable: {isAcceptable}");

            return isAcceptable;
        }
    }
}

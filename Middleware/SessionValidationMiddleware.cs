using Assignment1.Services;

namespace Assignment1.Middleware
{
    public class SessionValidationMiddleware
    {
        private readonly RequestDelegate _next;
        private readonly ILogger<SessionValidationMiddleware> _logger;

        public SessionValidationMiddleware(RequestDelegate next, ILogger<SessionValidationMiddleware> logger)
        {
            _next = next;
            _logger = logger;
        }

        public async Task InvokeAsync(HttpContext context, ISessionService sessionService)
        {
            // Check if this is a request that requires authentication
            var path = context.Request.Path.Value?.ToLowerInvariant() ?? "";

            if (RequiresAuthentication(path))
            {
                if (!context.Request.Cookies.TryGetValue("SessionToken", out var sessionToken))
                {
                    _logger.LogWarning("Request without session token to protected resource: {Path}", path);
                    context.Response.Redirect("/Auth/Login");
                    return;
                }

                var isValidSession = await sessionService.ValidateSessionAsync(sessionToken);
                if (!isValidSession)
                {
                    _logger.LogWarning("Invalid or expired session token");
                    context.Response.Cookies.Delete("SessionToken");
                    context.Response.Redirect("/Auth/Login");
                    return;
                }

                // Store user info in context for use in controllers
                var session = await sessionService.GetSessionAsync(sessionToken);
                if (session != null)
                {
                    context.Items["UserId"] = session.UserId;
                    context.Items["SessionToken"] = sessionToken;
                }
            }

            await _next(context);
        }

        private bool RequiresAuthentication(string path)
        {
            var publicPaths = new[]
            {
                "/auth/login",
                "/auth/register",
                "/error",
                "/",
                "/css",
                "/js",
                "/images"
            };

            return !publicPaths.Any(p => path.StartsWith(p));
        }
    }
}

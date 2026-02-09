using Assignment1.Data;
using Assignment1.Middleware;
using Assignment1.Services;
using Microsoft.EntityFrameworkCore;
using Serilog;
using Serilog.Sinks.MSSqlServer;

var builder = WebApplication.CreateBuilder(args);

// Configure Serilog for audit logging
var loggerConfig = new LoggerConfiguration()
    .MinimumLevel.Information()
    .WriteTo.Console();

// Try to add SQL Server sink, but don't fail if database doesn't exist yet
try
{
    var connectionString = builder.Configuration.GetConnectionString("DefaultConnection");
    loggerConfig.WriteTo.MSSqlServer(
     connectionString: connectionString,
   sinkOptions: new MSSqlServerSinkOptions
        {
         TableName = "AuditLogs",
       SchemaName = "dbo",
            AutoCreateSqlTable = true,
        BatchPostingLimit = 100,
  BatchPeriod = TimeSpan.FromSeconds(5)
        },
        restrictedToMinimumLevel: Serilog.Events.LogEventLevel.Warning);
}
catch (Exception ex)
{
    Console.WriteLine($"Warning: Could not configure SQL Server logging sink. Logs will only be written to console. Error: {ex.Message}");
}

Log.Logger = loggerConfig.CreateLogger();

builder.Host.UseSerilog();

try
{
    Log.Information("Starting Ace Job Agency application...");

    // Add services to the container
    builder.Services.AddControllersWithViews();

    // Add Entity Framework
    builder.Services.AddDbContext<ApplicationDbContext>(options =>
   options.UseSqlServer(builder.Configuration.GetConnectionString("DefaultConnection")));

    // Add custom services
    builder.Services.AddScoped<IEncryptionService, EncryptionService>();
    builder.Services.AddScoped<IPasswordService, PasswordService>();
    builder.Services.AddScoped<IInputValidationService, InputValidationService>();
    builder.Services.AddScoped<IAuthService, AuthService>();
    builder.Services.AddScoped<ISessionService, SessionService>();
    builder.Services.AddScoped<IAuditService, AuditService>();
    builder.Services.AddScoped<IPasswordResetService, PasswordResetService>();
    builder.Services.AddScoped<IEmailService, EmailService>();
    builder.Services.AddScoped<IRecaptchaService, RecaptchaService>();
    builder.Services.AddScoped<ITwoFactorService, TwoFactorService>();

    // Add CSRF protection
    builder.Services.AddAntiforgery(options =>
    {
        options.HeaderName = "X-CSRF-TOKEN";
        options.FormFieldName = "__RequestVerificationToken";
    });

    // Add session
    builder.Services.AddSession(options =>
    {
        options.IdleTimeout = TimeSpan.FromMinutes(30);
        options.Cookie.HttpOnly = true;
        options.Cookie.SecurePolicy = CookieSecurePolicy.Always;
        options.Cookie.SameSite = SameSiteMode.Strict;
    });

    // Add data protection
    builder.Services.AddDataProtection();

    var app = builder.Build();

    // Configure the HTTP request pipeline
    if (!app.Environment.IsDevelopment())
    {
        app.UseExceptionHandler("/Error");
        app.UseHsts();
    }
    else
    {
        app.UseDeveloperExceptionPage();
    }

    app.UseHttpsRedirection();
    app.UseStaticFiles();

    app.UseRouting();

    // Add security headers middleware
    app.Use(async (context, next) =>
    {
        context.Response.Headers["X-Content-Type-Options"] = "nosniff";
        context.Response.Headers["X-Frame-Options"] = "DENY";
        context.Response.Headers["X-XSS-Protection"] = "1; mode=block";
        context.Response.Headers["Referrer-Policy"] = "strict-origin-when-cross-origin";
        context.Response.Headers["Content-Security-Policy"] =
            "default-src 'self'; " +
            "script-src 'self' 'unsafe-inline' https://www.google.com/recaptcha/ https://www.gstatic.com/recaptcha/ https://code.jquery.com https://cdn.jsdelivr.net; " +
            "style-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net https://cdnjs.cloudflare.com; " +
            "font-src 'self' https://cdnjs.cloudflare.com; " +
            "img-src 'self' data: https://api.qrserver.com https://chart.googleapis.com; " +
            "frame-src https://www.google.com/recaptcha/; " +
            "connect-src 'self';";
        await next();
    });

    app.UseSession();
    app.UseAuthentication();
    app.UseAuthorization();

    // Add session validation middleware
    app.UseMiddleware<SessionValidationMiddleware>();

    app.MapControllerRoute(
        name: "default",
        pattern: "{controller=Auth}/{action=Login}/{id?}");

    app.MapControllerRoute(
        name: "error",
        pattern: "error/{statusCode}");

    // Seed demo account
    using (var scope = app.Services.CreateScope())
    {
        var services = scope.ServiceProvider;
        try
        {
            var context = services.GetRequiredService<ApplicationDbContext>();
            var configuration = services.GetRequiredService<IConfiguration>();
            await DbInitializer.SeedDemoAccount(context, configuration);
        }
        catch (Exception ex)
        {
            var seederLogger = services.GetRequiredService<ILogger<Program>>();
            seederLogger.LogError(ex, "An error occurred while seeding the demo account.");
        }
    }

    // Log application URLs
    var logger = app.Services.GetRequiredService<ILogger<Program>>();
    foreach (var address in app.Urls)
    {
        logger.LogInformation("?? Application running at: {Url}", address);
    }

    logger.LogInformation("?? Access the application at: https://localhost:7259");
    logger.LogInformation("?? Login page: https://localhost:7259/Auth/Login");
    logger.LogInformation("?? Register page: https://localhost:7259/Auth/Register");

    app.Run();
}
catch (Exception ex)
{
    Log.Fatal(ex, "Application terminated unexpectedly");
}
finally
{
    Log.CloseAndFlush();
}

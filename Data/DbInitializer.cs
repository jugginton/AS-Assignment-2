using Assignment1.Models;
using Assignment1.Services;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Configuration;

namespace Assignment1.Data
{
    public static class DbInitializer
    {
        public static async Task SeedDemoAccount(ApplicationDbContext context, IConfiguration configuration)
        {
            // Check if demo account already exists
            var demoExists = await context.Users.AnyAsync(u => u.Email == "demo@aceagency.com");
            
            if (demoExists)
            {
                Console.WriteLine("? Demo account already exists");
                return;
            }

            Console.WriteLine("?? Creating demo account...");

            // Create services
            var passwordService = new PasswordService();
            var encryptionService = new EncryptionService(configuration);

            // Create demo user
            var demoUser = new User
            {
                FirstName = "Demo",
                LastName = "User",
                Gender = "Male",
                EncryptedNRIC = encryptionService.Encrypt("S1234567D"),
                Email = "demo@aceagency.com",
                PasswordHash = passwordService.HashPassword("Demo@12345"),
                DateOfBirth = new DateTime(1990, 1, 1),
                WhoAmI = "This is a demo account for testing the Ace Job Agency application. This account demonstrates all the security features including password hashing, NRIC encryption, audit logging, and session management.",
                RegistrationDate = DateTime.UtcNow,
                IsLocked = false,
                FailedLoginAttempts = 0,
                IsEmailConfirmed = true,
                TwoFactorEnabled = false,
                LastLoginDate = null,
                LockoutEndTime = null,
                ResumeFilePath = null
            };

            context.Users.Add(demoUser);
            await context.SaveChangesAsync();

            Console.WriteLine("? Demo account created successfully!");
            Console.WriteLine("   Email: demo@aceagency.com");
            Console.WriteLine("   Password: Demo@12345");
        }
    }
}

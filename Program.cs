using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;
using Microsoft.IdentityModel.Tokens;
using SafeVault.Data;
using SafeVault.Models;
using SafeVault.Services;
using SafeVault.Authorization;
using SafeVault.Authorization.Handlers;
using SafeVault.Authorization.Requirements;
using SafeVault.Authorization.BusinessRules;
using SafeVault.Authorization.Middleware;
using SafeVault.Extensions;
using System.Text;
using SafeVault.Attributes;
using Microsoft.AspNetCore.HttpsPolicy;

var builder = WebApplication.CreateBuilder(args);

// Add services to the container.
builder.Services.AddControllersWithViews();

// Add secure password services
builder.Services.AddSecurePasswordServices(builder.Configuration);

// Configure HTTPS and security headers
builder.Services.AddHttpsRedirection(options =>
{
    options.RedirectStatusCode = StatusCodes.Status308PermanentRedirect;
    options.HttpsPort = 443;
});

// Add HSTS (HTTP Strict Transport Security)
builder.Services.AddHsts(options =>
{
    options.Preload = true;
    options.IncludeSubDomains = true;
    options.MaxAge = TimeSpan.FromDays(365); // 1 year
});

// Add Entity Framework and Identity
builder.Services.AddDbContext<ApplicationDbContext>(options =>
    options.UseSqlServer(builder.Configuration.GetConnectionString("DefaultConnection")));

builder.Services.AddIdentity<ApplicationUser, ApplicationRole>(options =>
{
    // Password settings
    options.Password.RequireDigit = true;
    options.Password.RequireLowercase = true;
    options.Password.RequireNonAlphanumeric = true;
    options.Password.RequireUppercase = true;
    options.Password.RequiredLength = 8;
    options.Password.RequiredUniqueChars = 1;

    // Lockout settings
    options.Lockout.DefaultLockoutTimeSpan = TimeSpan.FromMinutes(15);
    options.Lockout.MaxFailedAccessAttempts = 5;
    options.Lockout.AllowedForNewUsers = true;

    // User settings
    options.User.AllowedUserNameCharacters = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-._@+";
    options.User.RequireUniqueEmail = true;

    // Sign in settings
    options.SignIn.RequireConfirmedAccount = false;
    options.SignIn.RequireConfirmedEmail = false;
    options.SignIn.RequireConfirmedPhoneNumber = false;
})
.AddEntityFrameworkStores<ApplicationDbContext>()
.AddDefaultTokenProviders()
.AddDefaultUI();

// Configure cookie settings with enhanced security
builder.Services.ConfigureApplicationCookie(options =>
{
    options.LoginPath = "/Identity/Account/Login";
    options.LogoutPath = "/Identity/Account/Logout";
    options.AccessDeniedPath = "/Identity/Account/AccessDenied";
    options.ExpireTimeSpan = TimeSpan.FromMinutes(60);
    options.SlidingExpiration = true;
    
    // Enhanced cookie security
    options.Cookie.HttpOnly = true;
    options.Cookie.SecurePolicy = CookieSecurePolicy.Always; // Require HTTPS
    options.Cookie.SameSite = SameSiteMode.Strict;
    options.Cookie.IsEssential = true;
    options.Cookie.Name = "SafeVault.Auth";
    
    // Additional security settings
    options.ReturnUrlParameter = "returnUrl";
    options.Events.OnRedirectToLogin = context =>
    {
        // Ensure HTTPS for login redirects
        if (!context.Request.IsHttps)
        {
            var httpsUrl = $"https://{context.Request.Host}{context.RedirectUri}";
            context.Response.Redirect(httpsUrl);
        }
        else
        {
            context.Response.Redirect(context.RedirectUri);
        }
        return Task.CompletedTask;
    };
});

// Configure JWT settings
var jwtSettings = builder.Configuration.GetSection("JwtSettings").Get<JwtSettings>()
                  ?? throw new InvalidOperationException("JWT settings not configured");

// Add JWT Authentication
builder.Services.AddAuthentication(options =>
{
    options.DefaultAuthenticateScheme = JwtBearerDefaults.AuthenticationScheme;
    options.DefaultChallengeScheme = JwtBearerDefaults.AuthenticationScheme;
    options.DefaultScheme = JwtBearerDefaults.AuthenticationScheme;
})
.AddJwtBearer(options =>
{
    options.SaveToken = true;
    options.RequireHttpsMetadata = true; // Enforce HTTPS for JWT metadata
    options.MetadataAddress = null; // Disable automatic metadata retrieval over HTTP
    options.TokenValidationParameters = new TokenValidationParameters
    {
        ValidateIssuer = jwtSettings.ValidateIssuer,
        ValidateAudience = jwtSettings.ValidateAudience,
        ValidateLifetime = jwtSettings.ValidateLifetime,
        ValidateIssuerSigningKey = jwtSettings.ValidateIssuerSigningKey,
        ValidIssuer = jwtSettings.Issuer,
        ValidAudience = jwtSettings.Audience,
        IssuerSigningKey = new SymmetricSecurityKey(Encoding.UTF8.GetBytes(jwtSettings.SecretKey)),
        ClockSkew = TimeSpan.FromMinutes(jwtSettings.ClockSkew)
    };

    // Add JWT events for enhanced security
    options.Events = new JwtBearerEvents
    {
        OnAuthenticationFailed = context =>
        {
            var logger = context.HttpContext.RequestServices.GetRequiredService<ILogger<Program>>();
            logger.LogWarning("JWT Authentication failed: {Exception}", context.Exception.Message);
            return Task.CompletedTask;
        },
        OnTokenValidated = context =>
        {
            var logger = context.HttpContext.RequestServices.GetRequiredService<ILogger<Program>>();
            var userId = context.Principal?.FindFirst("userId")?.Value;
            logger.LogInformation("JWT token validated for user: {UserId}", userId);
            return Task.CompletedTask;
        },
        OnChallenge = context =>
        {
            var logger = context.HttpContext.RequestServices.GetRequiredService<ILogger<Program>>();
            logger.LogWarning("JWT Challenge: {Error} - {ErrorDescription}", context.Error, context.ErrorDescription);
            return Task.CompletedTask;
        }
    };
});

// Register JWT services with refresh token support
builder.Services.AddScoped<IRefreshTokenService, RefreshTokenService>();
builder.Services.AddScoped<ISecureJwtTokenService, SecureJwtTokenService>();
builder.Services.AddScoped<IJwtTokenService>(provider => provider.GetRequiredService<ISecureJwtTokenService>());

// Register role seeder service
builder.Services.AddScoped<IRoleSeederService, RoleSeederService>();

// Register all authorization handlers
builder.Services.AddScoped<IAuthorizationHandler, MinimumRoleHandler>();
builder.Services.AddScoped<IAuthorizationHandler, ResourceOwnerHandler>();
builder.Services.AddScoped<IAuthorizationHandler, PermissionHandler>();
builder.Services.AddScoped<IAuthorizationHandler, DepartmentHandler>();
builder.Services.AddScoped<IAuthorizationHandler, WorkingHoursHandler>();
builder.Services.AddScoped<IAuthorizationHandler, SecurityLevelHandler>();
builder.Services.AddScoped<IAuthorizationHandler, RecentAuthenticationHandler>();
builder.Services.AddScoped<IAuthorizationHandler, MfaHandler>();
builder.Services.AddScoped<IAuthorizationHandler, IpAddressHandler>();
builder.Services.AddScoped<IAuthorizationHandler, AgeHandler>();
builder.Services.AddScoped<IAuthorizationHandler, RoleHierarchyHandler>();
builder.Services.AddScoped<IAuthorizationHandler, PasswordAgeHandler>();
builder.Services.AddScoped<IAuthorizationHandler, TrustedDeviceHandler>();
builder.Services.AddScoped<IAuthorizationHandler, CompositeHandler>();

// Register business rules service
builder.Services.AddScoped<IRoleBasedBusinessRules, RoleBasedBusinessRules>();

// Register custom services (keep existing for backward compatibility)
builder.Services.AddScoped<LoginManagers>();

// Add HttpContextAccessor for IP address handling
builder.Services.AddHttpContextAccessor();

// Configure authorization policies
builder.Services.AddAuthorization(options =>
{
    // Basic role policies
    options.AddPolicy(AuthorizationPolicies.AdminOnly, policy => 
        policy.RequireRole(RoleConstants.Admin));
    
    options.AddPolicy(AuthorizationPolicies.UserOrAdmin, policy => 
        policy.RequireRole(RoleConstants.Admin, RoleConstants.User));
    
    options.AddPolicy(AuthorizationPolicies.AuthenticatedUser, policy => 
        policy.RequireAuthenticatedUser());

    // Permission-based policies
    options.AddPolicy(AuthorizationPolicies.CanManageUsers, policy =>
        policy.Requirements.Add(new PermissionRequirement(AuthorizationPermissions.CreateUser)));
    
    options.AddPolicy(AuthorizationPolicies.CanViewReports, policy =>
        policy.Requirements.Add(new PermissionRequirement(AuthorizationPermissions.ViewReports)));

    // Resource-based policies
    options.AddPolicy(AuthorizationPolicies.CanEditOwnData, policy =>
        policy.Requirements.Add(new ResourceOwnerRequirement()));

    // Time-based policies
    options.AddPolicy(AuthorizationPolicies.WorkingHours, policy =>
        policy.Requirements.Add(new WorkingHoursRequirement(
            new TimeSpan(8, 0, 0), 
            new TimeSpan(18, 0, 0),
            DayOfWeek.Monday, DayOfWeek.Tuesday, DayOfWeek.Wednesday, 
            DayOfWeek.Thursday, DayOfWeek.Friday)));

    options.AddPolicy(AuthorizationPolicies.RecentlyAuthenticated, policy =>
        policy.Requirements.Add(new RecentAuthenticationRequirement(TimeSpan.FromHours(1))));

    // Security policies
    options.AddPolicy(AuthorizationPolicies.RequireStrongAuth, policy =>
        policy.Requirements.Add(new CompositeRequirement(true,
            new MfaRequirement(),
            new RecentAuthenticationRequirement(TimeSpan.FromMinutes(30)),
            new SecurityLevelRequirement(SecurityLevels.High))));

    options.AddPolicy(AuthorizationPolicies.RequireAdminFromSecureLocation, policy =>
        policy.Requirements.Add(new CompositeRequirement(true,
            new RoleHierarchyRequirement(RoleConstants.Admin),
            new IpAddressRequirement("192.168.1.0/24", "10.0.0.0/8"))));

    // Department-specific policies
    options.AddPolicy($"Department_{AuthorizationDepartments.HR}", policy =>
        policy.Requirements.Add(new DepartmentRequirement(AuthorizationDepartments.HR)));
    
    options.AddPolicy($"Department_{AuthorizationDepartments.Finance}", policy =>
        policy.Requirements.Add(new DepartmentRequirement(AuthorizationDepartments.Finance)));
    
    options.AddPolicy($"Department_{AuthorizationDepartments.IT}", policy =>
        policy.Requirements.Add(new DepartmentRequirement(AuthorizationDepartments.IT)));
    
    options.AddPolicy($"Department_{AuthorizationDepartments.Security}", policy =>
        policy.Requirements.Add(new DepartmentRequirement(AuthorizationDepartments.Security)));
    
    options.AddPolicy($"Department_{AuthorizationDepartments.Operations}", policy =>
        policy.Requirements.Add(new DepartmentRequirement(AuthorizationDepartments.Operations)));

    // Permission-specific policies
    foreach (var field in typeof(AuthorizationPermissions).GetFields())
    {
        if (field.IsStatic && field.FieldType == typeof(string))
        {
            var permission = field.GetValue(null) as string;
            if (!string.IsNullOrEmpty(permission))
            {
                options.AddPolicy($"Permission_{permission.Replace(".", "_")}", policy =>
                    policy.Requirements.Add(new PermissionRequirement(permission)));
            }
        }
    }

    // Security level policies
    options.AddPolicy($"SecurityLevel_{SecurityLevels.Low}", policy =>
        policy.Requirements.Add(new SecurityLevelRequirement(SecurityLevels.Low)));
    
    options.AddPolicy($"SecurityLevel_{SecurityLevels.Medium}", policy =>
        policy.Requirements.Add(new SecurityLevelRequirement(SecurityLevels.Medium)));
    
    options.AddPolicy($"SecurityLevel_{SecurityLevels.High}", policy =>
        policy.Requirements.Add(new SecurityLevelRequirement(SecurityLevels.High)));
    
    options.AddPolicy($"SecurityLevel_{SecurityLevels.Critical}", policy =>
        policy.Requirements.Add(new SecurityLevelRequirement(SecurityLevels.Critical)));
});

// Add anti-forgery protection with HTTPS enforcement
builder.Services.AddAntiforgery(options =>
{
    options.Cookie.HttpOnly = true;
    options.Cookie.SecurePolicy = CookieSecurePolicy.Always; // Require HTTPS
    options.Cookie.SameSite = SameSiteMode.Strict;
    options.Cookie.Name = "SafeVault.AntiForgery";
    options.RequireSsl = true; // Require SSL/TLS
});

// Configure security headers
builder.Services.Configure<SecurityHeadersOptions>(builder.Configuration.GetSection("Security"));

// Add security headers middleware
builder.Services.AddScoped<SecurityHeadersMiddleware>();

var app = builder.Build();

// Seed roles and default users
using (var scope = app.Services.CreateScope())
{
    try
    {
        var roleSeeder = scope.ServiceProvider.GetRequiredService<IRoleSeederService>();
        await roleSeeder.SeedRolesAsync();
        await roleSeeder.SeedDefaultUsersAsync();
    }
    catch (Exception ex)
    {
        var logger = scope.ServiceProvider.GetRequiredService<ILogger<Program>>();
        logger.LogError(ex, "An error occurred while seeding roles and users");
    }
}

// Configure the HTTP request pipeline with security enhancements
if (!app.Environment.IsDevelopment())
{
    app.UseExceptionHandler("/Home/Error");
    // Use HSTS for production (HTTP Strict Transport Security)
    app.UseHsts();
}
else
{
    // Even in development, redirect to HTTPS for security testing
    app.UseDeveloperExceptionPage();
}

// Security headers middleware (must be early in pipeline)
app.UseMiddleware<SecurityHeadersMiddleware>();

// Force HTTPS redirection for all requests
app.UseHttpsRedirection();

// Serve static files with security headers
app.UseStaticFiles(new StaticFileOptions
{
    OnPrepareResponse = context =>
    {
        // Add security headers to static files
        var headers = context.Context.Response.Headers;
        headers["X-Content-Type-Options"] = "nosniff";
        headers["X-Frame-Options"] = "DENY";
        headers["Referrer-Policy"] = "strict-origin-when-cross-origin";
        
        // Cache control for static assets
        if (context.File.Name.EndsWith(".js") || context.File.Name.EndsWith(".css"))
        {
            headers["Cache-Control"] = "public,max-age=31536000,immutable";
        }
    }
});

app.UseRouting();

// Authentication and authorization pipeline
app.UseAuthentication();
app.UseSecureAuthorization(); // Use the secure version
app.UseAuthorization();

app.MapControllerRoute(
    name: "default",
    pattern: "{controller=Home}/{action=Index}/{id?}");

app.MapRazorPages();

app.Run();
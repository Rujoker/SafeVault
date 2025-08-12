using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using SafeVault.Models;
using SafeVault.Utils;
using System.Security.Claims;

namespace SafeVault.Controllers;

public class AccountController : Controller
{
    private readonly LoginManagers _loginManager;
    private readonly ILogger<AccountController> _logger;

    public AccountController(LoginManagers loginManager, ILogger<AccountController> logger)
    {
        _loginManager = loginManager;
        _logger = logger;
    }

    [HttpGet]
    [AllowAnonymous]
    public IActionResult Login(string? returnUrl = null)
    {
        ViewBag.ReturnUrl = returnUrl;
        return View();
    }

    [HttpPost]
    [AllowAnonymous]
    [ValidateAntiForgeryToken]
    public async Task<IActionResult> Login(LoginViewModel model, string? returnUrl = null)
    {
        ViewBag.ReturnUrl = returnUrl;

        if (!ModelState.IsValid)
        {
            return View(model);
        }

        try
        {
            if (!ValidationHelpers.IsValidInput(model.Username) || 
                !ValidationHelpers.IsValidInput(model.Password, "!@#$%^&*?"))
            {
                ModelState.AddModelError(string.Empty, "Invalid input format.");
                _logger.LogWarning("Invalid input format during login attempt for user: {Username}", model.Username);
                return View(model);
            }

            var loginResult = await _loginManager.LoginUserAsync(model.Username, model.Password);

            if (loginResult)
            {
                var claims = new List<Claim>
                {
                    new(ClaimTypes.Name, model.Username),
                    new(ClaimTypes.NameIdentifier, model.Username),
                    new("LastLogin", DateTime.UtcNow.ToString())
                };

                var claimsIdentity = new ClaimsIdentity(claims, CookieAuthenticationDefaults.AuthenticationScheme);
                var authProperties = new AuthenticationProperties
                {
                    IsPersistent = model.RememberMe,
                    ExpiresUtc = model.RememberMe ? DateTime.UtcNow.AddDays(30) : DateTime.UtcNow.AddMinutes(60)
                };

                await HttpContext.SignInAsync(
                    CookieAuthenticationDefaults.AuthenticationScheme,
                    new ClaimsPrincipal(claimsIdentity),
                    authProperties);

                _logger.LogInformation("User {Username} successfully logged in", model.Username);

                if (!string.IsNullOrEmpty(returnUrl) && Url.IsLocalUrl(returnUrl))
                {
                    return Redirect(returnUrl);
                }

                return RedirectToAction("Index", "Home");
            }

            ModelState.AddModelError(string.Empty, "Invalid username or password.");
            _logger.LogWarning("Failed login attempt for user: {Username}", model.Username);
            return View(model);
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Error during login process for user: {Username}", model.Username);
            ModelState.AddModelError(string.Empty, "An error occurred during login. Please try again.");
            return View(model);
        }
    }

    [HttpPost]
    [Authorize]
    [ValidateAntiForgeryToken]
    public async Task<IActionResult> Logout()
    {
        var username = User.Identity?.Name;
        
        await HttpContext.SignOutAsync(CookieAuthenticationDefaults.AuthenticationScheme);
        
        _logger.LogInformation("User {Username} logged out", username);
        
        return RedirectToAction("Index", "Home");
    }

    [HttpGet]
    [Authorize]
    public IActionResult Profile()
    {
        var username = User.Identity?.Name;
        var lastLogin = User.Claims.FirstOrDefault(c => c.Type == "LastLogin")?.Value;

        ViewBag.Username = username;
        ViewBag.LastLogin = lastLogin;

        return View();
    }

    [HttpGet]
    [AllowAnonymous]
    public IActionResult Register()
    {
        return View();
    }

    [HttpPost]
    [AllowAnonymous]
    [ValidateAntiForgeryToken]
    public async Task<IActionResult> Register(RegisterViewModel model)
    {
        if (!ModelState.IsValid)
        {
            return View(model);
        }

        try
        {
            if (!ValidationHelpers.IsValidInput(model.Username) || 
                !ValidationHelpers.IsValidInput(model.Email) ||
                !ValidationHelpers.IsValidInput(model.Password, "!@#$%^&*?"))
            {
                ModelState.AddModelError(string.Empty, "Invalid input format.");
                _logger.LogWarning("Invalid input format during registration attempt for user: {Username}", model.Username);
                return View(model);
            }

            var result = await _loginManager.RegisterUserAsync(model.Username, model.Email, model.Password);

            if (result.Success)
            {
                _logger.LogInformation("User {Username} registered successfully", model.Username);
                TempData["SuccessMessage"] = "Registration successful! You can now log in.";
                return RedirectToAction("Login");
            }

            ModelState.AddModelError(string.Empty, result.ErrorMessage);
            return View(model);
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Error during registration process for user: {Username}", model.Username);
            ModelState.AddModelError(string.Empty, "An error occurred during registration. Please try again.");
            return View(model);
        }
    }
}
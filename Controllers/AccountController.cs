using AutenticacionSeguraApp.Services;
using AutenticacionSeguraApp.ViewModels;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;

namespace AutenticacionSeguraApp.Controllers
{
    public class AccountController : Controller
    {
        private readonly IUserService _userService;
        private readonly IEmailService _emailService;
        private readonly ILogger<AccountController> _logger;

        public AccountController(
            IUserService userService,
            IEmailService emailService,
            ILogger<AccountController> logger)
        {
            _userService = userService;
            _emailService = emailService;
            _logger = logger;
        }

        [HttpGet]
        public IActionResult Register()
        {
            if (User.Identity?.IsAuthenticated == true)
            {
                return RedirectToAction(nameof(Profile));
            }
            return View();
        }

        [HttpPost]
        [ValidateAntiForgeryToken]
        public async Task<IActionResult> Register(RegisterViewModel model)
        {
            if (!ModelState.IsValid)
            {
                return View(model);
            }

            var (succeeded, errors) = await _userService.RegisterUserAsync(model.NombreCompleto, model.Email, model.Password);
            if (succeeded)
            {
                TempData["SuccessMessage"] = "¡Cuenta creada exitosamente! Ahora puede iniciar sesión con sus credenciales.";
                return RedirectToAction(nameof(Login));
            }

            foreach (var error in errors)
            {
                ModelState.AddModelError(string.Empty, error);
            }

            return View(model);
        }

        [HttpGet]
        public IActionResult Login(string? returnUrl = null)
        {
            if (User.Identity?.IsAuthenticated == true)
            {
                return RedirectToAction(nameof(Profile));
            }
            ViewData["ReturnUrl"] = returnUrl;
            return View();
        }

        [HttpPost]
        [ValidateAntiForgeryToken]
        public async Task<IActionResult> Login(LoginViewModel model, string? returnUrl = null)
        {
            ViewData["ReturnUrl"] = returnUrl;
            if (!ModelState.IsValid)
            {
                return View(model);
            }

            var result = await _userService.LoginUserAsync(model.Email, model.Password, model.RememberMe);

            if (result.Succeeded)
            {
                _logger.LogInformation("Usuario autenticado exitosamente: {Email}", model.Email);
                if (!string.IsNullOrEmpty(returnUrl) && Url.IsLocalUrl(returnUrl))
                {
                    return Redirect(returnUrl);
                }
                return RedirectToAction(nameof(Profile));
            }

            if (result.IsLockedOut)
            {
                _logger.LogWarning("Cuenta bloqueada temporalmente: {Email}", model.Email);
                ModelState.AddModelError(string.Empty, "La cuenta ha sido bloqueada temporalmente debido a múltiples intentos fallidos. Intente nuevamente en unos minutos.");
                return View(model);
            }

            if (result.IsNotAllowed)
            {
                ModelState.AddModelError(string.Empty, "Su cuenta se encuentra inactiva o deshabilitada. Comuníquese con el administrador del sistema.");
                return View(model);
            }

            // Mensaje genérico de error ante fallas de autenticación
            ModelState.AddModelError(string.Empty, "Credenciales incorrectas. Verifique su correo y contraseña.");
            return View(model);
        }

        [HttpPost]
        [ValidateAntiForgeryToken]
        [Authorize]
        public async Task<IActionResult> Logout()
        {
            await _userService.LogoutUserAsync();
            return RedirectToAction(nameof(Login));
        }

        [HttpGet]
        public IActionResult ForgotPassword()
        {
            return View();
        }

        [HttpPost]
        [ValidateAntiForgeryToken]
        public async Task<IActionResult> ForgotPassword(ForgotPasswordViewModel model)
        {
            if (!ModelState.IsValid)
            {
                return View(model);
            }

            var (succeeded, token) = await _userService.GeneratePasswordResetTokenAsync(model.Email);
            if (succeeded && token != null)
            {
                // Generar URL absoluta de reseteo
                var resetUrl = Url.Action("ResetPassword", "Account", new { token, email = model.Email }, Request.Scheme);

                string body = $@"
                    <h2>Recuperación de Contraseña - Taller Automotriz</h2>
                    <p>Estimado usuario,</p>
                    <p>Hemos recibido una solicitud para restablecer su contraseña de acceso.</p>
                    <p>Para crear una nueva contraseña, por favor haga clic en el siguiente enlace:</p>
                    <p><a href='{resetUrl}' style='display:inline-block;padding:10px 20px;background-color:#0d6efd;color:#ffffff;text-decoration:none;border-radius:5px;'>Restablecer mi Contraseña</a></p>
                    <p>O copie y pegue la siguiente URL en su navegador:</p>
                    <p><a href='{resetUrl}'>{resetUrl}</a></p>
                    <br/>
                    <small>Este enlace contiene un token seguro temporal con tiempo de caducidad. Si usted no solicitó este cambio, ignore este mensaje.</small>";

                try
                {
                    await _emailService.SendEmailAsync(model.Email, "Restablecimiento de Contraseña", body);
                }
                catch (Exception ex)
                {
                    _logger.LogError(ex, "Error al enviar correo de recuperación a {Email}", model.Email);
                    TempData["ErrorMessage"] = "No se pudo conectar con el servidor SMTP de correo. Verifique la configuración de credenciales de envío.";
                    return View(model);
                }
            }

            // Por seguridad, se muestra mensaje de confirmación sin confirmar si existe o no el usuario
            return RedirectToAction(nameof(ForgotPasswordConfirmation));
        }

        [HttpGet]
        public IActionResult ForgotPasswordConfirmation()
        {
            return View();
        }

        [HttpGet]
        public IActionResult ResetPassword(string? token = null, string? email = null)
        {
            if (token == null || email == null)
            {
                return BadRequest("El token o el correo no son válidos para restablecer la contraseña.");
            }

            var model = new ResetPasswordViewModel { Token = token, Email = email };
            return View(model);
        }

        [HttpPost]
        [ValidateAntiForgeryToken]
        public async Task<IActionResult> ResetPassword(ResetPasswordViewModel model)
        {
            if (!ModelState.IsValid)
            {
                return View(model);
            }

            var (succeeded, errors) = await _userService.ResetPasswordAsync(model.Email, model.Token, model.Password);
            if (succeeded)
            {
                TempData["SuccessMessage"] = "Su contraseña ha sido restablecida exitosamente. Ya puede iniciar sesión con la nueva clave.";
                return RedirectToAction(nameof(Login));
            }

            foreach (var error in errors)
            {
                ModelState.AddModelError(string.Empty, error);
            }

            return View(model);
        }

        [HttpGet]
        [Authorize]
        public async Task<IActionResult> Profile()
        {
            var user = await _userService.GetCurrentUserAsync();
            if (user == null)
            {
                return NotFound("Usuario no encontrado.");
            }

            var model = new ProfileViewModel
            {
                NombreCompleto = user.NombreCompleto,
                Email = user.Email ?? string.Empty,
                Rol = User.IsInRole("Administrador") ? "Administrador" : "Cliente",
                FechaRegistro = user.FechaRegistro
            };

            return View(model);
        }

        [HttpPost]
        [ValidateAntiForgeryToken]
        [Authorize]
        public async Task<IActionResult> Profile(ProfileViewModel model)
        {
            var user = await _userService.GetCurrentUserAsync();
            if (user != null)
            {
                model.NombreCompleto = user.NombreCompleto;
                model.Email = user.Email ?? string.Empty;
                model.Rol = User.IsInRole("Administrador") ? "Administrador" : "Cliente";
                model.FechaRegistro = user.FechaRegistro;
            }

            if (!ModelState.IsValid)
            {
                return View(model);
            }

            var (succeeded, errors) = await _userService.ChangePasswordAsync(model.CurrentPassword, model.NewPassword);
            if (succeeded)
            {
                TempData["SuccessMessage"] = "¡Contraseña actualizada con éxito!";
                return RedirectToAction(nameof(Profile));
            }

            foreach (var error in errors)
            {
                ModelState.AddModelError(string.Empty, error);
            }

            return View(model);
        }

        [HttpGet]
        public IActionResult AccessDenied()
        {
            return View();
        }
    }
}

using System.Security.Claims;
using AutenticacionSeguraApp.Models;
using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;

namespace AutenticacionSeguraApp.Services
{
    public class UserService : IUserService
    {
        private readonly UserManager<ApplicationUser> _userManager;
        private readonly SignInManager<ApplicationUser> _signInManager;
        private readonly RoleManager<IdentityRole> _roleManager;
        private readonly IHttpContextAccessor _httpContextAccessor;
        private readonly ILogger<UserService> _logger;

        public UserService(
            UserManager<ApplicationUser> userManager,
            SignInManager<ApplicationUser> signInManager,
            RoleManager<IdentityRole> roleManager,
            IHttpContextAccessor httpContextAccessor,
            ILogger<UserService> logger)
        {
            _userManager = userManager;
            _signInManager = signInManager;
            _roleManager = roleManager;
            _httpContextAccessor = httpContextAccessor;
            _logger = logger;
        }

        public async Task<(bool Succeeded, IEnumerable<string> Errors)> RegisterUserAsync(string fullName, string email, string password)
        {
            var user = new ApplicationUser
            {
                UserName = email,
                Email = email,
                NombreCompleto = fullName,
                EstaActivo = true,
                FechaRegistro = DateTime.UtcNow
            };

            var result = await _userManager.CreateAsync(user, password);
            if (!result.Succeeded)
            {
                return (false, result.Errors.Select(e => e.Description));
            }

            // Según el alcance, todo registro público recibe el rol "Cliente"
            if (!await _roleManager.RoleExistsAsync("Cliente"))
            {
                await _roleManager.CreateAsync(new IdentityRole("Cliente"));
            }

            await _userManager.AddToRoleAsync(user, "Cliente");
            return (true, Enumerable.Empty<string>());
        }

        public async Task<SignInResult> LoginUserAsync(string email, string password, bool rememberMe)
        {
            var user = await _userManager.FindByEmailAsync(email);
            if (user == null)
            {
                return SignInResult.Failed;
            }

            // Validar si la cuenta está deshabilitada
            if (!user.EstaActivo)
            {
                _logger.LogWarning("Intento de acceso a cuenta deshabilitada: {Email}", email);
                return SignInResult.NotAllowed;
            }

            // lockoutOnFailure: true para bloquear temporalmente por intentos fallidos
            return await _signInManager.PasswordSignInAsync(user, password, rememberMe, lockoutOnFailure: true);
        }

        public async Task LogoutUserAsync()
        {
            await _signInManager.SignOutAsync();
        }

        public async Task<(bool Succeeded, string? Token)> GeneratePasswordResetTokenAsync(string email)
        {
            var user = await _userManager.FindByEmailAsync(email);
            if (user == null || !user.EstaActivo)
            {
                // Por seguridad, se evita enumerar usuarios
                return (false, null);
            }

            var token = await _userManager.GeneratePasswordResetTokenAsync(user);
            return (true, token);
        }

        public async Task<(bool Succeeded, IEnumerable<string> Errors)> ResetPasswordAsync(string email, string token, string newPassword)
        {
            var user = await _userManager.FindByEmailAsync(email);
            if (user == null)
            {
                return (false, new[] { "Solicitud inválida o el usuario no existe." });
            }

            var result = await _userManager.ResetPasswordAsync(user, token, newPassword);
            if (!result.Succeeded)
            {
                return (false, result.Errors.Select(e => e.Description));
            }

            return (true, Enumerable.Empty<string>());
        }

        public async Task<ApplicationUser?> GetCurrentUserAsync()
        {
            var principal = _httpContextAccessor.HttpContext?.User;
            if (principal == null) return null;
            return await _userManager.GetUserAsync(principal);
        }

        public async Task<(bool Succeeded, IEnumerable<string> Errors)> ChangePasswordAsync(string currentPassword, string newPassword)
        {
            var user = await GetCurrentUserAsync();
            if (user == null)
            {
                return (false, new[] { "Usuario no autenticado." });
            }

            var result = await _userManager.ChangePasswordAsync(user, currentPassword, newPassword);
            if (!result.Succeeded)
            {
                return (false, result.Errors.Select(e => e.Description));
            }

            // Actualizar cookie de seguridad para mantener la sesión consistente
            await _signInManager.RefreshSignInAsync(user);
            return (true, Enumerable.Empty<string>());
        }

        public async Task<List<(ApplicationUser User, IList<string> Roles)>> GetAllUsersWithRolesAsync()
        {
            var users = await _userManager.Users.OrderByDescending(u => u.FechaRegistro).ToListAsync();
            var list = new List<(ApplicationUser User, IList<string> Roles)>();

            foreach (var user in users)
            {
                var roles = await _userManager.GetRolesAsync(user);
                list.Add((user, roles));
            }

            return list;
        }

        public async Task<(bool Succeeded, string? Error)> ChangeUserRoleAsync(string userId, string newRole)
        {
            var targetUser = await _userManager.FindByIdAsync(userId);
            if (targetUser == null)
            {
                return (false, "El usuario no fue encontrado.");
            }

            // Regla de máxima seguridad: El administrador principal no puede ser degradado
            if (targetUser.Email?.ToLower() == "admin@tallerauto.com" && newRole != "Administrador")
            {
                return (false, "Acción denegada: El Administrador Principal del sistema no puede ser modificado ni degradado.");
            }

            var currentRoles = await _userManager.GetRolesAsync(targetUser);

            // Regla de seguridad: Debe evitarse quitar privilegios accidentalmente al último administrador activo
            if (currentRoles.Contains("Administrador") && newRole != "Administrador")
            {
                var admins = await _userManager.GetUsersInRoleAsync("Administrador");
                var activeAdmins = admins.Where(a => a.EstaActivo).ToList();
                if (activeAdmins.Count <= 1 && activeAdmins.Any(a => a.Id == targetUser.Id))
                {
                    return (false, "No se puede retirar el rol de Administrador al último administrador activo del sistema.");
                }
            }

            if (!await _roleManager.RoleExistsAsync(newRole))
            {
                await _roleManager.CreateAsync(new IdentityRole(newRole));
            }

            await _userManager.RemoveFromRolesAsync(targetUser, currentRoles);
            await _userManager.AddToRoleAsync(targetUser, newRole);

            return (true, null);
        }

        public async Task<(bool Succeeded, string? Error)> ToggleUserStatusAsync(string userId)
        {
            var targetUser = await _userManager.FindByIdAsync(userId);
            if (targetUser == null)
            {
                return (false, "El usuario no fue encontrado.");
            }

            // Regla de máxima seguridad: El administrador principal no puede ser deshabilitado
            if (targetUser.Email?.ToLower() == "admin@tallerauto.com")
            {
                return (false, "Acción denegada: El Administrador Principal no puede ser deshabilitado.");
            }

            // Si se va a deshabilitar, verificar si es el último administrador activo
            if (targetUser.EstaActivo)
            {
                var roles = await _userManager.GetRolesAsync(targetUser);
                if (roles.Contains("Administrador"))
                {
                    var admins = await _userManager.GetUsersInRoleAsync("Administrador");
                    var activeAdmins = admins.Where(a => a.EstaActivo).ToList();
                    if (activeAdmins.Count <= 1 && activeAdmins.Any(a => a.Id == targetUser.Id))
                    {
                        return (false, "No se puede deshabilitar al único Administrador activo del sistema.");
                    }
                }
            }

            targetUser.EstaActivo = !targetUser.EstaActivo;
            var result = await _userManager.UpdateAsync(targetUser);
            if (!result.Succeeded)
            {
                return (false, "Error al actualizar el estado del usuario.");
            }

            return (true, null);
        }
    }
}

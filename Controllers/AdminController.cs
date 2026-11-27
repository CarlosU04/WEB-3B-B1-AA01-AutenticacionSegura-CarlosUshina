using AutenticacionSeguraApp.Services;
using AutenticacionSeguraApp.ViewModels;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;

namespace AutenticacionSeguraApp.Controllers
{
    [Authorize(Roles = "Administrador")]
    public class AdminController : Controller
    {
        private readonly IUserService _userService;
        private readonly ILogger<AdminController> _logger;

        public AdminController(IUserService userService, ILogger<AdminController> logger)
        {
            _userService = userService;
            _logger = logger;
        }

        public async Task<IActionResult> Users()
        {
            var userListWithRoles = await _userService.GetAllUsersWithRolesAsync();

            var viewModel = userListWithRoles.Select(item => new UserManagementItemViewModel
            {
                Id = item.User.Id,
                NombreCompleto = item.User.NombreCompleto,
                Email = item.User.Email ?? string.Empty,
                Rol = item.Roles.FirstOrDefault() ?? "Sin Rol",
                EstaActivo = item.User.EstaActivo,
                FechaRegistro = item.User.FechaRegistro
            }).ToList();

            return View(viewModel);
        }

        [HttpPost]
        [ValidateAntiForgeryToken]
        public async Task<IActionResult> ChangeRole(string userId, string newRole)
        {
            var (succeeded, error) = await _userService.ChangeUserRoleAsync(userId, newRole);
            if (!succeeded)
            {
                TempData["ErrorMessage"] = error;
            }
            else
            {
                TempData["SuccessMessage"] = "Rol actualizado correctamente.";
            }

            return RedirectToAction(nameof(Users));
        }

        [HttpPost]
        [ValidateAntiForgeryToken]
        public async Task<IActionResult> ToggleStatus(string userId)
        {
            var (succeeded, error) = await _userService.ToggleUserStatusAsync(userId);
            if (!succeeded)
            {
                TempData["ErrorMessage"] = error;
            }
            else
            {
                TempData["SuccessMessage"] = "Estado del usuario actualizado correctamente.";
            }

            return RedirectToAction(nameof(Users));
        }
    }
}
